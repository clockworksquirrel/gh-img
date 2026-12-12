"""Web session route: the four-step cookie flow the browser editor uses.

Step 0  GET  https://github.com/{owner}/{repo}      sign-in check, uploadToken
Step 1  POST https://github.com/upload/policies/assets   upload policy
Step 2  POST {upload_url} (S3)                       presigned form, file last
Step 3  PUT  https://github.com{asset_upload_url}    finalize

This is an undocumented internal flow that can change without notice.
Cookies live only in an in-memory CookieJar, pinned host-only to
github.com. Step 2 uses a separate opener with no jar at all. Steps 1 to 3
never follow redirects; step 0 follows validated HTTPS redirects itself.
"""

import json
import os
import re
import time
import uuid
from http.cookiejar import Cookie
from urllib.parse import unquote, urljoin, urlsplit

from .. import transport as tr
from ..errors import SessionAccountMismatch, SessionExpired, UploadFailed
from ..redact import REDACTOR

GITHUB = "https://github.com"
SESSION_COOKIES = ("user_session", "__Host-user_session_same_site")
STEP0_BUDGET = 30.0
FILE_BUDGET = 600.0
MAX_REDIRECTS = 5

_LOGIN_META = re.compile(r'<meta\s+name="user-login"\s+content="([^"]*)"', re.IGNORECASE)
_UPLOAD_TOKEN = re.compile(r'"uploadToken":"([^"]+)"')
_HREF = re.compile(r"^https://github\.com/user-attachments/(assets|files)/[A-Za-z0-9._/-]+$")
_S3_HOST = re.compile(r"^[a-z0-9][a-z0-9.-]*\.s3\.amazonaws\.com$")

EXPIRED_MSG = "the saved GitHub web session is expired or was rejected. Run: gh-img auth refresh"
EXPIRED_NEXT = "run gh-img auth refresh"
MISMATCH_MSG = "the saved web session belongs to a different account; run gh-img auth refresh"


# --------------------------------------------------------------- cookies

def build_jar(secret):
    """Reveal site: cookie seeding. Two host-only cookies for github.com."""
    jar = tr.new_cookie_jar()
    value = secret.reveal()
    for name in SESSION_COOKIES:
        jar.set_cookie(Cookie(
            version=0, name=name, value=value, port=None, port_specified=False,
            domain="github.com", domain_specified=False, domain_initial_dot=False,
            path="/", path_specified=True, secure=True, expires=None, discard=True,
            comment=None, comment_url=None, rest={"HttpOnly": None}, rfc2109=False))
    return jar


# ------------------------------------------------------ URL validation

def _no_traversal(path):
    for seg in path.split("/"):
        if unquote(seg) in ("..", ".") or ".." in unquote(seg):
            return False
    return "\\" not in path


def valid_href(url):
    if not isinstance(url, str) or not _HREF.match(url):
        return False
    p = urlsplit(url)
    return (p.scheme == "https" and p.netloc == "github.com" and not p.query and not p.fragment
            and _no_traversal(p.path))


def valid_s3_url(url):
    if not isinstance(url, str):
        return False
    try:
        p = urlsplit(url)
    except ValueError:
        return False
    host = p.hostname or ""
    return (p.scheme == "https" and p.netloc == host and "@" not in p.netloc
            and bool(_S3_HOST.match(host)) and not p.query and not p.fragment
            and "?" not in url and _no_traversal(p.path))


def valid_asset_path(path):
    if not isinstance(path, str) or not path.startswith("/upload/"):
        return False
    if "?" in path or "#" in path or "//" in path or "@" in path:
        return False
    if not re.match(r"^/upload/[A-Za-z0-9/_.-]+$", path):
        return False
    return _no_traversal(path)


def unsafe(what, name):
    return UploadFailed("unsafe_server_url", "GitHub returned an unexpected %s for %s; nothing was sent with it" % (what, name),
                        next="nothing was posted; the web flow may have changed, report it")


# ------------------------------------------------------------ multipart

def multipart(fields, file_field=None):
    """fields: list of (name, value). file_field: (name, filename, ctype, data)."""
    boundary = "----gh-img-" + uuid.uuid4().hex
    parts = []
    for name, value in fields:
        parts.append(("--%s\r\nContent-Disposition: form-data; name=\"%s\"\r\n\r\n" % (boundary, _q(name))).encode("utf-8"))
        parts.append(str(value).encode("utf-8"))
        parts.append(b"\r\n")
    if file_field is not None:
        name, filename, ctype, data = file_field
        parts.append(("--%s\r\nContent-Disposition: form-data; name=\"%s\"; filename=\"%s\"\r\nContent-Type: %s\r\n\r\n" % (
            boundary, _q(name), _q(filename), ctype)).encode("utf-8"))
        parts.append(data)
        parts.append(b"\r\n")
    parts.append(("--%s--\r\n" % boundary).encode("utf-8"))
    return "multipart/form-data; boundary=%s" % boundary, b"".join(parts)


def _q(s):
    return str(s).replace("\\", "\\\\").replace('"', '\\"').replace("\r", "").replace("\n", "")


def parse_multipart_names(content_type, body):
    """Test helper: field names in order."""
    boundary = content_type.split("boundary=", 1)[1]
    names = []
    for chunk in body.split(("--" + boundary).encode()):
        m = re.search(rb'name="([^"]*)"', chunk)
        if m:
            names.append(m.group(1).decode())
    return names


# ------------------------------------------------------------- session

class PageCheck(object):
    def __init__(self, login, upload_token, url):
        self.login = login
        self.upload_token = upload_token
        self.url = url


def classify_page(html, expected_login, require_token, label):
    m = _LOGIN_META.search(html)
    login = m.group(1).strip() if m else ""
    if not m or not login or '"currentUser":null' in html:
        raise SessionExpired("session_expired", EXPIRED_MSG, next=EXPIRED_NEXT)
    if login != expected_login:
        raise SessionAccountMismatch("session_account_mismatch", MISMATCH_MSG, next=EXPIRED_NEXT)
    token = None
    t = _UPLOAD_TOKEN.search(html)
    if t:
        token = t.group(1)
        REDACTOR.register(token)
    if require_token and not token:
        raise UploadFailed("web_flow_changed",
                           "%s shows the right login but carries no uploadToken; the web upload flow may have changed" % label,
                           next="nothing was uploaded; the web route is an undocumented endpoint, see the README")
    return PageCheck(login, token, label)


def _is_login_url(url):
    path = urlsplit(url).path.rstrip("/")
    return path in ("/login", "/session") or path.startswith("/login/") or path.startswith("/session/")


def _safe_redirect(base, location):
    target = urljoin(base, location)
    p = urlsplit(target)
    if p.scheme != "https" or p.netloc != "github.com" or "@" in p.netloc or not _no_traversal(p.path):
        return None
    return target


class WebSession(object):
    def __init__(self, transport, secret, expected_login, sleep=time.sleep, monotonic=time.monotonic):
        self.transport = transport
        self.expected_login = expected_login
        self.jar = build_jar(secret)
        self.sleep = sleep
        self.monotonic = monotonic
        self.page = None
        self.attempts = {"step0": 0, "step1": 0, "step2": 0, "step3": 0}

    # -------------------------------------------------------------- step 0
    def check(self, owner=None, repo=None):
        """Read-only sign-in check. Without a repo, validates on github.com/."""
        url = "%s/%s/%s" % (GITHUB, owner, repo) if owner else GITHUB + "/"
        label = "%s/%s" % (owner, repo) if owner else "https://github.com/"
        deadline = self.monotonic() + STEP0_BUDGET
        last = None
        for attempt in (1, 2):
            remaining = deadline - self.monotonic()
            if remaining <= 0:
                break
            self.attempts["step0"] += 1
            try:
                resp, final = self._get_following(url, deadline)
            except tr.NetworkError as e:
                last = str(e)
                continue
            if resp is None:
                raise UploadFailed("unsafe_server_url", "GitHub redirected %s somewhere unexpected" % label,
                                   next="nothing was uploaded; check the repository name")
            if _is_login_url(final):
                raise SessionExpired("session_expired", EXPIRED_MSG, next=EXPIRED_NEXT)
            if resp.status == 404:
                raise SessionExpired("repo_not_visible",
                                     "session expired, or this account cannot see this repo (%s)" % label,
                                     next="run gh-img auth refresh, or check the repository name and your access")
            if resp.status >= 500:
                last = "HTTP %d" % resp.status
                continue
            if resp.status != 200:
                raise SessionExpired("session_expired", EXPIRED_MSG + " (HTTP %d on %s)" % (resp.status, label),
                                     next=EXPIRED_NEXT)
            self.page = classify_page(resp.text(), self.expected_login, require_token=owner is not None, label=label)
            return self.page
        raise UploadFailed("lookup_failed", "the sign-in check on %s failed after two attempts (%s)" % (label, last or "no time left"),
                           next="check the network and try again; nothing was uploaded")

    def _get_following(self, url, deadline):
        current = url
        for _hop in range(MAX_REDIRECTS + 1):
            remaining = max(0.5, deadline - self.monotonic())
            resp = self.transport.send("GET", current, headers=[("Accept", "text/html")], jar=self.jar,
                                       connect_timeout=min(tr.CONNECT_TIMEOUT, remaining),
                                       read_timeout=min(tr.READ_TIMEOUT, remaining))
            if resp.status in (301, 302, 303, 307, 308):
                loc = resp.header("location")
                nxt = _safe_redirect(current, loc) if loc else None
                if nxt is None:
                    return None, current
                current = nxt
                continue
            return resp, current
        return None, current

    # ------------------------------------------------------------ steps 1-3
    def _gh_headers(self, owner, repo):
        return [("Accept", "application/json"), ("Origin", GITHUB),
                ("Referer", "%s/%s/%s" % (GITHUB, owner, repo)), ("X-Requested-With", "XMLHttpRequest")]

    def upload(self, path, name, content_type, size, sha256, repository_id, owner, repo, budget=FILE_BUDGET):
        if self.page is None or not self.page.upload_token:
            raise UploadFailed("web_flow_changed", "no uploadToken is available; the sign-in check did not run",
                               next="run the command again")
        start = self.monotonic()
        with open(path, "rb") as fh:
            data = fh.read()
        import hashlib
        if len(data) != size or hashlib.sha256(data).hexdigest() != sha256:
            raise UploadFailed("upload_failed", "%s changed after it was checked; nothing was uploaded" % name,
                               next="run the command again", file=path)
        policy_restarted = False
        while True:
            pol = self._step1(name, size, content_type, repository_id, owner, repo, start, budget, path)
            outcome = self._step2(pol, name, content_type, data, start, budget, path)
            if outcome == "policy" and not policy_restarted:
                policy_restarted = True
                continue
            if outcome == "policy":
                raise UploadFailed("upload_failed", "S3 refused the upload policy twice for %s" % name,
                                   next="try again later", file=path)
            return self._step3(pol, name, owner, repo, start, budget, path)

    def _remaining(self, start, budget, name, path):
        left = budget - (self.monotonic() - start)
        if left <= 0:
            raise UploadFailed("upload_failed", "the upload of %s ran out of its 10-minute budget" % name,
                               next="try again later", file=path)
        return left

    def _step1(self, name, size, content_type, repository_id, owner, repo, start, budget, path):
        fields = [("name", name), ("size", str(size)), ("content_type", content_type),
                  ("authenticity_token", self.page.upload_token), ("repository_id", str(repository_id))]
        ctype, body = multipart(fields)
        last = None
        for attempt in (1, 2):
            left = self._remaining(start, budget, name, path)
            self.attempts["step1"] += 1
            try:
                resp = self.transport.send("POST", GITHUB + "/upload/policies/assets",
                                           headers=self._gh_headers(owner, repo) + [("Content-Type", ctype)],
                                           body=body, jar=self.jar, connect_timeout=min(tr.CONNECT_TIMEOUT, left),
                                           read_timeout=min(tr.READ_TIMEOUT, left))
            except tr.NetworkError as e:
                last = str(e)
                continue
            if resp.status >= 500:
                last = "HTTP %d" % resp.status
                continue
            if resp.status != 201:
                raise UploadFailed("upload_failed", "step 1 (upload policy) for %s answered HTTP %d" % (name, resp.status),
                                   next="nothing was posted; run gh-img auth status, then try again", file=path)
            try:
                pol = json.loads(resp.text())
            except ValueError:
                raise UploadFailed("web_flow_changed", "step 1 answered with something that is not JSON", next="report this", file=path)
            if not isinstance(pol, dict):
                raise UploadFailed("web_flow_changed", "step 1 answered with JSON that is not an object; the web flow "
                                   "may have changed", next="nothing was posted; report this", file=path)
            for key in ("upload_url", "form", "asset_upload_url", "asset_upload_authenticity_token", "asset"):
                if key not in pol:
                    raise UploadFailed("web_flow_changed", "step 1 answer lacks %s; the web flow may have changed" % key,
                                       next="nothing was posted; report this", file=path)
            for v in (pol.get("asset_upload_authenticity_token"), pol.get("upload_authenticity_token")):
                REDACTOR.register(v)
            if not isinstance(pol["asset"], dict):
                raise UploadFailed("web_flow_changed", "step 1 asset is not an object; the web flow may have changed",
                                   next="nothing was posted; report this", file=path)
            form = pol["form"]
            if not isinstance(form, dict):
                raise UploadFailed("web_flow_changed", "step 1 form is not an object", next="report this", file=path)
            for k, v in form.items():
                if re.search(r"(?i)policy|signature|credential|x-amz", k):
                    REDACTOR.register(v)
            if not valid_s3_url(pol["upload_url"]):
                raise unsafe("upload_url", name)
            if not valid_asset_path(pol["asset_upload_url"]):
                raise unsafe("asset_upload_url", name)
            href = (pol.get("asset") or {}).get("href")
            if not valid_href(href):
                raise unsafe("href", name)
            return pol
        raise UploadFailed("upload_failed", "step 1 (upload policy) for %s failed twice (%s)" % (name, last),
                           next="try again later", file=path)

    def _step2(self, pol, name, content_type, data, start, budget, path):
        fields = list(pol["form"].items())
        ctype, body = multipart(fields, ("file", name, content_type, data))
        read_timeout = tr.LARGE_READ_TIMEOUT if len(data) > tr.LARGE_UPLOAD_BYTES else tr.READ_TIMEOUT
        last = None
        for attempt in (1, 2):
            left = self._remaining(start, budget, name, path)
            self.attempts["step2"] += 1
            try:
                # No jar: the S3 request never carries a Cookie header.
                resp = self.transport.send("POST", pol["upload_url"], headers=[("Origin", GITHUB), ("Content-Type", ctype)],
                                           body=body, jar=None, connect_timeout=min(tr.CONNECT_TIMEOUT, left),
                                           read_timeout=min(read_timeout, left))
            except tr.NetworkError as e:
                last = str(e)
                continue
            if resp.status == 204:
                return "ok"
            if resp.status == 403 and b"Invalid according to Policy" in resp.body:
                return "policy"
            raise UploadFailed("upload_failed", "step 2 (storage upload) for %s answered HTTP %d" % (name, resp.status),
                               next="nothing was posted; try again later", file=path)
        raise UploadFailed("upload_failed", "step 2 (storage upload) for %s failed twice (%s)" % (name, last),
                           next="try again later", file=path)

    def _step3(self, pol, name, owner, repo, start, budget, path):
        ctype, body = multipart([("authenticity_token", pol["asset_upload_authenticity_token"])])
        last = None
        for attempt in (1, 2, 3):
            left = self._remaining(start, budget, name, path)
            self.attempts["step3"] += 1
            try:
                resp = self.transport.send("PUT", GITHUB + pol["asset_upload_url"],
                                           headers=self._gh_headers(owner, repo) + [("Content-Type", ctype)],
                                           body=body, jar=self.jar, connect_timeout=min(tr.CONNECT_TIMEOUT, left),
                                           read_timeout=min(tr.READ_TIMEOUT, left))
            except tr.NetworkError as e:
                last = str(e)
                continue
            if resp.status >= 500:
                last = "HTTP %d" % resp.status
                continue
            if resp.status != 200:
                raise UploadFailed("upload_failed", "step 3 (finalize) for %s answered HTTP %d" % (name, resp.status),
                                   next="nothing was posted; try again later", file=path)
            try:
                fin = json.loads(resp.text())
            except ValueError:
                fin = {}
            href = fin.get("href") if isinstance(fin, dict) else None
            href = href or pol["asset"]["href"]
            if not valid_href(href):
                raise unsafe("href", name)
            return href
        raise UploadFailed("upload_failed", "step 3 (finalize) for %s failed three times (%s)" % (name, last),
                           next="try again later", file=path)
