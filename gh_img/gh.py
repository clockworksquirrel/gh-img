"""Thin wrapper over ``gh api``.

Every call carries ``--hostname github.com`` and ``--include``; the status
line and headers are parsed from gh's own output, never from error prose.
JSON write payloads go on stdin with ``--input -``. The token-route upload
uses ``--input <absolute path>`` so gh sends Content-Length. gh holds its
own token; gh-img never reads it.
"""

import json
import os
import shutil
from urllib.parse import quote, urlencode

from . import transport
from .errors import UploadFailed
from .redact import REDACTOR, allowed_headers, scrub_url

LOOKUP_TIMEOUT = 60.0
WRITE_TIMEOUT = 120.0
PROBE_TIMEOUT = 15.0

GH_REMEDY = "check that gh is installed and logged in: run gh auth status"


class GhResponse(object):
    def __init__(self, status, headers, body, returncode, stderr, timed_out=False):
        self.status = status  # int or None when no response was printed
        self.headers = headers
        self.body = body
        self.returncode = returncode
        self.stderr = stderr  # already redacted text
        self.timed_out = timed_out

    def header(self, name, default=None):
        low = name.lower()
        for k, v in self.headers:
            if k.lower() == low:
                return v
        return default

    def json(self):
        try:
            return json.loads(self.body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None

    @property
    def ok(self):
        return self.status is not None and 200 <= self.status < 300


def parse_include(raw):
    """Split gh --include output into (status, headers, body)."""
    if not raw.startswith(b"HTTP/"):
        return None, [], raw
    pos = 0
    nl = raw.find(b"\n", pos)
    if nl < 0:
        return None, [], raw
    status_line = raw[pos:nl].rstrip(b"\r").decode("latin-1")
    pos = nl + 1
    parts = status_line.split(" ", 2)
    try:
        status = int(parts[1])
    except (IndexError, ValueError):
        return None, [], raw
    headers = []
    while True:
        nl = raw.find(b"\n", pos)
        if nl < 0:
            line = raw[pos:]
            pos = len(raw)
        else:
            line = raw[pos:nl]
            pos = nl + 1
        line = line.rstrip(b"\r")
        if not line:
            break
        text = line.decode("latin-1")
        if ":" in text:
            k, v = text.split(":", 1)
            headers.append((k.strip(), v.strip()))
        if nl < 0:
            break
    return status, headers, raw[pos:]


def enc(segment):
    """Percent-encode one path segment."""
    return quote(str(segment), safe="")


class GhRunner(object):
    def __init__(self, gh_path=None, clock=None, debug=None, lookup_timeout=LOOKUP_TIMEOUT,
                 write_timeout=WRITE_TIMEOUT):
        self._gh = gh_path
        self.clock = clock
        self.debug = debug
        self.lookup_timeout = lookup_timeout
        self.write_timeout = write_timeout
        self.calls = []  # (method, endpoint) for introspection
        # Set just before the first state-changing write child starts, so an
        # interrupt after that point can be reported as an unknown write.
        self.write_started = None

    @property
    def gh(self):
        if self._gh is None:
            self._gh = shutil.which("gh") or "gh"
        return self._gh

    def api(self, endpoint, method="GET", headers=None, input_path=None, payload=None,
            timeout=None, extra=None):
        if timeout is None:
            timeout = self.lookup_timeout
        argv = [self.gh, "api", "--hostname", "github.com", "--include"]
        if method != "GET":
            argv += ["--method", method]
        argv.append(endpoint)
        for k, v in (headers or []):
            argv += ["-H", "%s: %s" % (k, v)]
        data = None
        if input_path is not None:
            argv += ["--input", os.path.abspath(input_path)]
        elif payload is not None:
            argv += ["--input", "-"]
            data = json.dumps(payload).encode("utf-8")
        argv += list(extra or [])
        self.calls.append((method, endpoint))
        res = transport.child(argv, input=data, timeout=timeout)
        status, hdrs, body = parse_include(res.stdout)
        if status is not None and self.clock is not None:
            self.clock.observe(dict((k.lower(), v) for k, v in hdrs).get("date"))
        if self.debug:
            line = "http: %s %s -> %s" % (method, scrub_url(endpoint), status if status is not None
                                          else ("timeout" if res.timed_out else "no response"))
            hs = allowed_headers(hdrs)
            if hs:
                line += " [" + ", ".join("%s: %s" % kv for kv in hs) + "]"
            self.debug(REDACTOR.redact(line))
        return GhResponse(status, hdrs, body, res.returncode,
                          REDACTOR.redact(res.stderr.decode("utf-8", "replace")).strip(),
                          timed_out=res.timed_out)

    # ------------------------------------------------------------ lookups

    def lookup_failed(self, what, resp):
        if resp.status is None:
            if resp.timed_out:
                msg = "%s timed out" % what
            else:
                msg = "%s failed: gh returned no response" % what
            nxt = GH_REMEDY
        else:
            msg = "%s failed with HTTP %d" % (what, resp.status)
            nxt = "check the repository name and number, and your access; " + GH_REMEDY
        return UploadFailed("lookup_failed", msg, next=nxt)

    def repo(self, owner, name):
        r = self.api("repos/%s/%s" % (enc(owner), enc(name)))
        data = r.json() if r.ok else None
        if not isinstance(data, dict) or "id" not in data:
            raise self.lookup_failed("looking up %s/%s" % (owner, name), r)
        return data

    def login(self):
        r = self.api("user")
        data = r.json() if r.ok else None
        if not isinstance(data, dict) or not data.get("login"):
            raise self.lookup_failed("looking up the gh account (gh api user)", r)
        return data["login"]

    def issue(self, owner, name, number):
        r = self.api("repos/%s/%s/issues/%d" % (enc(owner), enc(name), int(number)))
        data = r.json() if r.ok else None
        if not isinstance(data, dict) or "number" not in data:
            raise self.lookup_failed("fetching %s/%s#%d" % (owner, name, int(number)), r)
        return data

    def try_issue(self, owner, name, number):
        """Readback form: returns (data or None)."""
        r = self.api("repos/%s/%s/issues/%d" % (enc(owner), enc(name), int(number)))
        data = r.json() if r.ok else None
        return data if isinstance(data, dict) and "number" in data else None

    # ------------------------------------------------------------- writes

    def patch_body(self, owner, name, number, body):
        self.write_started = self.write_started or "body edit"
        return self.api("repos/%s/%s/issues/%d" % (enc(owner), enc(name), int(number)),
                        method="PATCH", payload={"body": body}, timeout=self.write_timeout)

    def post_comment(self, owner, name, number, body):
        self.write_started = self.write_started or "comment"
        return self.api("repos/%s/%s/issues/%d/comments" % (enc(owner), enc(name), int(number)),
                        method="POST", payload={"body": body}, timeout=self.write_timeout)

    def create_issue(self, owner, name, title, body):
        self.write_started = self.write_started or "new issue"
        return self.api("repos/%s/%s/issues" % (enc(owner), enc(name)),
                        method="POST", payload={"title": title, "body": body}, timeout=self.write_timeout)

    # ---------------------------------------------------------- listings

    def list_comments(self, owner, name, number, since):
        q = urlencode({"since": since, "per_page": "100"})
        return self.api("repos/%s/%s/issues/%d/comments?%s" % (enc(owner), enc(name), int(number), q))

    def list_issues(self, owner, name, creator, since):
        q = urlencode({"creator": creator, "state": "all", "since": since, "per_page": "100"})
        return self.api("repos/%s/%s/issues?%s" % (enc(owner), enc(name), q))

    # ------------------------------------------------------- token upload

    def token_upload(self, path, name, content_type, repository_id, timeout):
        q = urlencode({"name": name, "content_type": content_type, "repository_id": str(repository_id)})
        url = "https://uploads.github.com/user-attachments/assets?" + q
        return self.api(url, method="POST",
                        headers=[("Content-Type", content_type), ("Accept", "application/json")],
                        input_path=path, timeout=timeout)

    # ------------------------------------------------------ contents API

    def get_contents(self, owner, name, path):
        return self.api("repos/%s/%s/contents/%s" % (enc(owner), enc(name), quote(path, safe="/")))

    def get_raw(self, owner, name, path):
        return self.api("repos/%s/%s/contents/%s" % (enc(owner), enc(name), quote(path, safe="/")),
                        headers=[("Accept", "application/vnd.github.raw")])

    def put_contents(self, owner, name, path, payload):
        self.write_started = self.write_started or "assets commit"
        return self.api("repos/%s/%s/contents/%s" % (enc(owner), enc(name), quote(path, safe="/")),
                        method="PUT", payload=payload, timeout=self.write_timeout)

    def path_commit(self, owner, name, path):
        q = urlencode({"path": path, "per_page": "1"})
        return self.api("repos/%s/%s/commits?%s" % (enc(owner), enc(name), q))

    def version(self):
        res = transport.child([self.gh, "--version"], timeout=PROBE_TIMEOUT)
        if res.returncode != 0:
            return None
        first = res.stdout.decode("utf-8", "replace").splitlines()
        return first[0].strip() if first else None
