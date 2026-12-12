"""auth status, auth refresh, the refresh contract and the sign-in child.

``auth refresh`` runs exactly one configured refresh entry:

- type ``command``: an argv whose stdout is the new value, read from a pipe
  gh-img owns and never forwarded anywhere.
- type ``signin``: gh-img's own sign-in module, run as a child under the
  configured interpreter, returning the value only on a dedicated pipe
  named by ``--result-fd`` and passed with ``pass_fds``.

The new value must pass the step 0 login check before it is handed to the
store; a value that fails is never stored and the previous session stays.
"""

import json
import os
import select
import shutil
import stat
import time
import urllib.request
from urllib.parse import urlsplit

from . import secret_sources, transport
from .errors import (CODE_TABLE, DependencyMissing, GhImgError, InternalError, RouteUnavailable,
                     SessionAccountMismatch, SessionExpired, SigninStopped, StoreFailed, ValidationError, make)
from .jsonout import SessionStatus
from .redact import REDACTOR, Secret
from .routes.web import WebSession

REFRESH_TIMEOUT = 300.0
PROBE_TIMEOUT = 15.0
LOOPBACK = ("127.0.0.1", "localhost", "::1", "[::1]")


def _split(repo):
    from .upload import _split_repo
    return _split_repo(repo)


def check_session(rt, secret, owner, name):
    ws = WebSession(rt.transport, secret, rt.login(), sleep=rt.sleep, monotonic=rt.monotonic)
    return ws.check(owner, name)


def status(rt, repo):
    result = SessionStatus("auth status", repo=repo)
    try:
        repo = repo or rt.config.default_repo
        if not repo:
            raise ValidationError("missing_repo", "auth status needs a repository",
                                  next="add --repo owner/name (or -R owner/name), or set default_repo")
        owner, name = _split(repo)
        result.repo = repo
        secret = rt.source().fetch("session")
        page = check_session(rt, secret, owner, name)
        result.login = page.login
        result.state = "valid"
        result.lines = ["web session valid for %s on %s" % (page.login, repo)]
        return result
    except GhImgError as err:
        err.result = err.result or result
        raise


# ---------------------------------------------------------------- readiness

def cdp_alive(endpoint, timeout=PROBE_TIMEOUT):
    p = urlsplit(endpoint)
    if p.scheme not in ("http", "ws") or (p.hostname or "") not in LOOPBACK:
        return False
    url = "http://%s/json/version" % p.netloc
    od = urllib.request.OpenerDirector()
    od.add_handler(urllib.request.ProxyHandler({}))
    od.add_handler(urllib.request.HTTPHandler())
    try:
        resp = od.open(urllib.request.Request(url), timeout=timeout)
        try:
            ok = resp.status == 200 and b"Browser" in resp.read(65536)
        finally:
            resp.close()
        return ok
    except (OSError, ValueError):
        return False


def _exe(path):
    if os.path.isabs(path):
        return path if os.path.isfile(path) and os.access(path, os.X_OK) else None
    return shutil.which(path)


def readiness(rt):
    """Raise the code that stops a refresh, or return a description."""
    ref = rt.config.refresh
    if not ref:
        raise RouteUnavailable("refresh_not_configured",
                               "auth.refresh is not set; it must be an entry of type command or signin",
                               next="set auth.refresh in the config file (type command or signin)")
    secret_sources.store_from_config(rt.config)
    if ref["type"] == "command":
        if not _exe(ref["argv"][0]):
            raise RouteUnavailable("refresh_not_configured",
                                   "the refresh command %s was not found or is not executable" % os.path.basename(ref["argv"][0]),
                                   next="fix auth.refresh.argv in the config file")
        return {"type": "command", "steps": "run the configured refresh command, validate the login, then store the session"}
    auth = rt.config.auth
    for k in ("username_command", "password_command", "totp_command"):
        if not auth.get(k):
            raise RouteUnavailable("refresh_not_configured", "the signin entry needs auth.%s" % k,
                                   next="set auth.%s in the config file" % k)
    if not os.path.isfile(ref["attach_script"]):
        raise RouteUnavailable("refresh_not_configured", "the configured live-view attach script was not found",
                               next="fix auth.refresh.attach_script in the config file")
    interp = ref["interpreter"]
    if not _exe(interp):
        raise DependencyMissing("dependency_missing", "the configured sign-in interpreter was not found",
                                next="fix auth.refresh.interpreter, or install the interpreter")
    res = transport.child([interp, "-I", "-c", "import sys"], timeout=PROBE_TIMEOUT)
    if res.returncode != 0:
        raise DependencyMissing("dependency_missing", "the configured sign-in interpreter does not run",
                                next="fix auth.refresh.interpreter")
    res = transport.child([interp, "-I", "-c", "import playwright.sync_api"], timeout=PROBE_TIMEOUT)
    if res.returncode != 0:
        raise DependencyMissing("dependency_missing", "Playwright does not import under the configured interpreter",
                                next="install Playwright for that interpreter")
    if not cdp_alive(ref["cdp_endpoint"]):
        raise SigninStopped("browser_unreachable", "the configured browser does not answer on its CDP endpoint",
                            next="start the configured browser, then run gh-img auth refresh again")
    return {"type": "signin", "steps": ("open an off-the-record context over CDP, attach the live view before the first "
                                         "page, sign in with the configured username and password commands, use the "
                                         "authenticator app code, validate the login, then store the session")}


def current_state(rt, owner, name):
    try:
        secret = rt.source().fetch("session")
    except RouteUnavailable as e:
        return "missing" if e.code == "secret_source_missing" else "source unavailable (%s)" % e.code
    try:
        check_session(rt, secret, owner, name)
        return "valid"
    except SessionExpired as e:
        return "expired" if e.code == "session_expired" else "not visible (%s)" % e.code
    except SessionAccountMismatch:
        return "mismatch (a different account)"
    except GhImgError as e:
        return "unknown (%s)" % e.code


# ---------------------------------------------------------------- refresh

def _command_refresh(argv):
    res = transport.child(list(argv), timeout=REFRESH_TIMEOUT)
    if res.stdout:
        REDACTOR.register(res.stdout)
    if res.timed_out:
        raise RouteUnavailable("secret_source_failed", "the refresh command did not finish within 5 minutes",
                               next="check the configured refresh command; nothing was stored")
    if res.returncode != 0:
        raise RouteUnavailable("secret_source_failed", "the refresh command exited with status %s" % res.returncode,
                               next="check the configured refresh command; nothing was stored")
    return secret_sources.parse_value(res.stdout, "the refresh command")


def child_script():
    return os.path.join(os.path.dirname(os.path.realpath(__file__)), "signin", "child.py")


def _read_all(fd, deadline):
    chunks = []
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            break
        r, _, _ = select.select([fd], [], [], min(left, 1.0))
        if not r:
            continue
        data = os.read(fd, 65536)
        if not data:
            break
        chunks.append(data)
        if sum(len(c) for c in chunks) > 1 << 20:
            break
    return b"".join(chunks)


def _signin_refresh(rt, ref, repo):
    r_fd, w_fd = os.pipe()
    try:
        if not stat.S_ISFIFO(os.fstat(w_fd).st_mode):
            raise InternalError("internal", "the sign-in result channel is not a pipe", next="report this")
        argv = [ref["interpreter"], "-I", child_script(), "--result-fd", str(w_fd),
                "--cdp", ref["cdp_endpoint"], "--attach-script", ref["attach_script"],
                "--config", rt.config.path or "", "--start", str(int(time.time()))]
        if repo:
            argv += ["--repo", repo]
        res = transport.child(argv, timeout=REFRESH_TIMEOUT, pass_fds=(w_fd,))
        os.close(w_fd)
        w_fd = None
        raw = _read_all(r_fd, time.monotonic() + 5.0)
    finally:
        if w_fd is not None:
            os.close(w_fd)
        os.close(r_fd)
    if raw:
        REDACTOR.register(raw)
    head, _, rest = raw.partition(b"\n")
    try:
        header = json.loads(head.decode("utf-8")) if head else None
    except ValueError:
        header = None
    if not isinstance(header, dict):
        if res.timed_out:
            raise SigninStopped("signin_timeout", "the sign-in did not finish within 5 minutes",
                                next="check the live view and the sign-in stop; nothing was stored")
        raise InternalError("internal", "the sign-in helper stopped without a result (exit %s)" % res.returncode,
                            next="check the configured interpreter and browser; nothing was stored")
    obs = header.get("observations")
    if isinstance(obs, dict):
        rt.notice("note: sign-in observations: " + REDACTOR.redact(json.dumps(obs, sort_keys=True)))
    if header.get("status") != "ok":
        code = header.get("code")
        if code not in CODE_TABLE:
            code = "signin_page_changed"
        raise make(code, REDACTOR.redact(str(header.get("message") or "the sign-in stopped")),
                   next=REDACTOR.redact(str(header.get("next") or "check the sign-in stop; nothing was stored")))
    return secret_sources.parse_value(rest, "the sign-in helper")


def refresh(rt, repo, dry_run=False):
    result = SessionStatus("auth refresh", dry_run=dry_run, repo=None)
    try:
        repo = repo or rt.config.default_repo
        owner = name = None
        if repo:
            owner, name = _split(repo)
            result.repo = repo
        where = repo or "https://github.com/"
        if dry_run:
            state = current_state(rt, owner, name)
            result.state = state
            rt.notice("note: current session: %s (checked on %s)" % (state, where))
            if not repo:
                rt.notice("note: no repo was named; a refresh would validate the login on https://github.com/")
            ready = readiness(rt)
            result.summary = "dry run, nothing sent: current session %s; would run the %s refresh entry" % (state, ready["type"])
            result.lines = ["steps: " + ready["steps"], "refresh entry ready"]
            return result
        ready = readiness(rt)
        store = secret_sources.store_from_config(rt.config)
        ref = rt.config.refresh
        if ref["type"] == "command":
            value = _command_refresh(ref["argv"])
        else:
            value = _signin_refresh(rt, ref, repo)
        try:
            page = check_session(rt, value, owner, name)
        except GhImgError as err:
            err.next = ("the configured %s refresh entry returned a session that failed the sign-in check; nothing was "
                        "stored and the previous session was kept. Check the refresh entry and its sign-in stop "
                        "before trying again." % ref["type"])
            raise
        store.store("session", value)
        result.login = page.login
        result.state = "valid"
        if not repo:
            rt.notice("note: no repo was named; validated the login on https://github.com/")
        result.lines = ["web session refreshed and stored for %s (checked on %s)" % (page.login, where)]
        return result
    except GhImgError as err:
        err.result = err.result or result
        raise
