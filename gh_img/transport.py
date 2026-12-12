"""HTTPS transport, TLS contexts, child processes, timeouts and HTTP debug.

TLS: every context is built as ``ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)``
plus ``load_default_certs()``, with hostname checks and CERT_REQUIRED, and
``keylog_filename = None`` where the attribute exists. gh-img never calls
``ssl.create_default_context`` (which opens the SSLKEYLOGFILE file as soon
as it is built) and passes its own context explicitly to every handler.

Openers: built by hand from ProxyHandler({}), a TLS handler and, for the
cookie-bearing opener only, a cookie processor. No redirect handler and no
error processor are installed, so nothing is followed or raised behind our
back; step 0 follows redirects itself, one validated hop at a time.

Children: every child gets pipes for stdout and stderr, its own process
group, an explicit timeout, and an environment without SSLKEYLOGFILE,
DEBUG and PWDEBUG. On a deadline the whole group is terminated, then killed,
then reaped, and the pipes are drained.
"""

import email.utils
import functools
import http.client
import os
import signal
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from http.cookiejar import CookieJar, DefaultCookiePolicy

from .redact import REDACTOR, allowed_headers, scrub_url

CONNECT_TIMEOUT = 15.0
READ_TIMEOUT = 60.0
LARGE_READ_TIMEOUT = 300.0
LARGE_UPLOAD_BYTES = 20 * 1024 * 1024

STRIP_CHILD_ENV = ("SSLKEYLOGFILE", "DEBUG", "PWDEBUG")


def make_ssl_context():
    """The only way gh-img builds a TLS context."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_default_certs()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    if hasattr(ctx, "keylog_filename"):
        ctx.keylog_filename = None
    return ctx


def new_cookie_jar():
    policy = DefaultCookiePolicy(strict_ns_domain=DefaultCookiePolicy.DomainStrictNonDomain)
    return CookieJar(policy)


class Terminated(BaseException):
    """Raised in the main thread when cli.main converts SIGTERM.

    A BaseException, like KeyboardInterrupt, so ordinary error handling
    cannot swallow it. Only cli.main installs the handler that raises it.
    """


class NetworkError(Exception):
    """A connection, TLS or read failure, or a timeout. Message is redacted."""

    def __init__(self, message, timeout=False):
        Exception.__init__(self, REDACTOR.redact(message))
        self.timeout = timeout


class HTTPResponse(object):
    def __init__(self, status, reason, headers, body, url):
        self.status = status
        self.reason = reason
        self.headers = headers  # list of (name, value)
        self.body = body
        self.url = url

    def header(self, name, default=None):
        low = name.lower()
        for k, v in self.headers:
            if k.lower() == low:
                return v
        return default

    def text(self):
        return self.body.decode("utf-8", "replace")


class _ReadTimeoutConnection(http.client.HTTPSConnection):
    """HTTPSConnection with separate connect and read timeouts."""

    def __init__(self, host, read_timeout=READ_TIMEOUT, **kw):
        http.client.HTTPSConnection.__init__(self, host, **kw)
        self._gh_read_timeout = read_timeout

    def connect(self):
        http.client.HTTPSConnection.connect(self)
        if self.sock is not None:
            self.sock.settimeout(self._gh_read_timeout)


class _TLSHandler(urllib.request.HTTPSHandler):
    def __init__(self, context, connection_class, read_timeout):
        urllib.request.HTTPSHandler.__init__(self, debuglevel=0, context=context)
        self._gh_context = context
        self._gh_conn = connection_class
        self._gh_read_timeout = read_timeout

    def https_open(self, req):
        conn = functools.partial(self._gh_conn, read_timeout=self._gh_read_timeout)
        return self.do_open(conn, req, context=self._gh_context)


class _RefuseHTTP(urllib.request.BaseHandler):
    """Plain http is never used; refuse it outright."""

    def http_open(self, req):
        raise urllib.error.URLError("plain http is refused")


class Transport(object):
    """urllib-based HTTPS client. Tests inject ``connection_class``."""

    def __init__(self, connection_class=None, debug=None, clock=None):
        self.connection_class = connection_class or _ReadTimeoutConnection
        self.debug = debug  # callable(line) or None
        self.clock = clock
        self._ctx = None

    @property
    def context(self):
        if self._ctx is None:
            self._ctx = make_ssl_context()
        return self._ctx

    def _opener(self, jar, read_timeout):
        od = urllib.request.OpenerDirector()
        od.add_handler(urllib.request.ProxyHandler({}))
        od.add_handler(_RefuseHTTP())
        od.add_handler(_TLSHandler(self.context, self.connection_class, read_timeout))
        if jar is not None:
            od.add_handler(urllib.request.HTTPCookieProcessor(jar))
        return od

    def send(self, method, url, headers=None, body=None, jar=None,
             connect_timeout=CONNECT_TIMEOUT, read_timeout=READ_TIMEOUT):
        if not url.startswith("https://"):
            raise NetworkError("refusing non-https URL %s" % scrub_url(url))
        req = urllib.request.Request(url, data=body, method=method)
        for k, v in (headers or []):
            req.add_header(k, v)
        opener = self._opener(jar, read_timeout)
        try:
            resp = opener.open(req, timeout=max(0.1, connect_timeout))
            try:
                data = resp.read()
                status = resp.status if hasattr(resp, "status") else resp.getcode()
                reason = getattr(resp, "reason", "") or ""
                hdrs = list(resp.headers.items())
            finally:
                resp.close()
        except socket.timeout as e:
            self._log(method, url, None, [])
            raise NetworkError("timed out talking to %s" % scrub_url(url), timeout=True)
        except (urllib.error.URLError, http.client.HTTPException, OSError, ssl.SSLError) as e:
            self._log(method, url, None, [])
            reason = getattr(e, "reason", e)
            is_timeout = isinstance(reason, socket.timeout) or "timed out" in str(reason)
            raise NetworkError("network error talking to %s: %s" % (scrub_url(url), type(reason).__name__),
                               timeout=is_timeout)
        if self.clock is not None:
            self.clock.observe(dict((k.lower(), v) for k, v in hdrs).get("date"))
        self._log(method, url, status, hdrs)
        return HTTPResponse(status, reason, hdrs, data, url)

    def _log(self, method, url, status, headers):
        if not self.debug:
            return
        line = "http: %s %s -> %s" % (method, scrub_url(url), status if status is not None else "no response")
        hs = allowed_headers(headers)
        if hs:
            line += " [" + ", ".join("%s: %s" % kv for kv in hs) + "]"
        self.debug(REDACTOR.redact(line))


class Clock(object):
    """Holds the Date header of the first GitHub response in this run."""

    def __init__(self):
        self.first_date = None  # datetime (UTC) or None
        self.seen = False

    def observe(self, date_header):
        if self.seen:
            return
        self.seen = True
        if not date_header:
            return
        try:
            dt = email.utils.parsedate_to_datetime(date_header)
        except (TypeError, ValueError, IndexError):
            dt = None
        if dt is not None and dt.tzinfo is None:
            dt = None
        self.first_date = dt


# ---------------------------------------------------------------- children

class ChildResult(object):
    def __init__(self, returncode, stdout, stderr, timed_out, elapsed):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        self.timed_out = timed_out
        self.elapsed = elapsed


def child_env(base=None):
    """A copy of the environment without key-log and debug variables."""
    env = dict(os.environ if base is None else base)
    for k in STRIP_CHILD_ENV:
        env.pop(k, None)
    return env


GROUP_TERM_GRACE = 2.0
DRAIN_LIMIT = 2.0


def _signal_group(pgid, sig):
    """Signal a process group. False once the group no longer exists."""
    try:
        os.killpg(pgid, sig)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        # A member we may not signal (for example one running as another
        # user); the group still exists.
        return True
    except OSError:
        return False


def _kill_group(proc, pgid):
    """Stop the child's whole process group and reap the leader.

    SIGTERM goes to the group recorded at start. After the grace period
    SIGKILL goes to the same group whether or not the leader has exited,
    because a member that ignores SIGTERM can outlive its leader. The
    leader's return code is never taken as proof that the group stopped.
    Processes that left the group (a new session of their own) are out of
    reach; the Proof records that limit.
    """
    _signal_group(pgid, signal.SIGTERM)
    end = time.monotonic() + GROUP_TERM_GRACE
    while time.monotonic() < end:
        if proc.poll() is not None and not _signal_group(pgid, 0):
            break
        time.sleep(0.05)
    _signal_group(pgid, signal.SIGKILL)
    try:
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        pass


def _drain(proc):
    """Collect what is left on the pipes, but never wait on them for long."""
    try:
        return proc.communicate(timeout=DRAIN_LIMIT)
    except (subprocess.TimeoutExpired, ValueError, OSError):
        for f in (proc.stdin, proc.stdout, proc.stderr):
            try:
                if f is not None:
                    f.close()
            except OSError:
                pass
        return b"", b""


# Every place gh-img starts a child goes through run_child; tests replace
# CHILD_RUNNER to record argv and simulate timeouts.
def run_child(argv, input=None, timeout=60.0, pass_fds=(), env=None, cwd=None):
    if not argv or not all(isinstance(a, str) for a in argv):
        raise ValueError("argv must be a list of strings")
    start = time.monotonic()
    stdin = subprocess.PIPE if input is not None else subprocess.DEVNULL
    try:
        proc = subprocess.Popen(
            argv, stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True, pass_fds=tuple(pass_fds), close_fds=True,
            env=child_env(env), cwd=cwd)
    except OSError as e:
        return ChildResult(None, b"", ("cannot start %s: %s" % (os.path.basename(argv[0]), type(e).__name__)).encode(),
                           False, time.monotonic() - start)
    try:
        pgid = os.getpgid(proc.pid)
    except OSError:
        pgid = proc.pid  # start_new_session makes the child its group's leader
    timed_out = False
    try:
        out, err = proc.communicate(input=input, timeout=max(0.1, timeout))
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_group(proc, pgid)
        out, err = _drain(proc)
    except BaseException:
        # An interrupt or a converted SIGTERM: stop and reap the child's
        # group so it is not orphaned, then let the caller decide.
        _kill_group(proc, pgid)
        _drain(proc)
        raise
    if proc.returncode is None:
        _kill_group(proc, pgid)
    return ChildResult(proc.returncode, out or b"", err or b"", timed_out, time.monotonic() - start)


CHILD_RUNNER = [run_child]


def child(argv, **kw):
    return CHILD_RUNNER[0](argv, **kw)


def disable_core_dumps():
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        return True
    except (ImportError, ValueError, OSError):
        return False
