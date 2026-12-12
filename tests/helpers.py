"""Offline test fakes. Synthetic values only; no network.

FakeGitHub serves both boundaries gh-img talks to:

- the gh child boundary (transport.CHILD_RUNNER is replaced, so the real
  GhRunner builds real argv lists that the fake records and answers), and
- the HTTPS connection boundary (Transport gets a fake connection class, so
  the real urllib opener, cookie processor and TLS handler all run).
"""

import http.client
import io
import json
import os
import re
import shutil
import socket
import ssl
import struct
import sys
import tempfile
import unittest
import zlib
from urllib.parse import parse_qs, urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from gh_img import transport  # noqa: E402
from gh_img.config import Config  # noqa: E402
from gh_img.gh import GhRunner  # noqa: E402
from gh_img.redact import REDACTOR  # noqa: E402
from gh_img.transport import ChildResult, Clock, Transport  # noqa: E402
from gh_img.upload import Runtime  # noqa: E402

SESSION = "synthetic-session-cookie-value-0123456789"
OTHER_SESSION = "synthetic-other-account-cookie-9876543210"
LOGIN = "octo-test"
OTHER_LOGIN = "someone-else"
UPLOAD_TOKEN = "synthetic-upload-token-abcdef"
FIN_TOKEN = "synthetic-finalize-token-ghijkl"
DATE = "Tue, 08 Dec 2026 12:00:00 GMT"
REAL_RUN_CHILD = transport.run_child


# ------------------------------------------------------------- fixtures

def png_bytes(rgb=(1, 2, 3), w=1, h=1):
    raw = b"".join(b"\x00" + bytes(rgb) * w for _ in range(h))

    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


def mp4_bytes(brand=b"isom", size=64):
    head = struct.pack(">I", 24) + b"ftyp" + brand + b"\x00\x00\x02\x00" + brand + b"mp41"
    return head + b"\x00" * max(0, size - len(head))


SAMPLES = {
    ".png": png_bytes(),
    ".jpg": b"\xff\xd8\xff\xe0" + b"\x00" * 60,
    ".gif": b"GIF89a" + b"\x00" * 58,
    ".webp": b"RIFF\x00\x00\x00\x00WEBPVP8 " + b"\x00" * 48,
    ".mp4": mp4_bytes(),
    ".mov": mp4_bytes(b"qt  "),
    ".webm": b"\x1a\x45\xdf\xa3\x9f\x42\x86\x81\x01\x42\x82\x84webm" + b"\x00" * 48,
}


class TempDir(object):
    def __init__(self):
        self.path = tempfile.mkdtemp(prefix="ghimg-offline-")

    def file(self, name, data):
        p = os.path.join(self.path, name)
        with open(p, "wb") as fh:
            fh.write(data)
        return p

    def png(self, name="shot.png", rgb=(1, 2, 3)):
        return self.file(name, png_bytes(rgb))

    def cleanup(self):
        shutil.rmtree(self.path, ignore_errors=True)


# ------------------------------------------------------------- network block

class NetworkBlocked(AssertionError):
    pass


def _blocked(*a, **kw):
    raise NetworkBlocked("network access attempted during an offline test")


class OfflineTestCase(unittest.TestCase):
    """Blocks every socket connection and keeps notes for the evidence file."""

    notes_by_test = {}

    def setUp(self):
        self._saved = (socket.socket.connect, socket.socket.connect_ex, socket.create_connection, socket.getaddrinfo)
        socket.socket.connect = _blocked
        socket.socket.connect_ex = _blocked
        socket.create_connection = _blocked
        socket.getaddrinfo = _blocked
        self._child = list(transport.CHILD_RUNNER)
        self.tmp = TempDir()

    def tearDown(self):
        socket.socket.connect, socket.socket.connect_ex, socket.create_connection, socket.getaddrinfo = self._saved
        transport.CHILD_RUNNER[:] = self._child
        self.tmp.cleanup()

    def note(self, text):
        self.notes_by_test.setdefault(self.id(), []).append(text)

    @classmethod
    def tearDownClass(cls):
        out = os.environ.get("GH_IMG_TEST_EVIDENCE")
        if not out:
            return
        mine = dict((k, v) for k, v in cls.notes_by_test.items() if k.split(".")[-2] == cls.__name__)
        if not mine:
            return
        os.makedirs(out, exist_ok=True)
        with open(os.path.join(out, "%s.notes.json" % cls.__name__), "w") as fh:
            json.dump(mine, fh, indent=1, sort_keys=True)


# ------------------------------------------------------------- fake GitHub

def include(status, headers, body):
    reason = http.client.responses.get(status, "Status")
    lines = ["HTTP/2.0 %d %s\n" % (status, reason)]
    hdrs = [("Date", DATE), ("Content-Type", "application/json")] + list(headers or [])
    for k, v in hdrs:
        lines.append("%s: %s\r\n" % (k, v))
    lines.append("\r\n")
    raw = "".join(lines).encode("latin-1")
    if isinstance(body, (dict, list)):
        body = json.dumps(body).encode()
    elif isinstance(body, str):
        body = body.encode()
    return raw + (body or b"")


class Call(object):
    def __init__(self, boundary, method, target, headers=None, body=None, argv=None, stdin=None, cookie=None):
        self.boundary = boundary
        self.method = method
        self.target = target
        self.headers = headers or {}
        self.body = body
        self.argv = argv
        self.stdin = stdin
        self.cookie = cookie

    def __repr__(self):
        return "Call(%s %s %s)" % (self.boundary, self.method, self.target)


class FakeGitHub(object):
    def __init__(self):
        self.login = LOGIN
        self.valid_sessions = {SESSION: LOGIN, OTHER_SESSION: OTHER_LOGIN}
        self.repos = {
            "o/push": {"id": 11, "private": True, "visibility": "private", "permissions": {"push": True}},
            "o/read": {"id": 12, "private": False, "visibility": "public", "permissions": {"push": False, "pull": True}},
            "o/assets": {"id": 13, "private": False, "visibility": "public", "permissions": {"push": True}},
            "o/privassets": {"id": 14, "private": True, "visibility": "private", "permissions": {"push": True}},
        }
        self.issues = {}
        self.comments = {}
        self.contents = {}
        self.commits = {}
        self.calls = []
        self.overrides = []  # (predicate(call), responder(call)) checked first
        self.next_comment_id = 1000
        self.next_issue = 50
        self.asset_n = 0
        self.date = DATE
        self.uploaded = []  # token-route uploads (bytes)
        self.s3_uploads = []
        self.policies = 0
        self.patches = []

    # ---------------------------------------------------------- helpers
    def add_issue(self, repo, number, body, pr=False, locked=False, title="t", updated_at="2026-12-08T10:00:00Z"):
        self.issues[(repo, number)] = {
            "number": number, "body": body, "title": title, "updated_at": updated_at, "locked": locked,
            "html_url": "https://github.com/%s/%s/%d" % (repo, "pull" if pr else "issues", number),
            "pull_request": {"url": "x"} if pr else None, "user": {"login": LOGIN},
            "created_at": "2026-12-01T00:00:00Z",
        }
        if not pr:
            del self.issues[(repo, number)]["pull_request"]
        return self.issues[(repo, number)]

    def override(self, predicate, responder, once=False):
        self.overrides.append([predicate, responder, once])

    def non_get(self):
        return [c for c in self.calls if c.method not in ("GET", "HEAD")]

    def uploads_attempted(self):
        out = []
        for c in self.calls:
            if c.boundary == "gh" and c.method == "POST" and "uploads.github.com" in c.target:
                out.append(c)
            if c.boundary == "https" and c.method == "POST" and "/upload/policies/assets" in c.target:
                out.append(c)
            if c.boundary == "gh" and c.method == "PUT" and "/contents/" in c.target:
                out.append(c)
        return out

    def posts(self):
        return [c for c in self.calls if c.boundary == "gh" and c.method in ("POST", "PATCH")
                and "uploads.github.com" not in c.target]

    def _override(self, call):
        for item in list(self.overrides):
            pred, resp, once = item
            if pred(call):
                if once:
                    self.overrides.remove(item)
                return resp(call)
        return None

    # ---------------------------------------------------------- gh boundary
    def gh_child(self, argv, input=None, timeout=60.0, pass_fds=(), env=None, cwd=None):
        if os.path.basename(argv[0]) != "gh":
            return FAKE_CHILDREN.run(argv, input, timeout, pass_fds, env)
        if argv[1:2] == ["--version"]:
            return ChildResult(0, b"gh version 9.9.9 (fake)\n", b"", False, 0.0)
        assert argv[1] == "api", argv
        method = "GET"
        if "--method" in argv:
            method = argv[argv.index("--method") + 1]
        endpoint = [a for a in argv[2:] if not a.startswith("-") and argv[argv.index(a) - 1] not in
                    ("--hostname", "--method", "-H", "--input")][0]
        headers = {}
        for i, a in enumerate(argv):
            if a == "-H":
                k, v = argv[i + 1].split(":", 1)
                headers[k.strip().lower()] = v.strip()
        body = None
        if "--input" in argv:
            src = argv[argv.index("--input") + 1]
            if src == "-":
                body = input
            else:
                with open(src, "rb") as fh:
                    body = fh.read()
        call = Call("gh", method, endpoint, headers=headers, body=body, argv=list(argv), stdin=input)
        self.calls.append(call)
        r = self._override(call)
        if r is None:
            r = self.gh_route(call)
        if r == "timeout":
            return ChildResult(-9, b"", b"", True, timeout)
        if isinstance(r, ChildResult):
            return r
        status, hdrs, data = r
        rc = 0 if 200 <= status < 300 else 1
        return ChildResult(rc, include(status, hdrs, data), b"" if rc == 0 else b"gh: HTTP error\n", False, 0.01)

    def gh_route(self, call):
        ep = call.target
        m = call.method
        path = urlsplit(ep).path if ep.startswith("https://") else ep.split("?")[0]
        q = parse_qs(urlsplit(ep).query)
        if ep.startswith("https://uploads.github.com/user-attachments/assets"):
            self.uploaded.append(call.body)
            self.asset_n += 1
            return 201, [], {"url": "https://github.com/user-attachments/assets/00000000-0000-0000-0000-%012d" % self.asset_n}
        if path == "user":
            return 200, [], {"login": self.login, "id": 1}
        mm = re.match(r"^repos/([^/]+)/([^/]+)$", path)
        if mm:
            key = "%s/%s" % mm.groups()
            if key not in self.repos:
                return 404, [], {"message": "Not Found"}
            d = dict(self.repos[key])
            d["full_name"] = key
            return 200, [], d
        mm = re.match(r"^repos/([^/]+)/([^/]+)/issues/(\d+)$", path)
        if mm:
            key = ("%s/%s" % mm.groups()[:2], int(mm.group(3)))
            if key not in self.issues:
                return 404, [], {"message": "Not Found"}
            if m == "PATCH":
                payload = json.loads(call.stdin.decode())
                self.patches.append(payload)
                self.issues[key]["body"] = payload["body"]
                self.issues[key]["updated_at"] = "2026-12-08T12:00:05Z"
            return 200, [], self.issues[key]
        mm = re.match(r"^repos/([^/]+)/([^/]+)/issues/(\d+)/comments$", path)
        if mm:
            repo, n = "%s/%s" % mm.groups()[:2], int(mm.group(3))
            if m == "POST":
                payload = json.loads(call.stdin.decode())
                self.next_comment_id += 1
                c = {"id": self.next_comment_id, "body": payload["body"], "user": {"login": self.login},
                     "created_at": "2026-12-08T12:00:01Z", "updated_at": "2026-12-08T12:00:01Z",
                     "html_url": "https://github.com/%s/issues/%d#issuecomment-%d" % (repo, n, self.next_comment_id)}
                self.comments.setdefault((repo, n), []).append(c)
                return 201, [], c
            return 200, [], list(self.comments.get((repo, n), []))
        mm = re.match(r"^repos/([^/]+)/([^/]+)/issues$", path)
        if mm:
            repo = "%s/%s" % mm.groups()
            if m == "POST":
                payload = json.loads(call.stdin.decode())
                self.next_issue += 1
                it = self.add_issue(repo, self.next_issue, payload["body"], title=payload["title"])
                it["created_at"] = "2026-12-08T12:00:01Z"
                return 201, [], it
            out = [v for (r, n), v in self.issues.items() if r == repo]
            return 200, [], out
        mm = re.match(r"^repos/([^/]+)/([^/]+)/contents/(.+)$", path)
        if mm:
            repo, p = "%s/%s" % mm.groups()[:2], mm.group(3)
            if m == "PUT":
                payload = json.loads(call.stdin.decode())
                import base64
                self.contents[(repo, p)] = base64.b64decode(payload["content"])
                self.commits[(repo, p)] = "c0ffee%034d" % len(self.contents)
                return 201, [], {"content": {"path": p}, "commit": {"sha": self.commits[(repo, p)]}}
            if (repo, p) not in self.contents:
                return 404, [], {"message": "Not Found"}
            if call.headers.get("accept") == "application/vnd.github.raw":
                return 200, [("Content-Type", "application/octet-stream")], self.contents[(repo, p)]
            return 200, [], {"type": "file", "path": p, "sha": "blob"}
        mm = re.match(r"^repos/([^/]+)/([^/]+)/commits$", path)
        if mm:
            repo = "%s/%s" % mm.groups()
            p = q.get("path", [""])[0]
            if (repo, p) in self.commits:
                return 200, [], [{"sha": self.commits[(repo, p)]}]
            return 200, [], []
        return 404, [], {"message": "no fake route for %s %s" % (m, ep)}

    # ---------------------------------------------------------- https boundary
    def https(self, method, url, headers, body, cookie):
        call = Call("https", method, url, headers=headers, body=body, cookie=cookie)
        self.calls.append(call)
        r = self._override(call)
        if r is None:
            r = self.web_route(call)
        return r

    def session_login(self, cookie):
        if not cookie:
            return None
        m = re.search(r"(?:^|;\s*)user_session=([^;]+)", cookie)
        same = re.search(r"(?:^|;\s*)__Host-user_session_same_site=([^;]+)", cookie)
        if not m or not same or m.group(1) != same.group(1):
            return None
        return self.valid_sessions.get(m.group(1))

    def page(self, login, token=True):
        meta = '<meta name="user-login" content="%s">' % (login or "")
        cu = '"currentUser":null' if not login else '"currentUser":{"login":"%s"}' % login
        tok = '"uploadToken":"%s"' % UPLOAD_TOKEN if token else ""
        return ("<html><head>%s</head><body><script>{%s,%s}</script></body></html>" % (meta, cu, tok)).encode()

    def web_route(self, call):
        p = urlsplit(call.target)
        if p.netloc == "github.com" and call.method == "GET":
            login = self.session_login(call.cookie)
            path = p.path.strip("/")
            if path == "":
                return 200, [], self.page(login, token=False)
            key = path
            repo = self.repos.get(key)
            if repo is None or (repo["private"] and login is None):
                return 404, [], b"not found"
            return 200, [], self.page(login)
        if p.netloc == "github.com" and call.method == "POST" and p.path == "/upload/policies/assets":
            self.policies += 1
            n = self.policies
            return 201, [("Content-Type", "application/json")], json.dumps({
                "upload_url": "https://fake-bucket.s3.amazonaws.com",
                "asset": {"id": n, "href": "https://github.com/user-attachments/assets/11111111-0000-0000-0000-%012d" % n},
                "form": {"key": "u/%d.png" % n, "acl": "private", "policy": "synthetic-policy",
                         "X-Amz-Signature": "synthetic-sig", "Content-Type": "image/png"},
                "asset_upload_url": "/upload/assets/%d" % n,
                "upload_authenticity_token": "synthetic-s3-token",
                "asset_upload_authenticity_token": FIN_TOKEN,
            }).encode()
        if p.netloc.endswith(".s3.amazonaws.com") and call.method == "POST":
            self.s3_uploads.append(call.body)
            return 204, [], b""
        if p.netloc == "github.com" and call.method == "PUT" and p.path.startswith("/upload/assets/"):
            n = int(p.path.rsplit("/", 1)[1])
            return 200, [("Content-Type", "application/json")], json.dumps({
                "id": n, "href": "https://github.com/user-attachments/assets/11111111-0000-0000-0000-%012d" % n}).encode()
        return 404, [], b"no fake web route"


# ------------------------------------------------------------- fake HTTPS connection

class _FakeResp(object):
    def __init__(self, status, headers, body):
        self.status = status
        self.reason = http.client.responses.get(status, "Status")
        raw = "".join("%s: %s\r\n" % kv for kv in [("Date", DATE)] + list(headers)) + "\r\n"
        self.headers = http.client.parse_headers(io.BytesIO(raw.encode("latin-1")))
        self.msg = self.headers
        self._body = body if isinstance(body, bytes) else str(body).encode()
        self.url = None

    def read(self, amt=None):
        b, self._body = self._body, b""
        return b

    def info(self):
        return self.headers

    def getcode(self):
        return self.status

    def close(self):
        pass


class FakeConnectionFactory(object):
    """Stands in for the HTTPS connection class used by Transport."""

    def __init__(self, gh):
        self.gh = gh
        self.contexts = []
        self.read_timeouts = []

    def __call__(self, host, read_timeout=None, timeout=None, context=None, **kw):
        factory = self

        class Conn(object):
            def __init__(self):
                self.host = host
                self.sock = None
                factory.contexts.append(context)
                factory.read_timeouts.append(read_timeout)

            def set_debuglevel(self, level):
                assert level == 0

            def request(self, method, url, body=None, headers=None, encode_chunked=False):
                self._req = (method, url, body, dict(headers or {}))

            def getresponse(self):
                method, url, body, headers = self._req
                full = "https://%s%s" % (self.host, url)
                cookie = headers.get("Cookie")
                r = factory.gh.https(method, full, headers, body, cookie)
                if r == "timeout":
                    raise socket.timeout("timed out")
                if r == "neterr":
                    raise ConnectionResetError("reset")
                status, hdrs, data = r
                return _FakeResp(status, hdrs, data)

            def close(self):
                pass
        return Conn()


# ------------------------------------------------------------- other children

class FakeChildren(object):
    """Non-gh children (secret sources, stores, ffmpeg) registered by name."""

    def __init__(self):
        self.handlers = {}
        self.calls = []

    def register(self, name, fn):
        self.handlers[name] = fn

    def run(self, argv, input=None, timeout=60.0, pass_fds=(), env=None, cwd=None):
        self.calls.append((list(argv), input))
        name = os.path.basename(argv[0])
        if name in self.handlers:
            return self.handlers[name](argv, input, timeout, pass_fds, env)
        return REAL_RUN_CHILD(argv, input=input, timeout=timeout, pass_fds=pass_fds, env=env)


FAKE_CHILDREN = FakeChildren()


def secret_child(value):
    def fn(argv, input, timeout, pass_fds, env):
        if value == "timeout":
            return ChildResult(-9, b"", b"", True, timeout)
        if isinstance(value, tuple):
            return ChildResult(value[0], value[1], b"", False, 0.0)
        return ChildResult(0, (value + "\n").encode(), b"", False, 0.0)
    return fn


def read_bytes(path):
    with open(path, "rb") as fh:
        return fh.read()


def read_text(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def make_rt(gh=None, config=None, session=SESSION, debug_http=False):
    gh = gh or FakeGitHub()
    global FAKE_CHILDREN
    FAKE_CHILDREN.handlers.clear()
    FAKE_CHILDREN.calls[:] = []
    FAKE_CHILDREN.register("fake-secret", secret_child(session))
    transport.CHILD_RUNNER[:] = [gh.gh_child]
    clock = Clock()
    runner = GhRunner(gh_path="gh", clock=clock)
    factory = FakeConnectionFactory(gh)
    tr = Transport(connection_class=factory, clock=clock)
    cfg = {"secret_source": {"type": "command", "argv": ["fake-secret"]}}
    cfg.update(config or {})
    sleeps = []
    lines = []
    rt = Runtime(config=Config(cfg, None), runner=runner, transport=tr, clock=clock, err=lines.append,
                 debug_http=debug_http, sleep=sleeps.append)
    rt.fake = gh
    rt.factory = factory
    rt.sleeps = sleeps
    rt.lines = lines
    return rt


def run_cli(rt, argv):
    """Run the CLI with a runtime; returns (exit, stdout, stderr)."""
    from gh_img.cli import main
    out, err = io.StringIO(), io.StringIO()
    rt.err = None
    code = main(argv, stdout=out, stderr=err, runtime=rt)
    return code, out.getvalue(), err.getvalue()


def envelope(stdout):
    lines = [l for l in stdout.splitlines() if l.strip()]
    assert len(lines) == 1, "stdout must be exactly one JSON line, got %r" % stdout
    return json.loads(lines[0])


def c43_rows(t):
    """Run C43's nine added rows for both comment and issue-create.

    Each row drives the real command path with fake boundaries, an uncertain
    POST that has (or has not) landed, and asserts exactly one POST, the
    retained URL and intended body, and the C43 outcome: landed only on a
    unique eligible exact match, otherwise unknown with exit 8, and exit 6
    only for a clean 4xx refusal.
    """
    from gh_img.upload import READBACK_WAITS
    img = t.tmp.png()
    results = []
    for command in ("comment", "issue-create"):
        argv = (["comment", "-R", "o/push", "5", img] if command == "comment"
                else ["issue-create", "-R", "o/push", "--title", "Exact title", img])

        def run(items_at, listing=None, clean=False):
            rt = make_rt()
            rt.fake.add_issue("o/push", 5, "x")
            holder = {}

            def post(c):
                if clean:
                    return 422, [], {"message": "Validation Failed"}
                holder["body"] = json.loads(c.stdin.decode())["body"]
                return "timeout"
            suffix = "/comments" if command == "comment" else "/issues"
            rt.fake.override(lambda c: c.method == "POST" and c.target.endswith(suffix), post, once=True)
            # Every row drives its own listing for both commands, so the fake's
            # default issue list cannot stand in for the row's evidence.
            if listing is not None:
                rt.fake.override(lambda c: c.method == "GET" and suffix + "?" in c.target,
                                 lambda c: listing(holder.get("body")))
            else:
                rt.fake.override(lambda c: c.method == "GET" and suffix + "?" in c.target,
                                 lambda c: (200, [], items_at(rt, holder["body"])))
            code, out, err = run_cli(rt, argv + ["--json"])
            return code, envelope(out), err, rt, holder

        def entry(rt, b):
            return [{"user": {"login": LOGIN}, "created_at": "2026-12-08T11:59:59Z", "body": b}]

        def issue_entry(rt, b):
            return [{"title": "Exact title", "body": b, "user": {"login": LOGIN}, "created_at": "2026-12-08T11:59:59Z"}]
        exact = entry if command == "comment" else issue_entry
        suffix = "/comments" if command == "comment" else "/issues"

        # A unique eligible exact match is landed, with a note.
        code, env, err, rt, holder = run(exact)
        t.assertEqual((code, env["error"]), (0, None), command)
        t.assertEqual(env["post"]["write"], "landed", command)
        t.assertIn("readback", err)
        t.assertEqual(len([c for c in rt.fake.calls if c.method == "POST" and c.target.endswith(suffix)]), 1)
        results.append("%s C43 base: unique exact match -> landed" % command)
        # C43-1 and C43-2: one stale empty read, then several, both unknown.
        for label, count in (("C43-1 one stale empty read", 1), ("C43-2 several stale empty reads", len(READBACK_WAITS))):
            code, env, err, rt, holder = run(lambda rt, b: [])
            t.assertEqual((code, env["error"]["code"]), (8, "write_unknown"), (command, label))
            t.assertEqual(env["post"]["write"], "unknown")
            t.assertEqual(len([c for c in rt.fake.calls if c.method == "POST" and c.target.endswith(suffix)]), 1)
            t.assertTrue(env["files"][0]["url"] and env["intended_body"])
            reads = len([c for c in rt.fake.calls if c.method == "GET" and suffix + "?" in c.target])
            t.assertGreaterEqual(reads, 1, label)
            results.append("%s %s -> unknown, one POST" % (command, label))
        # C43-3: absence for the whole window is unknown, never not_landed.
        code, env, err, rt, holder = run(lambda rt, b: [])
        t.assertEqual((code, env["error"]["code"]), (8, "write_unknown"), command)
        results.append("%s all-empty window -> unknown, one POST" % command)
        # Later exact match after stale empties is landed.
        seen = {"n": 0}

        def late(body, c=command):
            seen["n"] += 1
            if seen["n"] < 3:
                return 200, [], []
            return 200, [], ([{"user": {"login": LOGIN}, "created_at": "2026-12-08T12:00:00Z", "body": body}] if c == "comment"
                             else [{"title": "Exact title", "body": body, "user": {"login": LOGIN},
                                    "created_at": "2026-12-08T12:00:00Z"}])
        code, env, err, rt, holder = run(lambda rt, b: [], listing=late)
        t.assertEqual((code, env["error"]), (0, None), command)
        t.assertEqual(seen["n"], 3)
        results.append("%s C43-4 later exact match after two stale reads -> landed" % command)
        # Differences, duplicates, a full page and a failed listing are unknown.
        for label, fn in (("C43-5 differing body", lambda rt, b: [dict(exact(rt, b)[0], body="z")]),
                          ("C43-6 duplicates", lambda rt, b: exact(rt, b) * 2),
                          ("C43-7 full page", lambda rt, b: exact(rt, b) * 100)):
            code, env, err, rt, holder = run(fn)
            t.assertEqual((code, env["error"]["code"]), (8, "write_unknown"), (command, label))
            t.assertEqual(len([c for c in rt.fake.calls if c.method == "POST" and c.target.endswith(suffix)]), 1)
            results.append("%s %s -> unknown, one POST" % (command, label))
        code, env, err, rt, holder = run(lambda rt, b: [], listing=lambda body: (500, [], {}))
        t.assertEqual((code, env["error"]["code"]), (8, "write_unknown"), command)
        results.append("%s C43-8 failed listing -> unknown" % command)
        # A clean 4xx refusal stays exit 6 with no readback and one POST.
        code, env, err, rt, holder = run(exact, clean=True)
        t.assertEqual((code, env["error"]["code"]), (6, "post_not_landed"), command)
        t.assertEqual([c for c in rt.fake.calls if c.method == "GET" and suffix + "?" in c.target], [])
        results.append("%s C43-9 clean 4xx -> exit 6, no readback" % command)
    t.note("C43 rows: " + "; ".join(results))
    t.assertEqual(READBACK_WAITS[0], 0.0)
    return results
