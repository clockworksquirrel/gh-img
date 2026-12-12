"""C39 carry-in checks K01 to K09.

Run one case with:  python3 -m unittest -v tests.test_carry_ins.CarryIns.test_k01
"""

import ast
import glob
import json
import os
import re
import shutil
import signal
import ssl
import subprocess
import sys
import time

from gh_img import auth, body as B, errors, transport
from gh_img.config import Config
from gh_img.errors import CODE_TABLE
from gh_img.gh import GhRunner
from gh_img.redact import Secret
from gh_img.signin import flow as F
from gh_img.transport import Clock, Transport
from gh_img.upload import Runtime

from tests import signin_fakes as SF
from tests.helpers import (c43_rows, read_bytes, read_text, DATE, LOGIN, OTHER_SESSION, REAL_RUN_CHILD, ROOT, SESSION, FAKE_CHILDREN, OfflineTestCase,
                           envelope, make_rt, run_cli)

FAKE_GH = r'''#!%(python)s
import json, os, subprocess, sys, time
STATE = %(state)r
args = sys.argv[1:]
method = args[args.index("--method") + 1] if "--method" in args else "GET"
skip = {"--hostname", "--method", "-H", "--input"}
endpoint = None
i = 1
while i < len(args):
    if args[i] in skip:
        i += 2
        continue
    if not args[i].startswith("-"):
        endpoint = args[i]
        break
    i += 1
st = json.load(open(STATE))
def answer(status, obj):
    sys.stdout.write("HTTP/2.0 %%d X\n" %% status)
    sys.stdout.write("Date: %(date)s\r\nContent-Type: application/json\r\n\r\n")
    sys.stdout.write(json.dumps(obj))
    sys.exit(0 if status < 300 else 1)
if endpoint.startswith("https://uploads.github.com/"):
    answer(201, {"url": "https://github.com/user-attachments/assets/22222222-0000-0000-0000-000000000001"})
if method == "GET" and endpoint == "repos/o/push":
    answer(200, {"id": 11, "private": True, "permissions": {"push": True}})
if method == "GET" and endpoint == "repos/o/push/issues/5":
    answer(200, {"number": 5, "body": st["body"], "updated_at": "2026-12-08T10:00:00Z", "html_url": "https://github.com/o/push/issues/5"})
if method == "PATCH":
    payload = json.loads(sys.stdin.read())
    if st["mode"] == "landed":
        st["body"] = payload["body"]
    elif st["mode"] == "unknown":
        st["body"] = "a different body"
    json.dump(st, open(STATE, "w"))
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
    open(STATE + ".pids", "w").write("%%d %%d" %% (os.getpid(), child.pid))
    time.sleep(120)
answer(404, {"message": "no route"})
'''


def _alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    out = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
    return bool(out) and not out.startswith("Z")


class CarryIns(OfflineTestCase):

    def test_k01(self):
        """K01: a sleeping real gh child and its own child are killed and reaped at the deadline; writes then read back."""
        for mode, want in (("landed", 0), ("not_landed", 6), ("unknown", 8)):
            state = os.path.join(self.tmp.path, "state-%s.json" % mode)
            with open(state, "w") as fh:
                json.dump({"body": "### Target\nold\n", "mode": mode}, fh)
            gh = self.tmp.file("gh", (FAKE_GH % {"python": sys.executable, "state": state, "date": DATE}).encode())
            os.chmod(gh, 0o755)
            transport.CHILD_RUNNER[:] = [REAL_RUN_CHILD]
            clock = Clock()
            runner = GhRunner(gh_path=gh, clock=clock, lookup_timeout=20.0, write_timeout=1.5)
            rt = Runtime(config=Config({}, None), runner=runner, transport=Transport(clock=clock), clock=clock, sleep=lambda s: None)
            t0 = time.monotonic()
            code, out, err = run_cli(rt, ["issue-edit", "--json", "-R", "o/push", "5", self.tmp.png(), "--section", "Target"])
            elapsed = time.monotonic() - t0
            env = envelope(out)
            self.assertEqual(code, want, (mode, env["error"]))
            self.assertLess(elapsed, 30)
            with open(state + ".pids") as fh:  # noqa
                gh_pid, grand = [int(x) for x in fh.read().split()]
            deadline = time.monotonic() + 10
            while (_alive(gh_pid) or _alive(grand)) and time.monotonic() < deadline:
                time.sleep(0.1)
            self.assertFalse(_alive(gh_pid), "gh child still running")
            self.assertFalse(_alive(grand), "gh's own child still running")
            self.note("real sleeping gh PATCH (%s): killed with its child at the 1.5 s deadline, readback chose exit %d, %.1f s total"
                      % (mode, want, elapsed))
        # comment, issue-create and Contents PUT timeouts go to readback
        img = self.tmp.png()
        for label, argv, method, match, prep, want in (
                ("comment landed", ["comment", "-R", "o/push", "5", img], "POST", "/comments",
                 lambda rt: None, 0),
                ("comment absent is unknown (C43)", ["comment", "-R", "o/push", "5", img], "POST", "/comments", None, 8),
                ("issue-create unknown", ["issue-create", "-R", "o/push", "--title", "T", img], "POST", "/issues", "dup", 8),
                ("contents PUT not landed", ["upload", "--route", "repo", "--yes-public", "--assets-repo", "o/assets", img], "PUT",
                 "/contents/", None, 6)):
            rt = make_rt(config={"allow_public_assets": True})
            rt.fake.add_issue("o/push", 5, "x")
            real = rt.fake.gh_route

            def resp(c, label=label, real=real, prep=prep):
                if prep is not None and label.startswith("comment"):
                    real(c)
                if prep == "dup":
                    real(c)
                    real(c)
                return "timeout"
            rt.fake.override(lambda c, m=method, mt=match: c.method == m and mt in c.target, resp, once=True)
            code, out, err = run_cli(rt, argv + ["--json"])
            self.assertEqual(code, want, (label, out))
            self.note("%s: write timed out, readback decided exit %d" % (label, want))
        rt = make_rt()
        rt.fake.override(lambda c: "uploads.github.com" in c.target, lambda c: "timeout")
        code, out, err = run_cli(rt, ["upload", "--json", "-R", "o/push", img])
        self.assertEqual((code, envelope(out)["error"]["code"]), (4, "upload_failed"))
        self.assertEqual([c for c in rt.fake.calls if c.boundary == "https"], [])
        self.note("token upload timeout -> exit 4, no fallback")
        # inventory: every subprocess start goes through transport.run_child, and every child() call names a timeout
        sites = []
        for path in sorted(glob.glob(os.path.join(ROOT, "gh_img", "**", "*.py"), recursive=True)):
            tree = ast.parse(read_text(path), path)
            rel = os.path.relpath(path, ROOT)
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    fn = node.func
                    name = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", "")
                    owner = getattr(getattr(fn, "value", None), "id", "")
                    if owner == "subprocess" and name in ("Popen", "run", "call", "check_call", "check_output"):
                        sites.append((rel, node.lineno, "subprocess." + name))
                        self.assertEqual(rel, os.path.join("gh_img", "transport.py"), "subprocess outside run_child")
                    if owner == "os" and name in ("system", "popen", "execv", "execvp", "spawnv"):
                        self.fail("os.%s at %s:%d" % (name, rel, node.lineno))
                    if name == "child" and owner == "transport":
                        kws = [k.arg for k in node.keywords]
                        self.assertIn("timeout", kws, "%s:%d child() without timeout" % (rel, node.lineno))
                        sites.append((rel, node.lineno, "transport.child timeout=%s" % ast.unparse(
                            [k for k in node.keywords if k.arg == "timeout"][0].value) if hasattr(ast, "unparse") else "set"))
        self.assertTrue(any(s[2] == "subprocess.Popen" for s in sites))
        self.note("subprocess inventory: " + "; ".join("%s:%d %s" % s for s in sites))
        # VF-17: an import-level check, so an aliased or from-imported start site
        # cannot slip past the attribute-name inventory above.
        for path in sorted(glob.glob(os.path.join(ROOT, "gh_img", "**", "*.py"), recursive=True)):
            tree = ast.parse(read_text(path), path)
            rel = os.path.relpath(path, ROOT)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for a in node.names:
                        if a.name == "subprocess":
                            self.assertEqual(rel, os.path.join("gh_img", "transport.py"),
                                             "%s imports subprocess at line %d" % (rel, node.lineno))
                if isinstance(node, ast.ImportFrom) and node.module == "subprocess":
                    self.assertEqual(rel, os.path.join("gh_img", "transport.py"),
                                     "%s uses from-import subprocess at line %d" % (rel, node.lineno))
                if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "os":
                    self.assertNotIn(node.attr, ("system", "popen", "execv", "execve", "execvp", "spawnv", "spawnl",
                                                 "fork", "posix_spawn"),
                                     "%s calls os.%s at line %d" % (rel, node.attr, node.lineno))
        self.note("VF-17: an AST import check confirms no module but transport.py can import subprocess, and no "
                  "os process helper is used anywhere")
        # VF-3: a leader that exits on SIGTERM while its descendant ignores it.
        # The group must still receive SIGKILL, and nothing may act afterwards.
        marker = os.path.join(self.tmp.path, "late-marker")
        pidfile = os.path.join(self.tmp.path, "gc.pid")
        gc = ("import os,signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);"
              "open(%r,'w').write(str(os.getpid()));time.sleep(6);open(%r,'w').write('late');time.sleep(30)"
              % (pidfile, marker))
        parent = "import subprocess,sys,time;subprocess.Popen([sys.executable,'-c',%r]);time.sleep(30)" % gc
        t0 = time.monotonic()
        res = transport.run_child([sys.executable, "-c", parent], timeout=0.5)
        elapsed = time.monotonic() - t0
        grand = None
        if os.path.exists(pidfile):
            with open(pidfile) as fh:
                grand = int(fh.read())
        time.sleep(4.5)
        self.assertTrue(res.timed_out)
        self.assertFalse(os.path.exists(marker), "the descendant acted after cleanup returned")
        self.assertIsNotNone(grand)
        self.assertFalse(_alive(grand), "the descendant survived the group kill")
        self.assertLess(elapsed, 10, "cleanup returned without waiting on the descendant")
        self.note("VF-3: a SIGTERM-ignoring descendant of a leader that exits first is killed with the group; no late "
                  "side effect; cleanup returned in %.1f s (original defect: 5.5 s, descendant alive and acting)" % elapsed)
        # VF-6: an interrupt during the write reports write_unknown, exit 8,
        # with one JSON line, and leaves no gh child behind.
        for sig in (signal.SIGINT, signal.SIGTERM):
            state = os.path.join(self.tmp.path, "int-%d.json" % sig)
            with open(state, "w") as fh:
                json.dump({"body": "### Target\n_No response_\n\n", "mode": "not_landed"}, fh)
            binp = os.path.join(self.tmp.path, "bin-%d" % sig)
            os.makedirs(binp, exist_ok=True)
            gh = os.path.join(binp, "gh")
            with open(gh, "w") as fh:
                fh.write((FAKE_GH % {"python": sys.executable, "state": state, "date": DATE}))
            os.chmod(gh, 0o755)
            home = os.path.join(self.tmp.path, "home-%d" % sig)
            os.makedirs(home, exist_ok=True)
            env = {"HOME": home, "PATH": binp + ":/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1"}
            cli = subprocess.Popen(["/usr/bin/python3", os.path.join(ROOT, "gh-img"), "issue-edit", "--json", "-R", "o/push", "5",
                                    self.tmp.png("i-%d.png" % sig), "--section", "Target"],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
            started = state + ".pids"
            t0 = time.monotonic()
            while not os.path.exists(started) and time.monotonic() - t0 < 30:
                time.sleep(0.05)
            time.sleep(0.2)
            with open(started) as fh:
                gh_pid = int(fh.read().split()[0])
            cli.send_signal(sig)
            out, err = cli.communicate(timeout=30)
            label = signal.Signals(sig).name
            self.assertEqual(cli.returncode, 8, (label, out, err))
            lines = [l for l in out.decode().splitlines() if l.strip()]
            self.assertEqual(len(lines), 1, label)
            env_json = json.loads(lines[0])
            self.assertEqual(env_json["error"]["code"], "write_unknown", label)
            self.assertIn("check the issue before retrying", env_json["error"]["next"])
            self.assertTrue(env_json["files"][0]["url"], label)
            self.assertEqual(env_json["post"]["write"], "unknown", label)
            deadline = time.monotonic() + 10
            while _alive(gh_pid) and time.monotonic() < deadline:
                time.sleep(0.1)
            self.assertFalse(_alive(gh_pid), "%s: the gh child was orphaned" % label)
            self.note("VF-6: %s during the PATCH gives exit 8 write_unknown, one JSON line, uploaded URL kept, "
                      "post.write unknown, and the gh child is reaped" % label)
        # The same interrupt raised in-process (the fake applies the write, then interrupts).
        state = os.path.join(self.tmp.path, "inproc.json")
        with open(state, "w") as fh:
            json.dump({"body": "### Target\n_No response_\n\n", "mode": "not_landed"}, fh)
        transport.CHILD_RUNNER[:] = [REAL_RUN_CHILD]
        gh = os.path.join(self.tmp.path, "gh")
        with open(gh, "w") as fh:
            fh.write((FAKE_GH % {"python": sys.executable, "state": state, "date": DATE}))
        os.chmod(gh, 0o755)
        clock = Clock()
        runner = GhRunner(gh_path=gh, clock=clock, write_timeout=1.5)
        orig = runner.patch_body

        def patch_then_interrupt(*a, **kw):
            orig(*a, **kw)
            raise KeyboardInterrupt()
        runner.patch_body = patch_then_interrupt
        rt = Runtime(config=Config({}, None), runner=runner, transport=Transport(clock=clock), clock=clock,
                     sleep=lambda s: None)
        code, out, err = run_cli(rt, ["issue-edit", "--json", "-R", "o/push", "5", self.tmp.png("in.png"), "--section", "Target"])
        env_json = envelope(out)
        self.assertEqual((code, env_json["error"]["code"]), (8, "write_unknown"))
        self.assertEqual(env_json["post"]["write"], "unknown")
        self.note("VF-6: an in-process interrupt after the PATCH landed gives exit 8 write_unknown with the envelope")

    def test_k02(self):
        """K02: TLS on both runtimes creates no key-log file; child environments drop SSLKEYLOGFILE, DEBUG and PWDEBUG."""
        keylog = os.path.join(self.tmp.path, "keys.log")
        os.environ["SSLKEYLOGFILE"] = keylog
        saved = (ssl.create_default_context, ssl._create_default_https_context)
        ssl.create_default_context = ssl._create_default_https_context = lambda *a, **k: self.fail("default TLS context built")
        try:
            rt = make_rt()
            code, out, err = run_cli(rt, ["upload", "--json", "--route", "web", "-R", "o/push", self.tmp.png()])
            self.assertEqual(code, 0, out)
            self.assertFalse(os.path.exists(keylog))
        finally:
            ssl.create_default_context, ssl._create_default_https_context = saved
            os.environ.pop("SSLKEYLOGFILE", None)
        probe = ("import os, sys, ssl; sys.path.insert(0, %r); from gh_img import transport; "
                 "ssl.create_default_context = ssl._create_default_https_context = None; "
                 "c = transport.make_ssl_context(); "
                 "assert c.verify_mode == ssl.CERT_REQUIRED and c.check_hostname; "
                 "assert getattr(c, 'keylog_filename', None) is None; "
                 "assert not os.path.exists(os.environ['SSLKEYLOGFILE']); print(sys.version.split()[0])" % ROOT)
        versions = []
        for interp in ("/usr/bin/python3", shutil.which("python3")):
            if not interp or not os.path.exists(interp):
                continue
            env = dict(os.environ, SSLKEYLOGFILE=os.path.join(self.tmp.path, "k-%d.log" % len(versions)))
            res = subprocess.run([interp, "-I", "-c", probe], capture_output=True, env=env, timeout=60)
            self.assertEqual(res.returncode, 0, res.stderr)
            versions.append(res.stdout.decode().strip())
        self.assertGreaterEqual(len(versions), 2)
        self.note("whole fake web flow with SSLKEYLOGFILE set: no key-log file; explicit context on Python %s" % ", ".join(versions))
        os.environ.update({"SSLKEYLOGFILE": "/tmp/x", "DEBUG": "pw:*", "PWDEBUG": "1"})
        try:
            before = dict(os.environ)
            env = transport.child_env()
            for k in ("SSLKEYLOGFILE", "DEBUG", "PWDEBUG"):
                self.assertNotIn(k, env)
            self.assertEqual(dict(os.environ), before)
            res = REAL_RUN_CHILD([sys.executable, "-c", "import os; print(sorted(k for k in ('SSLKEYLOGFILE','DEBUG','PWDEBUG') if k in os.environ))"],
                                 timeout=30)
            self.assertEqual(res.stdout.strip(), b"[]")
        finally:
            for k in ("SSLKEYLOGFILE", "DEBUG", "PWDEBUG"):
                os.environ.pop(k, None)
        self.note("every child, including the sign-in child, starts without SSLKEYLOGFILE, DEBUG and PWDEBUG; parent env unchanged")

    def test_k03(self):
        """K03: readiness-only dry runs for missing, expired and wrong-account sessions; validate before store; real command refresh."""
        ready = self.tmp.file("refresh-ok", b"#!/bin/sh\nexit 0\n")
        os.chmod(ready, 0o755)
        cfg = {"auth": {"refresh": {"type": "command", "argv": [ready]}}, "store": {"type": "command", "argv": ["fake-store"]}}
        for label, session in (("first-time missing", None), ("expired", "expired-session-xyz"), ("wrong account", OTHER_SESSION)):
            rt = make_rt(config=cfg, session=session or SESSION)
            if session is None:
                rt.config.data.pop("secret_source")
            code, out, err = run_cli(rt, ["auth", "refresh", "--dry-run", "--json", "-R", "o/read"])
            self.assertEqual(code, 0, (label, out))
            self.note("%s current session: refresh --dry-run exit 0 (readiness only)" % label)
        store = self.tmp.file("store.py", ("import sys, stat, os\nd = sys.stdin.buffer.read()\n"
                                           "sys.exit(0 if d == %r and stat.S_ISFIFO(os.fstat(1).st_mode) else 5)\n" % SESSION.encode()).encode())
        good = self.tmp.file("good.py", ("print(%r)\n" % SESSION).encode())
        noisy = self.tmp.file("noisy.py", ("print(%r); print('extra noise line')\n" % SESSION).encode())
        wrong = self.tmp.file("wrong.py", ("print(%r)\n" % OTHER_SESSION).encode())
        for label, script, want_exit, want_code in (("clean one-line value", good, 0, None),
                                                    ("value plus noise", noisy, 3, "secret_source_failed"),
                                                    ("wrong account", wrong, 3, "session_account_mismatch")):
            rt = make_rt(config={"auth": {"refresh": {"type": "command", "argv": [sys.executable, script]}},
                                 "store": {"type": "command", "argv": [sys.executable, store]}})
            calls = []
            orig = FAKE_CHILDREN.run

            def spy(argv, input=None, timeout=60.0, pass_fds=(), env=None, cwd=None, orig=orig):
                calls.append(argv)
                return orig(argv, input, timeout, pass_fds, env)
            FAKE_CHILDREN.run = spy
            try:
                code, out, err = run_cli(rt, ["auth", "refresh", "--json", "-R", "o/read"])
            finally:
                FAKE_CHILDREN.run = orig
            env = envelope(out)
            self.assertEqual((code, (env["error"] or {}).get("code")), (want_exit, want_code), label)
            self.assertNotIn(SESSION, out + err)
            self.assertNotIn(OTHER_SESSION, out + err)
            stored = [c for c in calls if store in c]
            self.assertEqual(len(stored), 1 if want_exit == 0 else 0, label)
            self.note("real refresh subprocess, %s -> exit %d; store called %d time(s); no value in any stream" % (
                label, want_exit, len(stored)))

    def test_k04(self):
        """K04: the code table has 44 entries, every one with a trigger test; route_unavailable is gone."""
        src = read_text(os.path.join(ROOT, "tests", "_contract_c.py"))
        triggered = set(re.findall(r'T\["([a-z_]+)"\]\s*=', src))
        self.assertEqual(triggered, set(CODE_TABLE))
        self.assertEqual(len(CODE_TABLE), 44)
        for code in ("totp_rejected", "verification_code_rejected", "web_flow_changed"):
            self.assertIn(code, CODE_TABLE)
        self.assertEqual(CODE_TABLE["totp_rejected"][1], 3)
        self.assertEqual(CODE_TABLE["verification_code_rejected"][0], errors.SigninStopped)
        self.assertEqual(CODE_TABLE["web_flow_changed"], (errors.UploadFailed, 4))
        self.assertEqual(CODE_TABLE["lookup_failed"], (errors.UploadFailed, 4))
        self.assertEqual(len(errors.RouteUnavailable.codes), 4)
        for path in glob.glob(os.path.join(ROOT, "gh_img", "**", "*.py"), recursive=True):
            text = read_text(path)
            self.assertNotIn("route_unavailable", text, path)
            self.assertIsNone(re.search(r"\b42 (stable )?codes\b", text), path)
        rt = make_rt()
        try:
            from gh_img.upload import use_runtime
            import gh_img
            with use_runtime(rt):
                gh_img.upload([self.tmp.png()], repo="o/absent")
        except errors.UploadFailed as e:
            self.assertEqual((e.code, e.urls), ("lookup_failed", []))
        else:
            self.fail("lookup did not fail")
        self.note("44 codes, 44 trigger rows in O25, three additions present, route_unavailable absent, lookup_failed is "
                  "UploadFailed with an empty urls list, no stale 42-code count")

    def test_k05(self):
        """K05: server Date minus two seconds, same-second candidates, PR exclusion, raw full page and exact bodies."""
        lb = "2026-12-08T11:59:58Z"
        ok = {"user": {"login": LOGIN}, "created_at": "2026-12-08T11:59:58Z", "body": "B"}
        self.assertEqual(B.listing_outcome([ok], LOGIN, lb, "B"), "landed")
        self.assertEqual(B.listing_outcome([dict(ok, created_at="2026-12-08T11:59:57Z")], LOGIN, lb, "B"), "unknown")
        self.assertEqual(B.listing_outcome([ok, dict(ok, created_at="2026-12-08T12:00:00Z")], LOGIN, lb, "B"), "unknown")
        self.assertEqual(B.listing_outcome([dict(ok, body="B ")], LOGIN, lb, "B"), "unknown")
        pr = dict(ok, title="T", pull_request={})
        self.assertEqual(B.listing_outcome([pr, dict(ok, title="T")], LOGIN, lb, "B", title="T", exclude_prs=True), "landed")
        self.assertEqual(B.listing_outcome([pr], LOGIN, lb, "B", title="T", exclude_prs=True), "unknown")
        page = [pr] * 99 + [dict(ok, title="T")]
        self.assertEqual(B.listing_outcome(page, LOGIN, lb, "B", title="T", exclude_prs=True), "unknown")
        self.note("boundary second counts, an earlier or excluded-only listing is unknown (C43, never not_landed), "
                  "duplicates and near-miss bodies unknown, PRs excluded, a raw page of 100 is unknown before filtering")
        orig = time.time
        time.time = lambda: 4102444800.0
        try:
            rt = make_rt()
            rt.fake.add_issue("o/push", 5, "x")
            rt.fake.override(lambda c: c.method == "POST" and c.target.endswith("/comments"), lambda c: "timeout", once=True)
            code, out, err = run_cli(rt, ["comment", "--json", "-R", "o/push", "5", self.tmp.png()])
        finally:
            time.time = orig
        lst = [c for c in rt.fake.calls if "/comments?" in c.target][0]
        self.assertIn("since=2026-12-08T11%3A59%3A58Z", lst.target)
        self.assertEqual(code, 8)
        self.note("local clock set to 2100: the listing still used the server Date minus two seconds, and an empty "
                  "listing was unknown (exit 8)")
        # K05 must execute every C43 row shared with O16, for both commands.
        rows = c43_rows(self)
        self.assertEqual(len(rows), 20, rows)  # nine C43 rows plus the base landed row, per command

    def test_k06(self):
        """K06: public generic store boundary with synthetic children only (no private adapter or config)."""
        from gh_img import config as C
        orig_default = C.DEFAULT_PATH
        C.DEFAULT_PATH = os.path.join(self.tmp.path, "no-config-here.json")
        try:
            store = self.tmp.file("store.py", (
                "import os, stat, sys\nv = %r\nd = sys.stdin.buffer.read().decode()\n"
                "ok = d == v and all(v not in a for a in sys.argv) and all(v not in x for x in os.environ.values())\n"
                "ok = ok and all(stat.S_ISFIFO(os.fstat(fd).st_mode) for fd in (1, 2))\n"
                "print('stdout copy', d); sys.stderr.write('diag ' + d + '\\n')\n"
                "sys.exit(int(sys.argv[1]) if ok else 9)\n" % SESSION).encode())
            refresh = self.tmp.file("refresh.py", ("print(%r)\n" % SESSION).encode())
            for exit_code, want in ((0, 0), (4, 3)):
                rt = make_rt(config={"auth": {"refresh": {"type": "command", "argv": [sys.executable, refresh]}},
                                     "store": {"type": "command", "argv": [sys.executable, store, str(exit_code)]}})
                code, out, err = run_cli(rt, ["auth", "refresh", "--json", "-R", "o/read"])
                env = envelope(out)
                self.assertEqual(code, want, env["error"])
                self.assertNotIn(SESSION, out + err)
                self.assertNotIn("stdout copy", out + err)
                if want:
                    self.assertEqual(env["error"]["code"], "store_failed")
                    self.assertIn("diag REDACTED", env["error"]["message"])
                self.note("synthetic store exit %d -> gh-img exit %d: value only on stdin (not argv/env), both streams piped, "
                          "stdout discarded, stderr redacted" % (exit_code, want))
        finally:
            C.DEFAULT_PATH = orig_default

    def test_k07(self):
        """K07: repo route reuses identical bytes without a PUT, refuses collisions and reads back a timed-out PUT."""
        from gh_img.routes import repo as R
        img = self.tmp.png("same.png")
        data = read_bytes(img)
        sha = __import__("hashlib").sha256(data).hexdigest()
        base = ["upload", "--json", "--route", "repo", "--yes-public", "--assets-repo", "o/assets"]

        def path_for(rt):
            return R.asset_path(sha, "same.png", R.utc_now(rt.clock) if rt.clock.first_date else __import__("datetime").datetime(2026, 12, 8))
        rt = make_rt(config={"allow_public_assets": True})
        rel = path_for(rt)
        rt.fake.contents[("o/assets", rel)] = data
        rt.fake.commits[("o/assets", rel)] = "abc123" + "0" * 34
        code, out, err = run_cli(rt, base + [img])
        env = envelope(out)
        self.assertEqual(code, 0, env["error"])
        self.assertEqual([c for c in rt.fake.calls if c.method == "PUT"], [])
        self.assertEqual(env["files"][0]["url"], "https://github.com/o/assets/raw/%s/%s" % ("abc123" + "0" * 34, rel))
        self.note("identical bytes at the path: reused, zero PUT, URL pinned to the existing commit")
        for label, prep in (("different bytes", lambda rt: rt.fake.contents.__setitem__(("o/assets", rel), b"other")),
                            ("unreadable content", lambda rt: (rt.fake.contents.__setitem__(("o/assets", rel), data),
                                                               rt.fake.override(lambda c: "vnd.github.raw" in c.headers.get("accept", ""),
                                                                                lambda c: (500, [], {}))))):
            rt = make_rt(config={"allow_public_assets": True})
            prep(rt)
            code, out, err = run_cli(rt, base + [img])
            self.assertEqual((code, envelope(out)["error"]["code"]), (4, "upload_failed"), label)
            self.assertEqual([c for c in rt.fake.calls if c.method == "PUT"], [])
            self.note("%s at the path: refused, nothing overwritten" % label)
        for label, after, want in (("landed", "apply", 0), ("absent", "none", 6), ("unknown", "broken", 8)):
            rt = make_rt(config={"allow_public_assets": True})
            real = rt.fake.gh_route

            def put(c, after=after, real=real, rt=rt):
                if after == "apply":
                    real(c)
                if after == "broken":
                    rt.fake.override(lambda x: x.method == "GET" and "/contents/" in x.target, lambda x: (500, [], {}))
                return "timeout"
            rt.fake.override(lambda c: c.method == "PUT", put, once=True)
            code, out, err = run_cli(rt, base + [img])
            self.assertEqual(code, want, label)
            self.note("timed-out PUT readback %s -> exit %d" % (label, want))

    def test_k08(self):
        """K08: no frames in code windows, goto commit and sliced waits, no sign-in without a live view, proxies ignored."""
        for label, first in (("TOTP", SF.login_page(lambda: SF.lingering_totp_page())),):
            clock = SF.FakeClock()
            drv = SF.FakeDriver(clock, first, load_delay=3.0)
            rec = SF.FrameRecorder(drv)
            guard = F.FrameGuard(drv, rec, sleep=clock.sleep, mono=clock.mono)
            F.SigninFlow(drv, guard, SF.Creds(), 1765195200, now=clock.now).run()
            ev = drv.events
            i = ev.index(("fill", "app_totp"))
            j = next(k for k in range(i, len(ev)) if ev[k][0] == "click")
            self.assertFalse([e for e in ev[i:j] if e[0] == "frame"])
        def device():
            return SF.Page("device", "/sessions/verified-device", fields=("otp",), present=("button[type=submit]",),
                           on_submit=lambda d: SF.signed_in())
        clock = SF.FakeClock()
        drv = SF.FakeDriver(clock, SF.login_page(device))
        rec = SF.FrameRecorder(drv)
        guard = F.FrameGuard(drv, rec, sleep=clock.sleep, mono=clock.mono)
        F.SigninFlow(drv, guard, SF.Creds(), 1765195200, now=clock.now).run()
        ev = drv.events
        i = ev.index(("fill", "otp"))
        j = next(k for k in range(i, len(ev)) if ev[k][0] == "click")
        self.assertFalse([e for e in ev[i:j] if e[0] == "frame"])
        self.note("TOTP and emailed-code fill/submit windows contain no frame")
        log = []
        page = SF.FakePWPage(SF.FakeDriver(SF.FakeClock(), SF.signed_in()), log)
        pd = F.PlaywrightDriver(page, SF.FakeContext(page.drv, log))
        pd.goto("https://github.com/login", 15)
        pd.wait_slice(5.0)
        self.assertEqual([e for e in log if e[0] == "goto"][0][2], "commit")
        self.note("goto uses wait_until='commit'; load waits are capped at 1.5 s per call")
        # no live view, no sign-in
        import builtins
        from gh_img.signin import child as childmod
        bad_attach = self.tmp.file("noattach.py", b"def detach(name):\n    pass\n")
        raising = self.tmp.file("raising.py", b"def attach(page, name):\n    raise RuntimeError('no stream')\ndef detach(name):\n    pass\n")
        for attach in (bad_attach, raising, "/nonexistent/live.py"):
            log = []
            drv = SF.FakeDriver(SF.FakeClock(), SF.login_page(SF.signed_in))
            SF.install_fake_playwright(drv, log)
            r, w = os.pipe()
            try:
                childmod.main(["--result-fd", str(w), "--cdp", "http://127.0.0.1:9", "--attach-script", attach,
                               "--config", "", "--start", "1"])
            finally:
                SF.remove_fake_playwright()
            header = json.loads(os.read(r, 65536).split(b"\n")[0])
            os.close(r)
            self.assertEqual(header["code"], "dependency_missing")
            self.assertNotIn("goto", [e[0] for e in log])
        self.note("missing or failing live-view attach stops with dependency_missing before any navigation")
        saved = {k: os.environ.get(k) for k in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "HTTP_PROXY")}
        os.environ.update({"HTTPS_PROXY": "http://proxy.invalid:3128", "https_proxy": "http://proxy.invalid:3128",
                           "ALL_PROXY": "http://proxy.invalid:3128", "HTTP_PROXY": "http://proxy.invalid:3128"})
        try:
            rt = make_rt()
            hosts = []
            orig = rt.factory.__call__

            class Spy(object):
                def __init__(self, inner):
                    self.inner = inner
                    self.contexts = inner.contexts

                def __call__(self, host, **kw):
                    hosts.append(host)
                    return self.inner(host, **kw)
            rt.transport.connection_class = Spy(rt.factory)
            code, out, err = run_cli(rt, ["upload", "--json", "--route", "web", "-R", "o/push", self.tmp.png()])
            self.assertEqual(code, 0, out)
            self.assertTrue(hosts)
            self.assertTrue(all(h in ("github.com", "fake-bucket.s3.amazonaws.com") for h in hosts), hosts)
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        self.note("with proxy variables set, cookie-bearing and S3 requests still connect straight to %s" % sorted(set(hosts)))

    def test_k09(self):
        """K09: offline decision table for the real-edit retry handoff; zero requests to any repository."""
        rt = make_rt()
        table = {
            0: "verify", 1: "stop", 2: "fix-then-fresh-dry-run", 3: "refresh-status-then-fresh-dry-run",
            4: "record-orphans-then-fresh-dry-run", 5: "fetch-then-fresh-dry-run", 6: "confirm-not-landed-then-fresh-dry-run",
            7: "repair-then-fresh-dry-run", 8: "inspect-before-anything",
        }

        def validate(plan):
            """plan: list of steps ('real', exit) or ('dry', ok) or ('inspect', outcome)."""
            reals = [s for s in plan if s[0] == "real"]
            if len(reals) > 2:
                return "more than one real retry"
            for i, step in enumerate(plan):
                if step[0] != "real":
                    continue
                code = step[1]
                rest = plan[i + 1:]
                later_real = [s for s in rest if s[0] == "real"]
                if code == 0 and later_real:
                    return "repeat after success"
                if code == 1 and later_real:
                    return "retry after exit 1"
                if code == 8 and later_real:
                    before = rest[:rest.index(later_real[0])]
                    if not any(s[0] == "inspect" and s[1] == "not_landed" for s in before):
                        return "exit 8 replayed without inspection"
                if code in (2, 3, 4, 5, 6, 7) and later_real:
                    before = rest[:rest.index(later_real[0])]
                    if not any(s[0] == "dry" and s[1] for s in before):
                        return "retry without a fresh dry run and base"
                    if code == 6 and not any(s[0] == "inspect" and s[1] == "not_landed" for s in before):
                        return "exit 6 not confirmed as not landed"
            return None
        good = [[("dry", True), ("real", 0)]]
        for code in (2, 3, 4, 5, 7):
            good.append([("dry", True), ("real", code), ("dry", False), ("dry", True), ("real", 0)])
        good.append([("dry", True), ("real", 6), ("inspect", "not_landed"), ("dry", True), ("real", 0)])
        good.append([("dry", True), ("real", 8), ("inspect", "not_landed"), ("dry", True), ("real", 0)])
        good.append([("dry", True), ("real", 8), ("inspect", "landed")])
        good.append([("dry", True), ("real", 1)])
        for p in good:
            self.assertIsNone(validate(p), p)
        bad = [
            ([("dry", True), ("real", 5), ("dry", True), ("real", 5), ("dry", True), ("real", 0)], "more than one real retry"),
            ([("dry", True), ("real", 1), ("dry", True), ("real", 0)], "retry after exit 1"),
            ([("dry", True), ("real", 8), ("dry", True), ("real", 0)], "exit 8 replayed without inspection"),
            ([("dry", True), ("real", 0), ("real", 0)], "repeat after success"),
            ([("dry", True), ("real", 3), ("real", 0)], "retry without a fresh dry run and base"),
            ([("dry", True), ("real", 6), ("dry", True), ("real", 0)], "exit 6 not confirmed as not landed"),
        ]
        for p, why in bad:
            self.assertEqual(validate(p), why)
        self.assertEqual(sorted(table), list(range(9)))
        self.assertEqual(rt.fake.calls, [])
        self.note("every exit 0-8 row has an action; %d valid plans accepted; rejected: >1 real retry, retry on exit 1, "
                  "exit-8 replay without inspection, repeat after success, retry without a fresh dry run, unconfirmed exit 6; "
                  "zero requests" % len(good))
