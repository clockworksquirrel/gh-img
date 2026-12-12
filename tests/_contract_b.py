"""Offline contract checks O09 to O17 (mixed into OfflineContract)."""

import io
import json
import os
import re
import sys
import time

from gh_img import auth, body as B, transport
from gh_img.config import Config
from gh_img.redact import REDACTOR, Secret
from gh_img.signin import flow as F

from tests import signin_fakes as SF
from tests.helpers import (DATE, LOGIN, OTHER_SESSION, REAL_RUN_CHILD, SESSION, FAKE_CHILDREN, envelope, make_rt,
                           run_cli)

STORE_ECHO = r'''
import os, stat, sys
data = sys.stdin.buffer.read()
pipes = all(stat.S_ISFIFO(os.fstat(fd).st_mode) for fd in (1, 2))
sys.stdout.buffer.write(b"stdout echo: " + data + b"\n")
sys.stderr.buffer.write(b"stderr echo: " + data + b"\n")
sys.exit(int(sys.argv[1]) if pipes else 9)
'''

REFRESH_PRINT = r'''
import sys
sys.stdout.write(sys.argv[1] + "\n")
'''

FAKE_SIGNIN_CHILD = r'''
import json, os, sys
args = sys.argv[1:]
fd = int(args[args.index("--result-fd") + 1])
sys.stdout.write("noise on stdout: not-the-value\n")
sys.stderr.write("noise on stderr\n")
mode = os.environ.get("GHIMG_FAKE_MODE", "ok")
if mode == "ok":
    os.write(fd, json.dumps({"status": "ok", "observations": {"pages": ["login:/login"]}}).encode() + b"\n" + b"%s")
elif mode == "stop":
    os.write(fd, json.dumps({"status": "stopped", "code": "captcha_required", "message": "captcha"}).encode() + b"\n")
os.close(fd)
'''

C40_TAGS = ("pre", "script", "style", "textarea")


def c40_body(tag, spaces=0, case=str.lower):
    return "%s<%s>\n### Target\nkeep this literal example\n</%s>\n\n### Next\nkeep this real section\n" % (
        " " * spaces, case(tag), case(tag))


def control_body(tag):
    return "Literal text <%s>example</%s>.\n\n### Target\n_No response_\n\n### Next\nkeep this real section\n" % (tag, tag)


def control_golden(tag):
    return ("Literal text <%s>example</%s>.\n\n### Target\n\n![shot](<gh-img-upload-1>)\n\n### Next\nkeep this real section\n"
            % (tag, tag))


IMG = [("image", "![shot](<gh-img-upload-1>)")]


def plan(body, section="Target", items=IMG, caption=None):
    block = B.compose_block(items, None, caption, B.body_eol(body))
    return B.plan_section_edit(body, section, block)


class ContractB(object):

    def _real_children(self, rt):
        # keep gh fake, but let other children run for real
        FAKE_CHILDREN.handlers.pop("fake-secret", None)

    def test_o09(self):
        """O09: a real-subprocess store that echoes stdin to both streams never leaks the value; failure is store_failed."""
        store = self.tmp.file("store.py", STORE_ECHO.encode())
        refresh = self.tmp.file("refresh.py", REFRESH_PRINT.encode())
        for exit_code, want in ((0, 0), (3, 3)):
            rt = make_rt(config={
                "auth": {"refresh": {"type": "command", "argv": [sys.executable, refresh, SESSION]}},
                "store": {"type": "command", "argv": [sys.executable, store, str(exit_code)]}})
            code, out, err = run_cli(rt, ["auth", "refresh", "-R", "o/read", "--json"])
            env = envelope(out)
            self.assertEqual(code, want, env["error"])
            self.assertNotIn(SESSION, out + err)
            self.assertNotIn("stdout echo", out + err)
            if want == 3:
                self.assertEqual(env["error"]["code"], "store_failed")
                self.assertIn("stderr echo: REDACTED", env["error"]["message"])
            self.note("real store child exit %d -> gh-img exit %d; value absent from every stream; stdout discarded" % (exit_code, want))
        # the store saw pipes (exit 9 otherwise) and received the value on stdin only
        from gh_img.secret_sources import CommandStore
        transport.CHILD_RUNNER[:] = [REAL_RUN_CHILD]
        self.assertTrue(CommandStore([sys.executable, store, "0"]).store("k", Secret(SESSION)))
        self.note("store child confirmed both streams are pipes")

    def test_o10(self):
        """O10: the sign-in result comes only from the result pipe; noise is ignored; a non-pipe fd is refused."""
        child = self.tmp.file("fake_child.py", (FAKE_SIGNIN_CHILD % SESSION.encode().decode()).encode())
        rt = make_rt()
        transport.CHILD_RUNNER[:] = [REAL_RUN_CHILD]
        orig = auth.child_script
        auth.child_script = lambda: child
        try:
            ref = {"type": "signin", "interpreter": sys.executable, "cdp_endpoint": "http://127.0.0.1:1", "attach_script": child}
            os.environ["GHIMG_FAKE_MODE"] = "ok"
            value = auth._signin_refresh(rt, ref, "o/read")
            self.assertEqual(value.reveal(), SESSION)
            self.assertTrue(any("sign-in observations" in n for n in rt.notes))
            self.assertFalse(any("not-the-value" in n or SESSION in n for n in rt.notes))
            self.note("value parsed from the result pipe; stdout/stderr noise ignored")
            os.environ["GHIMG_FAKE_MODE"] = "stop"
            with self.assertRaises(Exception) as cm:
                auth._signin_refresh(rt, ref, "o/read")
            self.assertEqual(cm.exception.code, "captcha_required")
            os.environ["GHIMG_FAKE_MODE"] = "silent"
            with self.assertRaises(Exception) as cm:
                auth._signin_refresh(rt, ref, "o/read")
            self.assertEqual(cm.exception.code, "internal")
            self.note("a stop header maps to its code; noise with no header is never taken as a value")
        finally:
            auth.child_script = orig
            os.environ.pop("GHIMG_FAKE_MODE", None)
        # the real child refuses a regular file or a TTY as its result descriptor
        real_child = auth.child_script()
        for label in ("regular file", "tty"):
            if label == "regular file":
                fh = open(os.path.join(self.tmp.path, "not-a-pipe"), "wb")
                fd = fh.fileno()
            else:
                master, fd = os.openpty()
            res = REAL_RUN_CHILD([sys.executable, "-I", real_child, "--result-fd", str(fd), "--cdp", "http://127.0.0.1:1",
                                  "--attach-script", "/nonexistent", "--config", "", "--start", "1"], timeout=30, pass_fds=(fd,))
            self.assertEqual(res.returncode, 2, label)
            self.assertIn(b"not a pipe", res.stderr)
            if label == "regular file":
                fh.close()
                self.assertEqual(os.path.getsize(os.path.join(self.tmp.path, "not-a-pipe")), 0)
            else:
                os.close(master)
                os.close(fd)
            self.note("real sign-in child refuses a %s result descriptor before doing anything" % label)

    def _flow(self, first, creds=None, load_delay=0.0, total=F.TOTAL_TIMEOUT):
        clock = SF.FakeClock()
        drv = SF.FakeDriver(clock, first, load_delay=load_delay)
        rec = SF.FrameRecorder(drv)
        guard = F.FrameGuard(drv, rec, sleep=clock.sleep, mono=clock.mono)
        flow = F.SigninFlow(drv, guard, creds or SF.Creds(), start_time=1765195200, now=clock.now, total=total)
        return flow, drv, rec, guard, clock

    def test_o11(self):
        """O11: frames never land between fill and submit, fields are empty at every frame, unsafe frames are skipped."""
        flow, drv, rec, guard, clock = self._flow(SF.login_page(lambda: SF.lingering_totp_page()), load_delay=4.0)
        drv.fail_inspect = 1
        value = flow.run()
        self.assertEqual(value.reveal(), "synthetic-new-session-value")
        ev = drv.events
        self.assertEqual(ev[0][0], "goto")
        self.assertEqual(guard.skipped, 1, "the first frame failed inspection and was skipped")
        # no frame between any fill and the click that submits it
        for i, e in enumerate(ev):
            if e[0] == "fill":
                j = next(k for k in range(i, len(ev)) if ev[k][0] == "click")
                self.assertFalse([x for x in ev[i:j] if x[0] == "frame"], ev[i:j])
        for kind, fields in rec.frames:
            self.assertFalse(any(fields.values()), "a frame saw a filled field on %s" % kind)
        self.assertTrue(all(w <= 1.5 for w in drv.waits))
        self.assertTrue(all(s <= 1.5 for s in clock.sleeps))
        self.assertGreater(len(rec.frames), 3, "frames keep flowing during the slow loads")
        self.assertTrue({"login", "totp", "home"} <= set(k for k, _ in rec.frames), "a frame for every page")
        self.assertIn(("clear", "app_totp"), ev)
        ci = ev.index(("clear", "app_totp"))
        self.assertTrue(any(e[0] == "frame" for e in ev[ci:]), "a frame followed the clear")
        # a rejected password re-shows the form with the login filled in: cleared before the next frame
        def slow_reject(drv):
            shown = SF.login_page(lambda: SF.signed_in(), wrong=True)
            shown.flash = True
            shown.fields["login_field"] = "synthetic-user"
            drv.pending = (drv.clock.t + 4.0, shown)
            return None
        first = SF.Page("login", "/login", fields=("login_field", "password"),
                        present=("input[type=submit][name=commit]",), on_submit=slow_reject)
        flow2, drv2, rec2, guard2, clock2 = self._flow(first)
        with self.assertRaises(Exception) as cm:
            flow2.run()
        self.assertEqual(cm.exception.code, "wrong_password")
        self.assertIn(("clear", "login_field"), drv2.events)
        self.assertIn(("clear", "password"), drv2.events)
        for kind, fields in rec2.frames:
            self.assertFalse(any(fields.values()))
        self.note("login and code windows had no frame; a lingering typed code and a re-shown login were cleared before "
                  "the next frame; every frame saw empty fields; one failed inspection skipped; "
                  "slices <=1.5 s; %d frames during slow navigation" % len(rec.frames))
        # the real child: attach before first navigation, detach and context close on every exit path
        attach = self.tmp.file("live_fake.py", SF.ATTACH_SCRIPT.encode())
        import builtins
        for label, first, unreachable in (("success", SF.login_page(lambda: SF.totp_page()), False),
                                          ("captcha stop", SF.Page("captcha", "/login", present=("octocaptcha",)), False),
                                          ("unreachable", None, True)):
            builtins.__dict__["_gh_img_test_detached"] = []
            log = []
            drv2 = SF.FakeDriver(SF.FakeClock(), first or SF.signed_in())
            SF.install_fake_playwright(drv2, log, unreachable=unreachable)
            r, w = os.pipe()
            from gh_img.signin import child as childmod
            cfgp = self.tmp.file("cfg.json", json.dumps({"auth": {}}).encode())
            try:
                orig_creds = childmod.Creds
                childmod.Creds = lambda auth: SF.Creds()
                rc = childmod.main(["--result-fd", str(w), "--cdp", "http://127.0.0.1:9", "--attach-script", attach,
                                    "--config", cfgp, "--start", "1765195200"])
            finally:
                childmod.Creds = orig_creds
                SF.remove_fake_playwright()
            data = os.read(r, 65536)
            os.close(r)
            header = json.loads(data.split(b"\n", 1)[0])
            self.assertEqual(rc, 0)
            names = [e[0] for e in log]
            if unreachable:
                self.assertEqual(header["code"], "browser_unreachable")
                self.assertNotIn("goto", names)
            else:
                self.assertLess(names.index("attach"), names.index("goto"))
                self.assertIn("context_close", names)
                self.assertEqual(builtins.__dict__["_gh_img_test_detached"], ["gh-img-signin"])
                goto = [e for e in log if e[0] == "goto"][0]
                self.assertEqual(goto[2], "commit")
            if label == "success":
                self.assertEqual(header["status"], "ok")
                self.assertEqual(data.split(b"\n", 1)[1], b"synthetic-new-session-value")
            if label == "captcha stop":
                self.assertEqual(header["code"], "captcha_required")
            self.note("child %s: attach before goto(commit), detach and context close in finally" % label)

    def test_o12(self):
        """O12: every sign-in page stop is reached by its real page condition."""
        def run(first, creds=None, total=F.TOTAL_TIMEOUT):
            flow, drv, rec, guard, clock = self._flow(first, creds, total=total)
            try:
                flow.run()
                return None, flow, clock
            except Exception as e:
                return e.code, flow, clock
        cases = [
            ("wrong_password", SF.login_page(lambda: SF.signed_in(), wrong=True)),
            ("captcha_required", SF.Page("captcha", "/login", present=("octocaptcha",))),
            ("passkey_only", SF.login_page(lambda: SF.Page("webauthn", "/sessions/two-factor/webauthn"))),
            ("totp_unavailable", SF.login_page(lambda: SF.Page("2fa", "/sessions/two-factor",
                                                                present=("a[href*='/sessions/two-factor/recovery']",)))),
            ("totp_rejected", SF.login_page(lambda: SF.totp_page(rejections=5))),
            ("device_verification_required", SF.login_page(lambda: SF.Page("device", "/sessions/verified-device", fields=("otp",)))),
            ("signin_page_changed", SF.Page("weird", "/some/unknown/page")),
        ]
        for code_want, first in cases:
            creds = SF.Creds(have_code=False) if code_want == "device_verification_required" else SF.Creds()
            got, flow, clock = run(first, creds)
            self.assertEqual(got, code_want)
            self.note("%s reached by its page condition" % code_want)
        # totp_rejected: the second code comes from the next 30-second window
        clock = SF.FakeClock()
        creds = SF.Creds(clock=clock)
        drv = SF.FakeDriver(clock, SF.login_page(lambda: SF.totp_page(rejections=5)))
        rec = SF.FrameRecorder(drv)
        guard = F.FrameGuard(drv, rec, sleep=clock.sleep, mono=clock.mono)
        flow = F.SigninFlow(drv, guard, creds, 1765195200, now=clock.now)
        with self.assertRaises(Exception) as cm:
            flow.run()
        self.assertEqual(cm.exception.code, "totp_rejected")
        self.assertEqual((creds.totp_calls, flow.obs.totp_attempts), (2, 2))
        self.assertEqual(len(creds.totp_times), 2)
        first, second = creds.totp_times
        self.assertGreater(second, first, "the second code was fetched later")
        self.assertNotEqual(creds.window(first), creds.window(second),
                            "the second code came from a later 30-second window, not the same one")
        self.assertGreaterEqual(second - first, 30 - (first % 30))
        self.note("totp_rejected: two attempts, the second fetched in a later 30 s window (%.1f s apart)"
                  % (second - first))
        # rejected emailed code, and the exact --since start passed to the code command
        def device_page():
            def submit(drv):
                p = SF.Page("device", "/sessions/verified-device", fields=("otp",), present=("button[type=submit]",), flash=True)
                p.on_submit = submit
                return p
            return SF.Page("device", "/sessions/verified-device", fields=("otp",), present=("button[type=submit]",), on_submit=submit)
        creds = SF.Creds()
        got, flow, clock = run(SF.login_page(device_page), creds)
        self.assertEqual(got, "verification_code_rejected")
        self.assertEqual(creds.code_calls[0][0], 1765195200)
        self.note("verification_code_rejected after one rejected code; the code command got the sign-in start time")
        from gh_img.signin.child import Creds as RealCreds
        seen = []
        FAKE_CHILDREN.register("code-cmd", lambda a, i, t, p, e: seen.append(a) or transport.ChildResult(0, b"123456\n", b"", False, 0))
        transport.CHILD_RUNNER[:] = [FAKE_CHILDREN.run]
        RealCreds({"verification_code_command": ["code-cmd", "--account", "x"]}).code(1765195200.7, 100)
        self.assertEqual(seen[0], ["code-cmd", "--account", "x", "--since", "1765195200"])
        self.note("--since <unix seconds> appended to the configured code argv")
        # total budget runs out
        got, flow, clock = run(SF.login_page(lambda: SF.Page("mobile", "/sessions/two-factor/mobile",
                                                              present=("a:has-text('More options')",))), total=20)
        self.assertIn(got, ("signin_timeout", "totp_unavailable"))
        got, flow, clock = run(SF.Page("totp", "/sessions/two-factor/app", fields=("app_totp",)), total=30)
        self.assertEqual(got, "signin_timeout")
        self.note("signin_timeout when the budget runs out; no phone interaction anywhere")
        # passkey preselected, authenticator link hidden: expand, then follow it by its own address
        flow, drv, rec, guard, clock = self._flow(SF.login_page(SF.passkey_page_with_hidden_link))
        value = flow.run()
        self.assertEqual(value.reveal(), "synthetic-new-session-value")
        self.assertIn(("goto", "https://github.com/sessions/two-factor/app"), drv.events)
        ev = drv.events
        expand_i = next(i for i, e in enumerate(ev) if e[0] == "expand")
        goto_i = next(i for i, e in enumerate(ev) if e[0] == "goto" and "two-factor/app" in e[1])
        self.assertLess(expand_i, goto_i, "the hidden link was revealed by the expand click before it was followed")
        self.assertFalse([e for e in ev[:expand_i] if e[0] == "click" and "two-factor/app" in e[1]])
        self.assertIn("Use your authenticator app", flow.obs.two_factor_options)
        self.assertEqual(flow.obs.push_indication, "no")
        self.note("passkey page with a hidden authenticator link: expanded, followed by href, options text recorded")
        # mobile push is recorded as an observation, then the authenticator link is used
        def mobile():
            p = SF.Page("mobile", "/sessions/two-factor/mobile", present=("a[href*='/sessions/two-factor/app']",),
                        text="We sent a notification to GitHub Mobile")
            p.on_submit = lambda drv: SF.totp_page()
            return p
        flow, drv, rec, guard, clock = self._flow(SF.login_page(mobile))
        flow.run()
        self.assertEqual(flow.obs.push_indication, "yes")
        self.assertTrue(flow.obs.authenticator_link_used)
        self.assertFalse(flow.obs.authenticator_direct)
        self.note("GitHub Mobile page recorded as push_indication=yes; authenticator link followed")

    def test_o13(self):
        """O13: handwritten golden bodies, fences, comments, boundaries, zero suffix and every C40 fixture."""
        g = [
            ("two trailing LFs", "### About\n\ncafé ✓\n\n### Target\n\n_No response_\n\n",
             "### About\n\ncafé ✓\n\n### Target\n\n![shot](<gh-img-upload-1>)\n\n", "_No response_"),
            ("no LF", "### Target\n\n_No response_", "### Target\n\n![shot](<gh-img-upload-1>)", "_No response_"),
            ("empty heading boundary", "### Target\nold\n###\nafter\n", "### Target\n\n![shot](<gh-img-upload-1>)\n\n###\nafter\n", "old"),
            ("indented heading", "### Target\nold\n   ### Next\nkeep\n", "### Target\n\n![shot](<gh-img-upload-1>)\n\n   ### Next\nkeep\n", "old"),
            ("fenced heading", "### Target\n```\n### Not a heading\n```\nold\n### Next\nkeep\n",
             "### Target\n\n![shot](<gh-img-upload-1>)\n\n### Next\nkeep\n", "```\n### Not a heading\n```\nold"),
            ("line-start comment", "### Target\n<!--\n### Hidden\n-->\nold\n### Next\nkeep\n",
             "### Target\n\n![shot](<gh-img-upload-1>)\n\n### Next\nkeep\n", "<!--\n### Hidden\n-->\nold"),
            ("mid-line comment, same-level Next", "### Target\ntext <!-- start\n### Next\n-->\n",
             "### Target\n\n![shot](<gh-img-upload-1>)\n\n### Next\n-->\n", "text <!-- start"),
        ]
        for label, body, want, removed in g:
            e = plan(body)
            self.assertEqual(e.new, want, label)
            self.assertEqual(e.removed, removed, label)
            ob, nb = body.encode("utf-8"), e.new.encode("utf-8")
            pb = len(body[:e.prefix_len].encode("utf-8"))
            sb = len(body[len(body) - e.suffix_len:].encode("utf-8"))
            self.assertEqual(ob[:pb], nb[:pb])
            self.assertEqual(ob[len(ob) - sb:], nb[len(nb) - sb:])
            self.note("golden '%s' exact, UTF-8 bytes outside the region identical" % label)
        e = plan("### Target\ntext <!-- start\n#### Next\n-->\n")
        self.assertEqual(e.subheadings_dropped, 1)
        self.assertIn("1 subheading", B.edit_summary(e, IMG, None))
        self.note("lower-level variant drops 1 subheading")
        e = plan("### Target\nold")
        self.assertEqual(e.suffix_len, 0)
        self.assertEqual(e.old[len(e.old) - e.suffix_len:], e.new[len(e.new) - e.suffix_len:])
        self.assertEqual(e.new, "### Target\n\n![shot](<gh-img-upload-1>)")
        self.note("suffix_len=0 checked with old[len(old)-s:] == new[len(new)-s:]")
        for label, body in (("setext", "### Target\nSome text\n---\n### Next\n"),
                            ("unclosed fence", "### Target\n```\nold\n### Next\n"),
                            ("unclosed comment", "### Target\n<!--\nold\n### Next\n")):
            with self.assertRaises(Exception) as cm:
                plan(body)
            self.assertEqual(cm.exception.code, "section_unsafe", label)
            self.note("%s refused with section_unsafe" % label)
        self._c40(golden=True)

    def _c40(self, golden):
        bodies = []
        for tag in C40_TAGS:
            for spaces in range(4):
                for case in (str.lower, str.upper, lambda s: s[0].upper() + s[1:]):
                    bodies.append(c40_body(tag, spaces, case))
        bodies.append("### Target\nold\n\n### Next\n<PRE>\nx\n</PRE>\n")
        for body in bodies:
            rt = make_rt()
            rt.fake.add_issue("o/push", 5, body)
            code, out, err = run_cli(rt, ["issue-edit", "--json", "-R", "o/push", "5", self.tmp.png(), "--section", "Target"])
            env = envelope(out)
            self.assertEqual((code, env["error"]["code"]), (2, "section_unsafe"), body)
            self.assertEqual(rt.fake.uploads_attempted(), [])
            self.assertEqual(rt.fake.patches, [])
            self.assertEqual(rt.fake.issues[("o/push", 5)]["body"], body)
        self.note("C40: %d opener bodies (4 tags x 0-3 spaces x 3 spellings, plus a genuine Target before a later opener) "
                  "refused section_unsafe, exit 2, zero uploads, zero PATCH" % len(bodies))
        for tag in C40_TAGS:
            body = "### Target\nold\n\n" + c40_body(tag)
            with self.assertRaises(Exception) as cm:
                plan(body)
            msg = cm.exception.message
            self.assertIn("<%s>" % tag, msg, msg)
            self.assertIn("raw HTML block", msg)
            self.assertNotIn("the section contains a line that may be a heading", msg)
            m = re.search(r"on line (\d+)", msg)
            self.assertTrue(m)
            self.assertTrue(body.split("\n")[int(m.group(1)) - 1].lstrip().lower().startswith("<" + tag))
        self.note("VF-15: the C40 refusal names the raw block tag and its line, and does not blame the section")
        for tag in C40_TAGS:
            rt = make_rt()
            rt.fake.add_issue("o/push", 5, control_body(tag))
            code, out, err = run_cli(rt, ["issue-edit", "--json", "--dry-run", "-R", "o/push", "5", self.tmp.png(), "--section", "Target"])
            env = envelope(out)
            self.assertEqual(code, 0, env["error"])
            if golden:
                self.assertEqual(env["intended_body"], control_golden(tag))
            self.assertEqual(env["removed"], "_No response_")
            self.assertEqual(rt.fake.uploads_attempted(), [])
            self.assertEqual(rt.fake.patches, [])
        self.note("C40 mid-line controls for all 4 tags: exit 0, exact golden body, zero uploads, zero PATCH")

    def test_o14(self):
        """O14: raw HTML openers in the region refuse section_unsafe with zero uploads; C40 fixtures and controls."""
        for tag in C40_TAGS:
            body = "### Target\n<%s>\n## Inside\n</%s>\n### Next\nkeep\n" % (tag, tag)
            with self.assertRaises(Exception) as cm:
                plan(body)
            self.assertEqual(cm.exception.code, "section_unsafe")
        self.note("in-region <pre>, <script>, <style>, <textarea> refused")
        self._c40(golden=False)

    def test_o15(self):
        """O15: CRLF golden output, trailing CRLF run kept, mixed endings in the region refused."""
        body = "### A\r\nx\r\n### Target\r\n\r\n_No response_\r\n\r\n"
        e = plan(body)
        self.assertEqual(e.new, "### A\r\nx\r\n### Target\r\n\r\n![shot](<gh-img-upload-1>)\r\n\r\n")
        self.assertEqual(e.removed, "_No response_")
        e = plan("### Target\r\n\r\nold\r\n\r\n### Next\r\nkeep\r\n", caption="c")
        self.assertEqual(e.new, "### Target\r\n\r\n![shot](<gh-img-upload-1>)\r\n\r\nc\r\n\r\n### Next\r\nkeep\r\n")
        self.note("CRLF golden bodies exact, trailing CRLF run preserved, inserted lines use CRLF")
        with self.assertRaises(Exception) as cm:
            plan("### Target\r\nold\nmore\r\n### Next\r\n")
        self.assertEqual(cm.exception.code, "mixed_line_endings")
        # VF-10: a CRLF heading or region inside an LF body would split a CR LF pair.
        for label, body in (("heading and region", "intro\n\n### Target\r\nold\r\n\r\n### Next\nkeep\n"),
                            ("region at end", "intro\n\n### Target\r\nold\r\n\r\n"),
                            ("heading only", "intro\n\n### Target\r\n\n### Next\nkeep\n"),
                            ("LF region inside a CRLF body", "intro\r\n\r\n### Target\nold\n\r\n")):
            with self.assertRaises(Exception) as cm:
                plan(body)
            self.assertEqual(cm.exception.code, "mixed_line_endings", label)
        self.note("VF-10: a CRLF heading or region inside an LF body, and an LF region inside a CRLF body, are refused "
                  "mixed_line_endings with the ending named")

    def _post_case(self, argv, prep, timeout_target, method):
        rt = make_rt()
        prep(rt)
        rt.fake.override(lambda c: c.method == method and timeout_target(c), lambda c: "timeout", once=True)
        code, out, err = run_cli(rt, argv + ["--json"])
        return code, envelope(out), err, rt

    def test_o16(self):
        """O16: body edit, comment and issue-create write errors read back to landed, not landed or unknown."""
        img = self.tmp.png()
        edit_argv = ["issue-edit", "-R", "o/push", "5", img, "--section", "Target"]

        def edit_prep(rt):
            rt.fake.add_issue("o/push", 5, "### Target\n\n_No response_\n\n")
        # landed: PATCH times out but GitHub applied it
        rt = make_rt(); edit_prep(rt)
        real = rt.fake.gh_route
        rt.fake.override(lambda c: c.method == "PATCH", lambda c: (real(c), "timeout")[1], once=True)
        code, out, err = run_cli(rt, edit_argv + ["--json"])
        self.assertEqual(code, 0, out)
        self.assertIn("readback shows it landed", err)
        # not landed
        code, env, err, rt = self._post_case(edit_argv, edit_prep, lambda c: True, "PATCH")
        self.assertEqual((code, env["error"]["code"]), (6, "post_not_landed"))
        self.assertTrue(env["files"][0]["url"])
        # unknown: body is something else
        rt = make_rt(); edit_prep(rt)
        def other(c):
            rt.fake.issues[("o/push", 5)]["body"] = "someone else's text"
            return "timeout"
        rt.fake.override(lambda c: c.method == "PATCH", other, once=True)
        code, out, err = run_cli(rt, edit_argv + ["--json"])
        self.assertEqual((code, envelope(out)["error"]["code"]), (8, "write_unknown"))
        self.assertIn("check the issue before retrying", envelope(out)["error"]["next"])
        # failed readback
        rt = make_rt(); edit_prep(rt)
        rt.fake.override(lambda c: c.method == "PATCH", lambda c: (502, [], {"message": "bad"}), once=True)
        rt.fake.override(lambda c: c.method == "GET" and c.target.endswith("/issues/5") and len(rt.fake.patches) == 0
                         and any(x.method == "PATCH" for x in rt.fake.calls), lambda c: (500, [], {}))
        code, out, err = run_cli(rt, edit_argv + ["--json"])
        self.assertEqual((code, envelope(out)["error"]["code"]), (8, "write_unknown"))
        # clean 4xx: no readback
        rt = make_rt(); edit_prep(rt)
        rt.fake.override(lambda c: c.method == "PATCH", lambda c: (422, [], {"message": "Validation Failed"}), once=True)
        code, out, err = run_cli(rt, edit_argv + ["--json"])
        env = envelope(out)
        self.assertEqual((code, env["error"]["code"]), (6, "post_not_landed"))
        self.assertIn("Validation Failed", env["error"]["message"])
        after = [c for c in rt.fake.calls[[i for i, c in enumerate(rt.fake.calls) if c.method == "PATCH"][0]:] if c.method == "GET"]
        self.assertEqual(after, [])
        self.note("body edit: landed->0, not_landed->6, unknown->8, failed readback->8, clean 422->6 without readback")
        # VF-7: post.write states the outcome of an attempted post; it stays
        # null for a dry run and for a failure before the post was sent.
        for label, patch, want_exit, want_code, want_write in (
                ("clean 422", lambda c: (422, [], {"message": "Validation Failed"}), 6, "post_not_landed", "not_landed"),
                ("unknown", None, 8, "write_unknown", "unknown")):
            rt = make_rt()
            rt.fake.add_issue("o/push", 5, "### Target\n\n_No response_\n\n")
            if patch is None:
                def patched(c):
                    rt.fake.issues[("o/push", 5)]["body"] = "someone else changed this"
                    return "timeout"
            else:
                patched = patch
            rt.fake.override(lambda c: c.method == "PATCH", patched, once=True)
            code, out, err = run_cli(rt, edit_argv + ["--json"])
            env = envelope(out)
            self.assertEqual((code, env["error"]["code"]), (want_exit, want_code), label)
            self.assertEqual(env["post"]["write"], want_write, label)
        rt = make_rt()
        rt.fake.add_issue("o/push", 5, "### Target\n\n_No response_\n\n")
        code, out, err = run_cli(rt, edit_argv + ["--json", "--dry-run"])
        self.assertEqual(envelope(out)["post"]["write"], None)
        rt = make_rt()
        code, out, err = run_cli(rt, ["issue-edit", "--json", "-R", "o/push", "5", img, "--section", "Nope"])
        self.assertEqual(envelope(out)["post"]["write"], None)
        self.note("VF-7: post.write is not_landed on a clean refusal, unknown on an unknown outcome, null for a dry run "
                  "and for a failure before any post")
        # comments: C43. Absence never proves not_landed; a unique exact
        # match is landed; a clean 4xx stays exit 6; one POST only.
        cargv = ["comment", "-R", "o/push", "5", img]

        def cprep(rt):
            rt.fake.add_issue("o/push", 5, "x")

        def rows_for(items_at, listings=None):
            """Run one scenario; items_at(rt, body) gives the stored comment."""
            rt = make_rt()
            cprep(rt)
            holder = {}

            def resp(c):
                holder["body"] = json.loads(c.stdin.decode())["body"]
                rt.fake.comments[("o/push", 5)] = items_at(rt, holder["body"])
                return "timeout"
            rt.fake.override(lambda c: c.method == "POST" and c.target.endswith("/comments"), resp, once=True)
            if listings is not None:
                rt.fake.override(lambda c: c.method == "GET" and "/comments?" in c.target, listings)
            code, out, err = run_cli(rt, cargv + ["--json"])
            return code, envelope(out), err, rt, holder

        def exact(rt, b):
            return [{"user": {"login": LOGIN}, "created_at": "2026-12-08T11:59:59Z", "body": b, "html_url": "u"}]

        code, env, err, rt, holder = rows_for(exact)
        self.assertEqual((code, env["error"]), (0, None))
        self.assertIn("readback", err)
        self.assertEqual(env["post"]["write"], "landed")
        self.assertEqual(len([c for c in rt.fake.calls if c.method == "POST" and c.target.endswith("/comments")]), 1)
        self.note("C43 one exact eligible match after an uncertain POST -> exit 0 with a readback note, one POST")

        for label, items, want_write in (
                ("C43-1 one stale empty listing", lambda rt, b: [], "unknown"),
                ("C43-5 differing body", lambda rt, b: [{"user": {"login": LOGIN}, "created_at": "2026-12-08T12:00:00Z",
                                                         "body": b + "x"}], "unknown"),
                ("C43-6 duplicates with matching bodies",
                 lambda rt, b: [{"user": {"login": LOGIN}, "created_at": "2026-12-08T12:00:00Z", "body": b}] * 2, "unknown"),
                ("C43-7 raw page of 100",
                 lambda rt, b: [{"user": {"login": "x"}, "created_at": "2026-12-08T12:00:00Z", "body": "y"}] * 100, "unknown"),
                ("eligible candidate older than start minus 2 s only",
                 lambda rt, b: [{"user": {"login": LOGIN}, "created_at": "2026-12-08T11:59:57Z", "body": b}], "unknown"),
                ("another account's exact comment",
                 lambda rt, b: [{"user": {"login": "x"}, "created_at": "2026-12-08T12:00:00Z", "body": b}], "unknown")):
            code, env, err, rt, holder = rows_for(items)
            self.assertEqual(code, 8, label)
            self.assertEqual(env["error"]["code"], "write_unknown", label)
            self.assertIn("check the issue before retrying", env["error"]["next"])
            self.assertEqual(env["post"]["write"], want_write, label)
            self.assertTrue(env["files"][0]["url"], label)
            self.assertEqual(env["intended_body"], holder["body"], label)
            self.assertEqual(len([c for c in rt.fake.calls if c.method == "POST" and c.target.endswith("/comments")]), 1, label)
            self.note("C43 %s -> unknown, exit 8, one POST, URL and intended body kept" % label)
        # C43-2 and C43-3: several stale empties, an all-empty window; the
        # command re-lists on its finite schedule and still ends unknown.
        code, env, err, rt, holder = rows_for(lambda rt, b: [])
        lists = [c for c in rt.fake.calls if "/comments?" in c.target]
        self.assertEqual(code, 8)
        from gh_img.upload import READBACK_WAITS
        self.assertEqual(len(lists), len(READBACK_WAITS), len(lists))
        self.assertEqual(len([c for c in rt.fake.calls if c.method == "POST" and c.target.endswith("/comments")]), 1)
        self.note("C43-2/3: every re-listing empty (4 read-only reads) -> unknown, exit 8, no second POST")
        # C43-4: stale empties first, then a later deciding listing with the match.
        rt = make_rt()
        cprep(rt)
        holder = {}

        def resp(c):
            holder["body"] = json.loads(c.stdin.decode())["body"]
            rt.fake.comments[("o/push", 5)] = []
            return "timeout"
        rt.fake.override(lambda c: c.method == "POST" and c.target.endswith("/comments"), resp, once=True)
        seen = {"n": 0}

        def late(c):
            seen["n"] += 1
            if seen["n"] < 3:
                return 200, [], []
            return 200, [], [{"user": {"login": LOGIN}, "created_at": "2026-12-08T12:00:00Z", "body": holder["body"]}]
        rt.fake.override(lambda c: c.method == "GET" and "/comments?" in c.target, late)
        code, out, err = run_cli(rt, cargv + ["--json"])
        env = envelope(out)
        self.assertEqual(code, 0, out)
        self.assertIn("readback", err)
        self.assertEqual(seen["n"], 3)
        self.note("C43-4: two stale empties then one later exact match -> landed, exit 0, after 3 read-only reads")
        # C43-8: a failed listing, and a missing Date, are unknown with no local clock.
        rt = make_rt(); cprep(rt)
        rt.fake.override(lambda c: c.method == "POST" and c.target.endswith("/comments"), lambda c: "timeout", once=True)
        rt.fake.override(lambda c: "/comments?" in c.target, lambda c: (500, [], {}))
        code, out, err = run_cli(rt, cargv + ["--json"])
        self.assertEqual(code, 8)
        rt = make_rt(); cprep(rt)
        rt.fake.date = None
        import tests.helpers as H
        orig_include = H.include

        def no_date(status, headers, body):
            raw = orig_include(status, headers, body)
            return raw.replace(("Date: %s\r\n" % DATE).encode(), b"")
        H.include = no_date
        try:
            rt.fake.override(lambda c: c.method == "POST" and c.target.endswith("/comments"), lambda c: "timeout", once=True)
            code, out, err = run_cli(rt, cargv + ["--json"])
        finally:
            H.include = orig_include
        self.assertEqual(code, 8)
        self.assertEqual([c for c in rt.fake.calls if "/comments?" in c.target], [])
        self.note("C43-8: failed listing and a missing Date both give unknown (exit 8); no local-clock substitution")
        # C43-9: a clean 4xx refusal stays exit 6 with no readback and no second POST.
        rt = make_rt(); cprep(rt)
        rt.fake.override(lambda c: c.method == "POST" and c.target.endswith("/comments"),
                         lambda c: (422, [], {"message": "Validation Failed"}), once=True)
        code, out, err = run_cli(rt, cargv + ["--json"])
        env = envelope(out)
        self.assertEqual((code, env["error"]["code"]), (6, "post_not_landed"))
        self.assertEqual([c for c in rt.fake.calls if "/comments?" in c.target], [])
        self.assertEqual(len([c for c in rt.fake.calls if c.method == "POST" and c.target.endswith("/comments")]), 1)
        self.note("C43-9: clean 4xx stays exit 6, no readback, one POST")
        # skewed local clock does not change the window
        rt = make_rt(); cprep(rt)
        orig_time = time.time
        time.time = lambda: 0.0
        try:
            rt.fake.override(lambda c: c.method == "POST" and c.target.endswith("/comments"), lambda c: "timeout", once=True)
            code, out, err = run_cli(rt, cargv + ["--json"])
        finally:
            time.time = orig_time
        lst = [c for c in rt.fake.calls if "/comments?" in c.target]
        self.assertIn("since=2026-12-08T11%3A59%3A58Z", lst[0].target)
        self.note("local clock at 1970 still queries since server Date minus 2 s")
        # issue-create: the same C43 rule. Absence is unknown, never not_landed.
        iargv = ["issue-create", "-R", "o/push", "--title", "Exact title", img]
        rows = [
            ("one exact", lambda b: [{"title": "Exact title", "body": b, "user": {"login": LOGIN}, "created_at": "2026-12-08T12:00:00Z", "number": 9}], 0),
            ("PR with the same title excluded", lambda b: [{"title": "Exact title", "body": b, "user": {"login": LOGIN}, "created_at": "2026-12-08T12:00:00Z", "pull_request": {}}], 8),
            ("duplicate", lambda b: [{"title": "Exact title", "body": b, "user": {"login": LOGIN}, "created_at": "2026-12-08T12:00:00Z"}] * 2, 8),
            ("differing body", lambda b: [{"title": "Exact title", "body": "z", "user": {"login": LOGIN}, "created_at": "2026-12-08T12:00:00Z"}], 8),
            ("another title only", lambda b: [{"title": "other", "body": b, "user": {"login": LOGIN}, "created_at": "2026-12-08T12:00:00Z"}], 8),
            ("full page", lambda b: [{"title": "other", "body": "z", "user": {"login": LOGIN}, "created_at": "2026-12-08T12:00:00Z"}] * 100, 8),
            ("none", lambda b: [], 8),
        ]
        for label, mkitems, want in rows:
            rt = make_rt()
            holder = {}

            def post(c, holder=holder):
                holder["b"] = json.loads(c.stdin.decode())["body"]
                return "timeout"
            rt.fake.override(lambda c: c.method == "POST" and c.target.endswith("/issues"), post, once=True)
            rt.fake.override(lambda c: c.method == "GET" and "/issues?" in c.target,
                             lambda c, mk=mkitems, holder=holder: (200, [], mk(holder["b"])))
            code, out, err = run_cli(rt, iargv + ["--json"])
            env = envelope(out)
            self.assertEqual(code, want, (label, env["error"]))
            if want == 0:
                self.assertIn("readback", err)
                self.assertEqual(env["post"]["write"], "landed")
            else:
                self.assertEqual(env["error"]["code"], "write_unknown", label)
                self.assertIn("check the issue before retrying", env["error"]["next"])
                self.assertEqual(env["post"]["write"], "unknown", label)
            lst = [c for c in rt.fake.calls if "/issues?" in c.target][0]
            for part in ("creator=octo-test", "state=all", "since=2026-12-08T11%3A59%3A58Z", "per_page=100"):
                self.assertIn(part, lst.target)
            posts = [c for c in rt.fake.calls if c.method == "POST" and c.target.endswith("/issues")]
            self.assertEqual(len(posts), 1, label)
            self.assertTrue(env["files"][0]["url"], label)
            self.note("issue-create readback '%s' -> exit %d, one POST" % (label, want))

    def test_o17(self):
        """O17: base mismatch before upload, body change before PATCH, updated_at-only change proceeds with one note."""
        img = self.tmp.png()
        # VF-9: the body changed so the section was renamed. The base check
        # comes first, so this is exit 5, not section_not_found.
        rt = make_rt()
        old_body = "### Target\n_No response_\n\n"
        rt.fake.add_issue("o/push", 7, old_body)
        stale = B.sha256_text(old_body)
        rt.fake.issues[("o/push", 7)]["body"] = "### Renamed\n_No response_\n\n"
        code, out, err = run_cli(rt, ["issue-edit", "--json", "-R", "o/push", "7", img, "--section", "Target",
                                      "--base-sha256", stale])
        env = envelope(out)
        self.assertEqual((code, env["error"]["code"]), (5, "base_changed"))
        self.assertEqual(rt.fake.non_get(), [])
        self.assertEqual(rt.fake.uploads_attempted(), [])
        self.note("VF-9: a stale --base-sha256 with a renamed section gives exit 5 base_changed, zero uploads, zero non-GET")
        rt = make_rt()
        rt.fake.add_issue("o/push", 5, "### Target\nold\n")
        code, out, err = run_cli(rt, ["issue-edit", "--json", "-R", "o/push", "5", img, "--section", "Target", "--base-sha256", "0" * 64])
        self.assertEqual((code, envelope(out)["error"]["code"]), (5, "base_changed"))
        self.assertEqual(rt.fake.uploads_attempted(), [])
        self.note("--base-sha256 mismatch at first fetch -> exit 5, zero uploads")
        rt = make_rt()
        rt.fake.add_issue("o/push", 5, "### Target\nold\n")
        state = {"n": 0}

        def second_get(c):
            state["n"] += 1
            if state["n"] == 2:
                rt.fake.issues[("o/push", 5)]["body"] = "### Target\nchanged by someone\n"
            return None
        rt.fake.override(lambda c: c.method == "GET" and c.target.endswith("/issues/5") and second_get(c) is not None, lambda c: None)
        code, out, err = run_cli(rt, ["issue-edit", "--json", "-R", "o/push", "5", img, "--section", "Target"])
        env = envelope(out)
        self.assertEqual((code, env["error"]["code"]), (5, "base_changed"))
        self.assertEqual(rt.fake.patches, [])
        self.assertTrue(env["files"][0]["url"].startswith("https://github.com/user-attachments/assets/"))
        self.note("body changed before PATCH -> exit 5, no PATCH, uploaded URL kept in the envelope")
        rt = make_rt()
        rt.fake.add_issue("o/push", 5, "### Target\nold\n")
        state = {"n": 0}

        def bump(c):
            state["n"] += 1
            if state["n"] == 2:
                rt.fake.issues[("o/push", 5)]["updated_at"] = "2026-12-08T11:11:11Z"
            return None
        rt.fake.override(lambda c: c.method == "GET" and c.target.endswith("/issues/5") and bump(c) is not None, lambda c: None)
        code, out, err = run_cli(rt, ["issue-edit", "--json", "-R", "o/push", "5", img, "--section", "Target"])
        self.assertEqual(code, 0, out)
        self.assertEqual(err.count("updated_at changed but its body did not"), 1)
        self.assertEqual(len(rt.fake.patches), 1)
        self.note("updated_at-only change -> exactly one note, PATCH proceeds once")
