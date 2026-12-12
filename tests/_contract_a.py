"""Offline contract checks O01 to O08 (mixed into OfflineContract)."""

import base64
import json
import os
import sys

from gh_img import auth, transport
from gh_img.config import Config
from gh_img.routes import web as webmod
from gh_img.redact import REDACTOR, Secret

from tests.helpers import (DATE, FIN_TOKEN, LOGIN, OTHER_SESSION, SESSION, UPLOAD_TOKEN, FAKE_CHILDREN,
                           envelope, make_rt, run_cli, secret_child)

EDIT_BODY = "### About\n\nintro\n\n### Target\n\n_No response_\n\n"


def _script(tmp, name, text):
    p = tmp.file(name, text.encode())
    os.chmod(p, 0o755)
    return p


class ContractA(object):

    def _ready_refresh_config(self):
        refresh = _script(self.tmp, "refresh-cmd", "#!/bin/sh\nexit 0\n")
        return {"auth": {"refresh": {"type": "command", "argv": [refresh]}}, "store": {"type": "command", "argv": ["fake-store"]}}

    def test_o01(self):
        """O01: every mutating subcommand and both auth commands under --dry-run send zero non-GET requests."""
        for repo in ("o/push", "o/read"):
            for argv in (
                ["upload", "--dry-run", "--json", "-R", repo, "IMG"],
                ["comment", "--dry-run", "--json", "-R", repo, "5", "IMG"],
                ["issue-edit", "--dry-run", "--json", "-R", repo, "5", "IMG", "--section", "Target"],
                ["pr-edit", "--dry-run", "--json", "-R", repo, "6", "IMG", "--section", "Target"],
                ["issue-create", "--dry-run", "--json", "-R", repo, "--title", "T", "IMG", "--caption", "c"],
                ["auth", "status", "--dry-run", "--json", "-R", repo],
                ["auth", "refresh", "--dry-run", "--json", "-R", repo],
                ["upload", "--dry-run", "--json", "--route", "repo", "--assets-repo", "o/assets", "--yes-public", "IMG"],
            ):
                rt = make_rt(config=dict(self._ready_refresh_config(), allow_public_assets=True))
                calls = []
                FAKE_CHILDREN.register("fake-store", lambda a, i, t, p, e: calls.append(("store", a)) or
                                       transport.ChildResult(0, b"", b"", False, 0))
                FAKE_CHILDREN.register("refresh-cmd", lambda a, i, t, p, e: calls.append(("refresh", a)) or
                                       transport.ChildResult(0, b"x\n", b"", False, 0))
                rt.fake.add_issue(repo, 5, EDIT_BODY)
                rt.fake.add_issue(repo, 6, EDIT_BODY, pr=True)
                img = self.tmp.png()
                code, out, err = run_cli(rt, [img if a == "IMG" else a for a in argv])
                env = envelope(out)
                self.assertEqual(code, 0, (argv, env["error"]))
                self.assertTrue(env["dry_run"])
                self.assertEqual(rt.fake.non_get(), [], argv)
                self.assertEqual(rt.fake.uploads_attempted(), [], argv)
                self.assertEqual(calls, [], argv)
                self.assertEqual(rt.fake.s3_uploads, [])
                self.note("%s %s: non-GET=0 uploads=0 store/refresh launches=0" % (repo, argv[0] if argv[0] != "auth" else " ".join(argv[:2])))

    def test_o02(self):
        """O02: missing/duplicate heading, kind mismatch, missing repo and expired session upload and post nothing."""
        cases = [
            ("section_not_found", "o/push", ["issue-edit", "-R", "o/push", "5", "IMG", "--section", "Nope"], SESSION),
            ("section_ambiguous", "o/push", ["issue-edit", "-R", "o/push", "7", "IMG", "--section", "Target"], SESSION),
            ("kind_mismatch", "o/push", ["issue-edit", "-R", "o/push", "6", "IMG", "--section", "Target"], SESSION),
            ("kind_mismatch", "o/push", ["pr-edit", "-R", "o/push", "5", "IMG", "--section", "Target"], SESSION),
            ("missing_repo", "o/push", ["comment", "5", "IMG"], SESSION),
            ("session_expired", "o/read", ["comment", "-R", "o/read", "5", "IMG"], "invalid-session-xyz"),
            ("session_expired", "o/read", ["issue-edit", "-R", "o/read", "5", "IMG", "--section", "Target"], "invalid-session-xyz"),
            ("missing_file", "o/push", ["comment", "-R", "o/push", "5", "IMG", "/nonexistent/later.png"], SESSION),
        ]
        for code_want, repo, argv, session in cases:
            rt = make_rt(session=session)
            rt.fake.add_issue(repo, 5, EDIT_BODY)
            rt.fake.add_issue(repo, 6, EDIT_BODY, pr=True)
            rt.fake.add_issue(repo, 7, "### Target\na\n### Target\nb\n")
            img = self.tmp.png()
            code, out, err = run_cli(rt, [img if a == "IMG" else a for a in argv] + ["--json"])
            env = envelope(out)
            self.assertEqual(env["error"]["code"], code_want, argv)
            self.assertEqual(rt.fake.uploads_attempted(), [], argv)
            self.assertEqual(rt.fake.posts(), [], argv)
            self.assertEqual(rt.fake.s3_uploads, [])
            self.note("%s: zero uploads, zero posts" % code_want)

    def _status(self, page_html=None, status=200, redirect=None, repo="o/read", session=SESSION, net=None):
        rt = make_rt(session=session)
        if page_html is not None or redirect is not None or status != 200 or net:
            state = {"n": 0}

            def resp(call):
                state["n"] += 1
                if net:
                    return net
                if redirect and "/login" not in call.target:
                    return 302, [("Location", redirect)], b""
                if redirect:
                    return 200, [], b"<html>login form</html>"
                return status, [], page_html
            rt.fake.override(lambda c: c.boundary == "https" and c.method == "GET", resp)
        code, out, err = run_cli(rt, ["auth", "status", "-R", repo, "--json"])
        return code, envelope(out), rt

    def test_o03(self):
        """O03: every step 0 outcome reaches its own code and message."""
        fake = make_rt().fake
        signed_out = fake.page("", token=True)
        ok_page = fake.page(LOGIN, token=True)
        cases = [
            ("signed in, login matches", ok_page, 200, None, 0, None),
            ("signed-out public page that still has an uploadToken", signed_out, 200, None, 3, "session_expired"),
            ("missing user-login marker", b'<html>"uploadToken":"x"</html>', 200, None, 3, "session_expired"),
            ("currentUser null with a login meta", ('<meta name="user-login" content="%s">"currentUser":null,"uploadToken":"x"' % LOGIN).encode(),
             200, None, 3, "session_expired"),
            ("different non-empty login", fake.page("someone-else"), 200, None, 3, "session_account_mismatch"),
            ("private repo 404", b"not found", 404, None, 3, "repo_not_visible"),
            ("redirect to /login, classified by the final URL", None, 200, "https://github.com/login?return_to=x", 3, "session_expired"),
            ("matching login but no uploadToken", fake.page(LOGIN, token=False), 200, None, 4, "web_flow_changed"),
            ("5xx twice", b"oops", 503, None, 4, "lookup_failed"),
        ]
        for label, html, status, redirect, exit_want, code_want in cases:
            code, env, rt = self._status(html, status, redirect)
            self.assertEqual(code, exit_want, label)
            self.assertEqual((env["error"] or {}).get("code"), code_want, label)
            if code_want == "session_expired":
                self.assertIn("gh-img auth refresh", env["error"]["message"])
            if code_want == "session_account_mismatch":
                self.assertIn("different account", env["error"]["message"])
            if code_want == "lookup_failed":
                self.assertEqual(len([c for c in rt.fake.calls if c.boundary == "https"]), 2, "two attempts only")
            self.note("%s -> exit %d %s" % (label, exit_want, code_want))
        code, env, rt = self._status(net="timeout")
        self.assertEqual((code, env["error"]["code"]), (4, "lookup_failed"))
        self.note("network timeout twice -> exit 4 lookup_failed")
        # Root refresh validation: login on https://github.com/, no uploadToken needed.
        rt = make_rt()
        ws = webmod.WebSession(rt.transport, Secret(SESSION), LOGIN)
        page = ws.check()
        self.assertEqual(page.login, LOGIN)
        self.assertIsNone(page.upload_token)
        ws2 = webmod.WebSession(rt.transport, Secret("invalid-session-xyz"), LOGIN)
        with self.assertRaises(Exception) as cm:
            ws2.check()
        self.assertEqual(cm.exception.code, "session_expired")
        self.note("root validation: signed-in root page passes without uploadToken; signed-out root is session_expired")

    def test_o04(self):
        """O04: auto falls back to web at most once on 401/404/non-rate 403; explicit routes never fall back."""
        fb = "token route refused (no push access); using the web session route"
        for status in (401, 404, 403):
            rt = make_rt()
            rt.fake.override(lambda c: "uploads.github.com" in c.target, lambda c, s=status: (s, [], {"message": "no"}))
            a, b = self.tmp.png("a.png", (1, 1, 1)), self.tmp.png("b.png", (2, 2, 2))
            code, out, err = run_cli(rt, ["upload", "--json", "-R", "o/push", a, b])
            env = envelope(out)
            self.assertEqual(code, 0, env["error"])
            self.assertEqual([f["route"] for f in env["files"]], ["web", "web"])
            self.assertEqual(err.count(fb), 1)
            self.assertEqual(len([c for c in rt.fake.calls if "uploads.github.com" in c.target]), 1)
            self.note("auto + token %d -> one fallback notice, routes web,web" % status)
        # mixed batch: first file token, second refused, rest web
        rt = make_rt()
        state = {"n": 0}

        def second_refused(c):
            state["n"] += 1
            return (404, [], {"message": "Not Found"}) if state["n"] == 2 else None
        rt.fake.override(lambda c: "uploads.github.com" in c.target and second_refused(c) is not None,
                         lambda c: (404, [], {"message": "Not Found"}))
        files = [self.tmp.png("m%d.png" % i, (i, i, i)) for i in range(3)]
        code, out, err = run_cli(rt, ["upload", "--json", "-R", "o/push"] + files)
        env = envelope(out)
        self.assertEqual(code, 0, env["error"])
        self.assertEqual([f["route"] for f in env["files"]], ["token", "web", "web"])
        self.assertEqual(err.count(fb), 1)
        self.note("mixed batch -> token,web,web with exactly one notice")
        # explicit token never falls back
        rt = make_rt()
        rt.fake.override(lambda c: "uploads.github.com" in c.target, lambda c: (404, [], {"message": "Not Found"}))
        code, out, err = run_cli(rt, ["upload", "--json", "--route", "token", "-R", "o/push", self.tmp.png()])
        env = envelope(out)
        self.assertEqual((code, env["error"]["code"]), (4, "upload_failed"))
        self.assertEqual([c for c in rt.fake.calls if c.boundary == "https"], [])
        self.assertNotIn(fb, err)
        self.note("explicit --route token + 404 -> exit 4, no web request, no notice")
        # explicit web never touches the token endpoint
        rt = make_rt()
        code, out, err = run_cli(rt, ["upload", "--json", "--route", "web", "-R", "o/push", self.tmp.png()])
        env = envelope(out)
        self.assertEqual(code, 0)
        self.assertEqual(env["files"][0]["route"], "web")
        self.assertEqual([c for c in rt.fake.calls if "uploads.github.com" in c.target], [])
        # rate limits retry once on the same route
        for label, resp in (("403 x-ratelimit-remaining 0", (403, [("Retry-After", "3"), ("X-RateLimit-Remaining", "0")], {"message": "API rate limit exceeded"})),
                            ("429", (429, [("Retry-After", "2")], {"message": "slow down"}))):
            rt = make_rt()
            rt.fake.override(lambda c: "uploads.github.com" in c.target, lambda c, r=resp: r, once=True)
            code, out, err = run_cli(rt, ["upload", "--json", "-R", "o/push", self.tmp.png()])
            env = envelope(out)
            self.assertEqual(code, 0, env["error"])
            self.assertEqual(env["files"][0]["route"], "token")
            self.assertEqual(rt.sleeps, [float(resp[1][0][1])])
            self.assertNotIn(fb, err)
            self.assertEqual(len([c for c in rt.fake.calls if "uploads.github.com" in c.target]), 2)
            self.note("%s -> slept Retry-After once, stayed on token" % label)
        # a rate limit whose delay exceeds the budget fails without sleeping
        rt = make_rt()
        rt.fake.override(lambda c: "uploads.github.com" in c.target, lambda c: (429, [("Retry-After", "9999")], {}))
        code, out, err = run_cli(rt, ["upload", "--json", "-R", "o/push", self.tmp.png()])
        self.assertEqual((code, envelope(out)["error"]["code"]), (4, "upload_failed"))
        self.assertEqual(rt.sleeps, [])
        # 5xx and timeout never fall back
        for label, resp in (("502", (502, [], {"message": "bad gateway"})), ("timeout", "timeout")):
            rt = make_rt()
            rt.fake.override(lambda c: "uploads.github.com" in c.target, lambda c, r=resp: r)
            code, out, err = run_cli(rt, ["upload", "--json", "-R", "o/push", self.tmp.png()])
            env = envelope(out)
            self.assertEqual((code, env["error"]["code"]), (4, "upload_failed"), label)
            self.assertNotIn(fb, err)
            self.assertEqual([c for c in rt.fake.calls if c.boundary == "https"], [])
            self.note("token %s -> exit 4, no fallback" % label)

    def test_o05(self):
        """O05: gh argv carries hostname, include, method, absolute path, MIME and encoded query; no secret or bytes."""
        rt = make_rt()
        odd = self.tmp.png("a b+c&d=e.png")
        code, out, err = run_cli(rt, ["upload", "--json", "--route", "token", "-R", "o/push", odd])
        self.assertEqual(code, 0, out)
        up = [c for c in rt.fake.calls if "uploads.github.com" in c.target][0]
        argv = up.argv
        self.assertEqual(argv[:5], ["gh", "api", "--hostname", "github.com", "--include"])
        self.assertEqual(argv[argv.index("--method") + 1], "POST")
        self.assertTrue(up.target.startswith("https://uploads.github.com/user-attachments/assets?"))
        self.assertIn("name=a+b%2Bc%26d%3De.png", up.target)
        self.assertIn("content_type=image%2Fpng", up.target)
        self.assertIn("repository_id=11", up.target)
        self.assertIn("Content-Type: image/png", argv)
        self.assertIn("Accept: application/json", argv)
        src = argv[argv.index("--input") + 1]
        self.assertTrue(os.path.isabs(src))
        self.assertEqual(src, os.path.abspath(odd))
        self.assertNotIn("-", [argv[argv.index("--input") + 1]])
        from tests.helpers import read_bytes
        data = read_bytes(odd)
        joined = "\x00".join(argv)
        self.assertNotIn(SESSION, joined)
        self.assertNotIn(data.decode("latin-1"), joined)
        self.assertEqual(up.body, data)
        self.note("token argv: hostname, include, POST, absolute https URL, encoded name/content_type, --input <abs path>")
        # every gh call, including gh api user, carries --hostname github.com
        rt = make_rt()
        rt.fake.add_issue("o/read", 5, EDIT_BODY)
        code, out, err = run_cli(rt, ["comment", "--json", "-R", "o/read", "5", self.tmp.png()])
        self.assertEqual(code, 0, out)
        gh_calls = [c for c in rt.fake.calls if c.boundary == "gh"]
        self.assertTrue(any(c.target == "user" for c in gh_calls))
        for c in gh_calls:
            self.assertEqual(c.argv[2:5], ["--hostname", "github.com", "--include"], c.argv)
            if c.method != "GET":
                self.assertEqual(c.argv[c.argv.index("--input") + 1], "-")
                self.assertIsNotNone(c.stdin)
                self.assertNotIn(c.stdin.decode(), "\x00".join(c.argv))
        self.note("relative GETs, gh api user and the JSON POST carry --hostname github.com; payload only on stdin")

    def test_o06(self):
        """O06: repo route gates, public/pushable check, stdin PUT, commit pin, video link and Python options."""
        import gh_img
        from gh_img.upload import UploadOptions, use_runtime
        base = ["upload", "--json", "--route", "repo"]
        rt = make_rt()
        code, out, err = run_cli(rt, base + [self.tmp.png()])
        self.assertEqual(envelope(out)["error"]["code"], "assets_repo_missing")
        rt = make_rt()
        code, out, err = run_cli(rt, base + ["--assets-repo", "o/assets", self.tmp.png()])
        self.assertEqual(envelope(out)["error"]["code"], "public_assets_not_allowed")
        rt = make_rt(config={"allow_public_assets": True})
        code, out, err = run_cli(rt, base + ["--assets-repo", "o/assets", self.tmp.png()])
        self.assertEqual(envelope(out)["error"]["code"], "public_confirmation_missing")
        for bad in ("o/privassets", "o/read"):
            rt = make_rt(config={"allow_public_assets": True})
            code, out, err = run_cli(rt, base + ["--assets-repo", bad, "--yes-public", self.tmp.png()])
            self.assertEqual((code, envelope(out)["error"]["code"]), (2, "assets_repo_unusable"), bad)
        for c in ("assets_repo_missing", "public_assets_not_allowed", "public_confirmation_missing", "assets_repo_unusable"):
            self.note("gate refusal %s, exit 2, nothing written" % c)
        rt = make_rt(config={"allow_public_assets": True, "assets_repo": "o/assets"})
        vid = self.tmp.file("clip.mp4", b"\x00\x00\x00\x18ftypisom" + b"\x00" * 100)
        code, out, err = run_cli(rt, base + ["--yes-public", self.tmp.png(), vid])
        env = envelope(out)
        self.assertEqual(code, 0, env["error"])
        puts = [c for c in rt.fake.calls if c.method == "PUT"]
        self.assertEqual(len(puts), 2)
        for c in puts:
            self.assertEqual(c.argv[c.argv.index("--input") + 1], "-")
            self.assertIn(b'"content"', c.stdin)
        img, video = env["files"]
        self.assertRegex(img["url"], r"^https://github\.com/o/assets/raw/c0ffee[0-9]+/\d{4}/\d{2}/[0-9a-f]{12}-shot\.png$")
        self.assertEqual(img["markdown"], "![shot](%s)" % img["url"])
        self.assertEqual(video["markdown"], "[clip](%s)" % video["url"])
        self.assertIn("PUBLIC", err)
        self.note("repo route: stdin JSON PUT, commit-pinned raw URL, image Markdown, video as a plain link, public warning")
        # VF-11: the confirmation prompt goes to stderr and reads stdin, so stdout stays clean.
        import io as _io
        from gh_img.routes import repo as _repo

        class TTY(_io.StringIO):
            def isatty(self):
                return True
        out_buf, err_buf = _io.StringIO(), TTY()
        saved = (sys.stdin, sys.stdout, sys.stderr)
        sys.stdin, sys.stdout, sys.stderr = TTY("yes\n"), out_buf, err_buf
        try:
            self.assertTrue(_repo.check_gates("o/assets", True, False, False))
        finally:
            sys.stdin, sys.stdout, sys.stderr = saved
        self.assertEqual(out_buf.getvalue(), "", "the prompt wrote to stdout")
        self.assertIn("become public", err_buf.getvalue())
        saved = (sys.stdin, sys.stdout, sys.stderr)
        sys.stdin, sys.stdout, sys.stderr = TTY("no\n"), _io.StringIO(), TTY()
        try:
            with self.assertRaises(Exception) as cm:
                _repo.check_gates("o/assets", True, False, False)
            self.assertEqual(cm.exception.code, "public_confirmation_missing")
        finally:
            sys.stdin, sys.stdout, sys.stderr = saved
        self.note("VF-11: the TTY confirmation prompt writes to stderr only; a declined answer is exit 2")
        # VF-16: plain output after a post names what changed before the URL.
        rt = make_rt()
        rt.fake.add_issue("o/push", 5, "### Target\n\n_No response_\n\n")
        code, out, err = run_cli(rt, ["issue-edit", "-R", "o/push", "5", self.tmp.png("plain.png"), "--section", "Target"])
        self.assertEqual(code, 0, err)
        first = [l for l in out.splitlines() if l.strip()][0]
        self.assertTrue(first.startswith("replaced section 'Target' in o/push#5: https://github.com/"), first)
        self.note("VF-16: plain output reads 'replaced section ... on o/push#5: <url>', then the URL alone")
        # VF-11: the PUBLIC warning is emitted before the PUT, and survives a failing PUT.
        seen = []
        rt = make_rt(config={"allow_public_assets": True})
        rt.fake.override(lambda c: c.method == "PUT", lambda c: (seen.append("put") or (500, [], {"message": "boom"})))
        original_notice = rt.notice

        def spy(line):
            seen.append("notice" if "PUBLIC" in line else "other")
            original_notice(line)
        rt.notice = spy
        rt.err = spy
        code, out, err = run_cli(rt, base + ["--yes-public", "--assets-repo", "o/assets", self.tmp.png("w.png")])
        self.assertIn("notice", seen)
        self.assertLess(seen.index("notice"), seen.index("put"), seen)
        self.assertIn("PUBLIC", err)
        self.note("VF-11: the PUBLIC warning reaches the notice callback before the PUT, and a failing PUT keeps it")
        for bad in ("noslash", "a/b/c", ""):
            rt = make_rt(config={"allow_public_assets": True})
            code, out, err = run_cli(rt, ["upload", "--json", "--route", "repo", "--assets-repo", bad,
                                          "--yes-public", self.tmp.png("x.png")])
            env = envelope(out)
            self.assertEqual((code, env["error"]["code"]), (2, "usage" if bad else "assets_repo_missing"), bad)
            self.assertEqual(rt.fake.non_get(), [])
        self.note("VF-11: an assets repository name that is not owner/name is usage (exit 2), not an internal error")
        rt = make_rt(config={"allow_public_assets": True})
        with use_runtime(rt):
            res = gh_img.upload([self.tmp.png("api.png", (9, 9, 9))],
                                options=UploadOptions(route="repo", assets_repo="o/assets", yes_public=True))
        self.assertEqual(res.files[0].route, "repo")
        self.assertIn("/o/assets/raw/", res.files[0].url)
        self.note("UploadOptions(route='repo', assets_repo=..., yes_public=True) reaches the same route")

    def test_o07(self):
        """O07: cookie policy, no Cookie to uploads/S3, URL validation, no redirects on steps 1-3, multipart order, retries."""
        jar = webmod.build_jar(Secret(SESSION))
        cookies = sorted(jar, key=lambda c: c.name)
        self.assertEqual([c.name for c in cookies], ["__Host-user_session_same_site", "user_session"])
        for c in cookies:
            self.assertEqual((c.domain, c.domain_specified, c.domain_initial_dot, c.secure, c.path),
                             ("github.com", False, False, True, "/"))
        self.assertEqual(jar._policy.strict_ns_domain, jar._policy.DomainStrictNonDomain)
        rt = make_rt()
        rt.transport.send("GET", "https://uploads.github.com/probe", jar=jar)
        rt.transport.send("GET", "https://github.com/o/read", jar=jar)
        probe, gh = rt.fake.calls[-2], rt.fake.calls[-1]
        self.assertIsNone(probe.cookie)
        self.assertIn("user_session=", gh.cookie)
        self.note("host-only cookies: Cookie goes to github.com, never to uploads.github.com")
        rt = make_rt()
        code, out, err = run_cli(rt, ["upload", "--json", "--route", "web", "-R", "o/push", self.tmp.png()])
        self.assertEqual(code, 0, out)
        s3 = [c for c in rt.fake.calls if ".s3.amazonaws.com" in c.target]
        self.assertEqual(len(s3), 1)
        self.assertIsNone(s3[0].cookie)
        self.assertNotIn("Cookie", s3[0].headers)
        pol = [c for c in rt.fake.calls if "/upload/policies/assets" in c.target][0]
        self.assertEqual(webmod.parse_multipart_names(pol.headers["Content-Type"], pol.body),
                         ["name", "size", "content_type", "authenticity_token", "repository_id"])
        self.assertIn(UPLOAD_TOKEN.encode(), pol.body)
        names = webmod.parse_multipart_names(s3[0].headers["Content-Type"], s3[0].body)
        self.assertEqual(names, ["key", "acl", "policy", "X-Amz-Signature", "Content-Type", "file"])
        self.assertEqual(len(names), len(set(names)))
        fin = [c for c in rt.fake.calls if c.method == "PUT" and "/upload/assets/" in c.target][0]
        self.assertEqual(webmod.parse_multipart_names(fin.headers["Content-Type"], fin.body), ["authenticity_token"])
        self.assertIn(FIN_TOKEN.encode(), fin.body)
        self.note("S3 request has no Cookie; step 1 fields in order; step 2 form fields once each then file last; step 3 token from policy")
        bad = [
            ("upload_url", "http://fake-bucket.s3.amazonaws.com"), ("upload_url", "https://evil.example.com"),
            ("upload_url", "https://user:pw" + "@fake-bucket.s3.amazonaws.com"), ("upload_url", "https://fake-bucket.s3.amazonaws.com/a/../b"),
            ("upload_url", "https://fake-bucket.s3.amazonaws.com/?x=1"), ("asset_upload_url", "/elsewhere/1"),
            ("asset_upload_url", "/upload/../admin"), ("asset_upload_url", "/upload/assets/1?x=1"),
            ("href", "https://evil.example.com/user-attachments/assets/1"), ("href", "https://github.com/user-attachments/assets/a?x=1"),
        ]
        for key, value in bad:
            rt = make_rt()
            orig = rt.fake.web_route

            def tamper(call, key=key, value=value, orig=orig):
                status, hdrs, body = orig(call)
                d = json.loads(body)
                if key == "href":
                    d["asset"]["href"] = value
                else:
                    d[key] = value
                return status, hdrs, json.dumps(d).encode()
            rt.fake.override(lambda c: "/upload/policies/assets" in c.target, tamper)
            code, out, err = run_cli(rt, ["upload", "--json", "--route", "web", "-R", "o/push", self.tmp.png()])
            env = envelope(out)
            self.assertEqual((code, env["error"]["code"]), (4, "unsafe_server_url"), (key, value))
            self.assertEqual([c for c in rt.fake.calls if ".s3.amazonaws.com" in c.target or "evil" in c.target], [])
        self.note("10 malformed server URLs (scheme, host, userinfo, traversal, query, path, href) refused before step 2")
        for step, match, method in (("step 1", "/upload/policies/assets", "POST"), ("step 3", "/upload/assets/", "PUT")):
            rt = make_rt()
            rt.fake.override(lambda c, m=match, me=method: m in c.target and c.method == me,
                             lambda c: (302, [("Location", "https://github.com/elsewhere")], b""))
            code, out, err = run_cli(rt, ["upload", "--json", "--route", "web", "-R", "o/push", self.tmp.png()])
            self.assertEqual((code, envelope(out)["error"]["code"]), (4, "upload_failed"))
            self.assertEqual([c for c in rt.fake.calls if "elsewhere" in c.target], [], step)
            self.note("%s 302 is not followed" % step)
        rt = make_rt()
        rt.fake.override(lambda c: c.method == "GET" and c.target == "https://github.com/o/read",
                         lambda c: (302, [("Location", "/login?return_to=%2Fo%2Fread")], b""))
        code, out, err = run_cli(rt, ["auth", "status", "-R", "o/read", "--json"])
        self.assertEqual(envelope(out)["error"]["code"], "session_expired")
        self.note("step 0 follows the redirect and classifies the final /login URL as expired")
        for label, match, method, resp, want_attempts in (
                ("step 1 5xx", "/upload/policies/assets", "POST", (500, [], b"x"), 2),
                ("step 3 5xx", "/upload/assets/", "PUT", (500, [], b"x"), 3),
                ("step 2 network", ".s3.amazonaws.com", "POST", "neterr", 2)):
            rt = make_rt()
            rt.fake.override(lambda c, m=match, me=method: m in c.target and c.method == me, lambda c, r=resp: r)
            code, out, err = run_cli(rt, ["upload", "--json", "--route", "web", "-R", "o/push", self.tmp.png()])
            self.assertEqual((code, envelope(out)["error"]["code"]), (4, "upload_failed"), label)
            n = len([c for c in rt.fake.calls if match in c.target and c.method == method])
            self.assertEqual(n, want_attempts, label)
            self.note("%s -> %d attempts then upload_failed" % (label, want_attempts))
        rt = make_rt()
        rt.fake.override(lambda c: ".s3.amazonaws.com" in c.target, lambda c: (403, [], b"<Error><Message>Invalid according to Policy: x</Message></Error>"), once=True)
        code, out, err = run_cli(rt, ["upload", "--json", "--route", "web", "-R", "o/push", self.tmp.png()])
        self.assertEqual(code, 0, out)
        self.assertEqual(rt.fake.policies, 2)
        self.note("S3 'Invalid according to Policy' restarts the file at step 1 once")

    def test_o08(self):
        """O08: JWT, query, cookie, header, body and exception canaries never reach stdout, stderr or debug output."""
        jwt = ".".join(base64.urlsafe_b64encode(part).decode().rstrip("=")
                      for part in (b'{"alg":"HS256"}', b'{"sub":"canary"}', b"signaturecanary"))
        header_canary = "header-canary-5f2b"
        body_canary = "body-canary-91ad"
        rt = make_rt(debug_http=True)
        orig = rt.fake.web_route

        def noisy(call):
            status, hdrs, body = orig(call)
            hdrs = list(hdrs) + [("X-Secret-Header", header_canary), ("Set-Cookie", "logged_in=" + body_canary)]
            if "/upload/policies/assets" in call.target:
                d = json.loads(body)
                d["note"] = body_canary
                d["form"]["X-Amz-Credential"] = jwt
                body = json.dumps(d).encode()
            return status, hdrs, body
        rt.fake.override(lambda c: c.boundary == "https", noisy)
        rt.fake.override(lambda c: "uploads.github.com" in c.target, lambda c: (201, [("Location", "https://x/?token=" + jwt)],
                                                                                 {"url": "https://github.com/user-attachments/assets/abc", "token": jwt}))
        code, out, err = run_cli(rt, ["upload", "--json", "--debug-http", "--route", "web", "-R", "o/push", self.tmp.png()])
        self.assertEqual(code, 0, out)
        code2, out2, err2 = run_cli(rt, ["upload", "--json", "--debug-http", "--route", "token", "-R", "o/push", self.tmp.png("t.png")])
        for text in (out, err, out2, err2):
            for canary in (jwt, header_canary, body_canary, SESSION, UPLOAD_TOKEN, FIN_TOKEN, "synthetic-sig", "synthetic-policy"):
                self.assertNotIn(canary, text)
        self.assertIn("http: GET https://github.com/o/push -> 200", err)
        self.assertIn("http: POST https://uploads.github.com/user-attachments/assets?<redacted> -> 201", err2)
        self.assertIn("location: https://x/?<redacted>", err2)
        self.assertNotIn("x-secret-header", err.lower())
        import http.client
        self.assertEqual(http.client.HTTPConnection.debuglevel, 0)
        self.note("debug-http shows only allowlisted headers, queries scrubbed, no canary in any stream")
        # error paths: a failing source that echoes the value, a network error with a canary in the URL
        rt = make_rt()
        FAKE_CHILDREN.register("fake-secret", lambda a, i, t, p, e: transport.ChildResult(1, (SESSION + "\n").encode(),
                                                                                         ("bad " + SESSION).encode(), False, 0))
        code, out, err = run_cli(rt, ["auth", "status", "-R", "o/read"])
        self.assertEqual(code, 3)
        self.assertNotIn(SESSION, out + err)
        rt = make_rt()
        rt.fake.override(lambda c: c.boundary == "https", lambda c: "neterr")
        code, out, err = run_cli(rt, ["auth", "status", "-R", "o/read", "--debug-http"])
        self.assertNotIn(SESSION, out + err)
        # VF-17: a canary in the URL of a real network error.
        from gh_img import transport as T

        class Failing(object):
            def __init__(self, host, read_timeout=None, **kw):
                pass

            def set_debuglevel(self, level):
                pass

            def request(self, *a, **kw):
                pass

            def getresponse(self):
                raise ConnectionResetError("reset")

            def close(self):
                pass
        tr = T.Transport(connection_class=Failing)
        try:
            tr.send("GET", "https://github.com/x?jwt=%s&sig=abc" % jwt)
        except T.NetworkError as e:
            self.assertNotIn(jwt, str(e))
            self.assertIn("?<redacted>", str(e))
        else:
            self.fail("the failing connection did not raise")
        self.note("VF-17: a network error whose URL carries a JWT-shaped query leaks neither the value nor the query")
        self.assertEqual(REDACTOR.redact("see https://h/x?jwt=%s&sig=abc" % jwt), "see https://h/x?<redacted>")
        self.assertEqual(REDACTOR.redact("Cookie: user_session=%s" % "zzzzzzzz"), "Cookie: <redacted>")
        self.note("failing source and network-error paths leak no canary; redactor scrubs query, cookie header and JWT")
        # VF-1: GitHub's own refusal text, echoed through the JSON error path.
        for mode in ("plain", "json"):
            rt = make_rt()
            rt.fake.add_issue("o/read", 5, "hello\n")
            rt.fake.override(lambda c: c.boundary == "gh" and c.method == "POST" and c.target.endswith("/issues/5/comments"),
                             lambda c: (422, [], {"message": "rejected " + SESSION + " and " + UPLOAD_TOKEN}), once=True)
            argv = ["comment", "--route", "web", "-R", "o/read", "5", self.tmp.png("v1.png")] + (["--json"] if mode == "json" else [])
            code, out, err = run_cli(rt, argv)
            self.assertEqual(code, 6, mode)
            for text in (out, err):
                self.assertNotIn(SESSION, text, mode)
                self.assertNotIn(UPLOAD_TOKEN, text, mode)
            if mode == "json":
                env = envelope(out)
                self.assertEqual(env["error"]["code"], "post_not_landed")
                self.assertIn("REDACTED", env["error"]["message"])
                self.assertEqual(env["post"]["write"], "not_landed")
                self.assertTrue(env["files"][0]["url"])
        self.note("VF-1: a 422 that echoes the session and the uploadToken leaks neither in plain or JSON output; "
                  "one JSON line, exit 6, uploaded URL kept, post.write=not_landed")
        # VF-1: a registered value with quote and backslash characters, and a token-shaped query canary.
        odd = 'va"lue\\with\'quote'
        rt = make_rt()
        FAKE_CHILDREN.register("fake-secret", secret_child(odd))
        rt.fake.override(lambda c: c.boundary == "https", lambda c: (200, [], rt.fake.page(LOGIN)))
        rt.fake.override(lambda c: c.boundary == "https" and c.method == "POST",
                         lambda c: (422, [], {"message": "refused: %s and https://h/x.jwt=abc&sig=def" % odd}), once=True)
        rt.fake.override(lambda c: c.boundary == "https" and c.method == "POST",
                         lambda c: (422, [], {"message": "refused: %s" % odd}), once=True)
        code, out, err = run_cli(rt, ["auth", "status", "-R", "o/read", "--json"])
        for text in (out, err):
            self.assertNotIn(odd, text)
            self.assertNotIn(json.dumps(odd)[1:-1], text)
        self.note("VF-1: a value with quote and backslash characters is caught in both its raw and JSON-escaped spelling")
        # VF-1: a short accepted secret is protected at the store boundary.
        short = "q9"
        rt = make_rt(config={"auth": {"refresh": {"type": "command", "argv": ["fake-refresh"]}},
                             "store": {"type": "command", "argv": ["fake-store"]}})
        rt.fake.valid_sessions[short] = LOGIN
        FAKE_CHILDREN.register("fake-refresh", lambda *a: transport.ChildResult(0, (short + "\n").encode(), b"", False, 0))
        FAKE_CHILDREN.register("fake-store", lambda a, i, t, p, e: transport.ChildResult(2, b"", ("saved " + short).encode(), False, 0))
        orig_exe = auth._exe
        auth._exe = lambda p: p
        try:
            for mode in ("plain", "json"):
                code, out, err = run_cli(rt, ["auth", "refresh", "-R", "o/read"] + (["--json"] if mode == "json" else []))
                self.assertEqual(code, 3, mode)
                self.assertNotIn(short, out + err, mode)
        finally:
            auth._exe = orig_exe
        rt.fake.valid_sessions.pop(short, None)
        self.note("VF-1: a 2-character accepted secret echoed by a failing store appears in neither stream")
