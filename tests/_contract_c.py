"""Offline contract checks O18 to O25 (mixed into OfflineContract)."""

import inspect
import json
import os
import re
import shutil
import ssl
import subprocess
import sys

import gh_img
from gh_img import auth, body as B, errors, transport, validate as V
from gh_img.config import Config
from gh_img.errors import CODE_TABLE
from gh_img.redact import Secret
from gh_img.signin import flow as F

from tests import signin_fakes as SF
from tests.helpers import (LOGIN, OTHER_SESSION, REAL_RUN_CHILD, ROOT, SAMPLES, SESSION, FAKE_CHILDREN, envelope,
                           make_rt, mp4_bytes, png_bytes, run_cli)


def sized(tmp, name, head, size):
    p = os.path.join(tmp.path, name)
    with open(p, "wb") as fh:
        fh.write(head)
        fh.truncate(size)
    return p


class FakeFFmpeg(object):
    """Writes an MP4-shaped output of scripted sizes; records argv."""

    def __init__(self, sizes, fail=False, audio=True):
        self.sizes = list(sizes)
        self.fail = fail
        self.audio = audio
        self.calls = []

    def ffprobe(self, argv, input, timeout, pass_fds, env):
        streams = [{"codec_type": "video"}] + ([{"codec_type": "audio"}] if self.audio else [])
        return transport.ChildResult(0, json.dumps({"format": {"duration": "20.0"}, "streams": streams}).encode(), b"", False, 0)

    def ffmpeg(self, argv, input, timeout, pass_fds, env):
        self.calls.append(list(argv))
        if self.fail:
            return transport.ChildResult(1, b"", b"encoder error", False, 0)
        size = self.sizes.pop(0)
        with open(argv[-1], "wb") as fh:
            fh.write(mp4_bytes())
            fh.truncate(size)
        return transport.ChildResult(0, b"", b"", False, 0)

    def install(self):
        FAKE_CHILDREN.register("ffmpeg", self.ffmpeg)
        FAKE_CHILDREN.register("ffprobe", self.ffprobe)


class ContractC(object):

    def test_o18(self):
        """O18: decimal limits at the boundaries, no plan lookup, every brand and extension, SVG/text/mismatch, duplicates."""
        cases = [
            ("img 9,999,999", ".png", 9999999, "free", None), ("img 10,000,000", ".png", 10000000, "free", None),
            ("img 10,000,001", ".png", 10000001, "free", "too_large"),
            ("img paid 10,000,001 (images never rise)", ".png", 10000001, "paid", "too_large"),
            ("vid free 10,000,000", ".mp4", 10000000, "free", None), ("vid free 10,000,001", ".mp4", 10000001, "free", "too_large"),
            ("vid paid 100,000,000", ".mp4", 100000000, "paid", None), ("vid paid 100,000,001", ".mp4", 100000001, "paid", "too_large"),
        ]
        for label, ext, size, plan, want in cases:
            p = sized(self.tmp, "b" + ext, SAMPLES[ext][:32], size)
            try:
                info = V.validate_file(p, assume_plan=plan)
                got = None
                self.assertEqual(info.size, size)
            except errors.ValidationError as e:
                got = e.code
                self.assertIn("%.1f MB" % (size / 1e6), e.message)
            self.assertEqual(got, want, label)
            os.unlink(p)
            self.note("%s -> %s" % (label, want or "accepted"))
        e = None
        try:
            V.validate_file(sized(self.tmp, "big.mp4", SAMPLES[".mp4"][:32], 24200000))
        except errors.ValidationError as err:
            e = err
        self.assertEqual(e.message, "big.mp4 is 24.2 MB; the limit is 10.0 MB. The 10.0 MB limit applies unless "
                                    "--assume-plan paid is given. Use --compress to make a smaller copy.")
        rt = make_rt()
        code, out, err = run_cli(rt, ["upload", "--json", "--dry-run", "-R", "o/push", self.tmp.png()])
        self.assertEqual(code, 0)
        self.assertFalse([c for c in rt.fake.calls if "plan" in c.target or c.target == "user"])
        self.note("no plan lookup: the only gh call is the repository lookup")
        for ext, data in SAMPLES.items():
            for variant in (ext, ext.upper(), ext[:2] + ext[2:].upper()):
                info = V.validate_file(self.tmp.file("f" + variant, data))
                self.assertTrue(info.content_type.startswith(("image/", "video/")))
        brands = {b"isom": "video/mp4", b"iso2": "video/mp4", b"iso4": "video/mp4", b"iso5": "video/mp4", b"iso6": "video/mp4",
                  b"mp41": "video/mp4", b"mp42": "video/mp4", b"mp71": "video/mp4", b"dash": "video/mp4", b"avc1": "video/mp4",
                  b"M4V ": "video/mp4", b"qt  ": "video/quicktime"}
        for brand, mime in brands.items():
            self.assertEqual(V.sniff(mp4_bytes(brand)), mime, brand)
        for ext in (".jpeg", ".jpe", ".m4v", ".qt"):
            V.validate_file(self.tmp.file("alt" + ext, SAMPLES[".jpg"] if ext.startswith(".jp") else (mp4_bytes(b"qt  ") if ext == ".qt" else mp4_bytes(b"M4V "))))
        self.note("12 ftyp brands incl. 'qt  ' and 'M4V '; all 13 extensions, case-insensitive")
        for name, data, want in (("x.svg", png_bytes(), "unsupported_type"), ("x.png", b"<svg xmlns='x'></svg>", "unsupported_type"),
                                 ("x.png", b"<?xml version='1.0'?><svg/>", "unsupported_type"), ("notes.png", b"plain text file\n", "unsupported_type"),
                                 ("rec.png", SAMPLES[".jpg"], "extension_mismatch"), ("clip.mp4", SAMPLES[".mov"], "extension_mismatch")):
            with self.assertRaises(errors.ValidationError) as cm:
                V.validate_file(self.tmp.file(name, data))
            self.assertEqual(cm.exception.code, want, name)
        with self.assertRaises(errors.ValidationError) as cm:
            V.validate_file(self.tmp.file("rec.png", SAMPLES[".jpg"]))
        self.assertEqual(cm.exception.message, "rec.png is really a JPEG; rename it to rec.jpg")
        self.note("SVG by name and by content, text and mismatches refused; rename suggested")
        rt = make_rt()
        a = self.tmp.png("dup.png")
        link = os.path.join(self.tmp.path, "dup-link.png")
        os.symlink(a, link)
        odd = self.tmp.png("we[ird] <name> (1).png", (5, 5, 5))
        code, out, err = run_cli(rt, ["upload", "--json", "-R", "o/push", a, a, link, odd])
        env = envelope(out)
        self.assertEqual(code, 0, env["error"])
        self.assertEqual(len(env["files"]), 2)
        self.assertEqual(err.count("given more than once"), 2)
        self.assertEqual(len(rt.fake.uploaded), 2)
        self.assertEqual(env["files"][1]["markdown"].split("](")[0], "![weird name (1)")
        self.note("same realpath (also via symlink) uploads once with a note; odd names sanitized in alt text")

    def test_o19(self):
        """O19: fake ffmpeg: settings, two passes, measured output, missing tool, no-replace naming and cleanup."""
        src = sized(self.tmp, "rec.mp4", SAMPLES[".mp4"][:32], 24000000)
        before = (V.sha256_file(src), os.path.getmtime(src))
        rt = make_rt()
        ff = FakeFFmpeg([12000000, 8000000])
        ff.install()
        transport.CHILD_RUNNER[:] = [rt.fake.gh_child]
        self.tmp.file("rec.gh-img.mp4", b"existing")
        code, out, err = run_cli(rt, ["upload", "--json", "--compress", "--route", "token", "-R", "o/push", src])
        env = envelope(out)
        self.assertEqual(code, 0, env["error"])
        self.assertEqual(len(ff.calls), 2)
        a1 = ff.calls[0]
        for flag in ("-c:v", "libx264", "-profile:v", "high", "-pix_fmt", "yuv420p", "-movflags", "+faststart", "-f", "mp4",
                     "-c:a", "aac"):
            self.assertIn(flag, a1)
        self.assertIn("min(1080,ih)", a1[a1.index("-vf") + 1])
        self.assertTrue(os.path.isabs(a1[0]) and os.path.isabs(a1[a1.index("-i") + 1]))
        b1 = int(a1[a1.index("-b:v") + 1][:-1])
        b2 = int(ff.calls[1][ff.calls[1].index("-b:v") + 1][:-1])
        self.assertLess(b2, b1)
        for c in ff.calls:
            self.assertEqual(os.path.dirname(c[-1]), self.tmp.path)
            self.assertTrue(c[-1].endswith(".mp4"))
        self.assertEqual(env["files"][0]["file"], os.path.join(self.tmp.path, "rec.gh-img-1.mp4"))
        self.assertEqual(env["files"][0]["size"], 8000000)
        with open(os.path.join(self.tmp.path, "rec.gh-img.mp4"), "rb") as fh:
            self.assertEqual(fh.read(), b"existing")
        self.assertEqual((V.sha256_file(src), os.path.getmtime(src)), before)
        leftovers = [n for n in os.listdir(self.tmp.path) if n.startswith(".rec.gh-img-")]
        self.assertEqual(leftovers, [])
        self.assertEqual(len(rt.fake.uploaded), 1)
        self.note("two passes (second at lower bitrate), H.264 High/yuv420p/faststart/<=1080p/AAC, same-dir .mp4 temps, "
                  "existing output kept, next free name used, original unchanged, temps removed")
        # still too large after two passes
        rt = make_rt()
        FakeFFmpeg([12000000, 11000000], audio=False).install()
        code, out, err = run_cli(rt, ["upload", "--json", "--compress", "-R", "o/push", src])
        env = envelope(out)
        self.assertEqual((code, env["error"]["code"]), (2, "compress_failed"))
        self.assertIn("12.0 MB", env["error"]["message"])
        self.assertIn("11.0 MB", env["error"]["message"])
        self.assertEqual(rt.fake.uploaded, [])
        # ffmpeg fails
        rt = make_rt()
        FakeFFmpeg([], fail=True).install()
        code, out, err = run_cli(rt, ["upload", "--json", "--compress", "-R", "o/push", src])
        self.assertEqual(envelope(out)["error"]["code"], "compress_failed")
        self.assertEqual([n for n in os.listdir(self.tmp.path) if n.startswith(".rec.gh-img-")], [])
        self.note("too large after two passes names both sizes; failed encode is compress_failed; temps removed")
        # dry run encodes, reports the measured size, creates no final file and uploads nothing
        rt = make_rt()
        FakeFFmpeg([7000000]).install()
        listing = sorted(os.listdir(self.tmp.path))
        code, out, err = run_cli(rt, ["upload", "--json", "--dry-run", "--compress", "-R", "o/push", src])
        env = envelope(out)
        self.assertEqual(code, 0, env["error"])
        self.assertEqual(env["files"][0]["size"], 7000000)
        self.assertEqual(sorted(os.listdir(self.tmp.path)), listing)
        self.assertEqual(rt.fake.uploads_attempted(), [])
        self.assertIn("7000000 bytes", err)
        self.note("dry-run compress measured 7,000,000 bytes, left no file behind, uploaded nothing")
        # missing tool: exit 7 only when needed
        rt = make_rt()
        orig = shutil.which
        shutil.which = lambda n, *a, **k: None if n in ("ffmpeg", "ffprobe") else orig(n, *a, **k)
        try:
            code, out, err = run_cli(rt, ["upload", "--json", "--compress", "-R", "o/push", src])
            self.assertEqual((code, envelope(out)["error"]["code"]), (7, "dependency_missing"))
            code, out, err = run_cli(make_rt(), ["upload", "--json", "--dry-run", "-R", "o/push", self.tmp.png()])
            self.assertEqual(code, 0)
        finally:
            shutil.which = orig
        self.note("missing ffmpeg -> exit 7 only with --compress")
        # VF-12: without an atomic no-replace publish the copy is refused and nothing partial is left.
        rt = make_rt()
        FakeFFmpeg([7000000]).install()
        real_link = os.link

        def no_link(a, b, *args, **kw):
            raise OSError("cross-device link")
        os.link = no_link
        try:
            listing = sorted(os.listdir(self.tmp.path))
            code, out, err = run_cli(rt, ["upload", "--json", "--compress", "-R", "o/push", src])
        finally:
            os.link = real_link
        env = envelope(out)
        self.assertEqual((code, env["error"]["code"]), (2, "compress_failed"))
        self.assertIn("not kept", env["error"]["message"])
        self.assertEqual(sorted(os.listdir(self.tmp.path)), listing, "no partial final file")
        self.assertEqual(rt.fake.uploaded, [])
        self.assertEqual((V.sha256_file(src), os.path.getmtime(src)), before)
        self.note("VF-12: when the folder cannot hard-link, compression refuses with compress_failed, leaves no partial "
                  "final file, no temp file, and the original unchanged")
        # --compress on an image is too_large; bad --target-size is usage
        code, out, err = run_cli(make_rt(), ["upload", "--json", "--compress", "-R", "o/push", self.tmp.png()])
        self.assertEqual(envelope(out)["error"]["code"], "too_large")
        for bad in ("0", "-5", "20M", "abc"):
            code, out, err = run_cli(make_rt(), ["upload", "--json", "--compress", "--target-size", bad, "-R", "o/push", src])
            self.assertEqual(envelope(out)["error"]["code"], "usage", bad)
        self.note("--compress on an image -> too_large; target-size 0/negative/over-cap/garbage -> usage")

    def test_o20(self):
        """O20: alt removal and suffixes, caption escaping, mention refusal on every caption command, text above media."""
        d1, d2 = os.path.join(self.tmp.path, "a"), os.path.join(self.tmp.path, "b")
        os.makedirs(d1)
        os.makedirs(d2)
        self.assertEqual(V.assign_alts([os.path.join(d1, "x.png"), os.path.join(d2, "x.png"), "/q/x.gif"]), ["x", "x-2", "x-3"])
        self.assertEqual(V.alt_text("/q/[a]<b>\\c\x07d.png"), "abcd")
        self.assertEqual(V.alt_text("/q/[]<>.png"), "attachment")
        for cap, want in (("# head", "\\# head"), ("> quote", "\\> quote"), ("- item", "\\- item"), ("+ item", "\\+ item"),
                          ("* item", "\\* item"), ("1. first", "1\\. first"), ("2) second", "2\\) second"),
                          ("ends with \\", "ends with \\\\"), ("indent\there\x01", "indent here"), ("Settings > General", "Settings > General")):
            self.assertEqual(B.prepare_caption(cap), want, cap)
        with self.assertRaises(errors.ValidationError) as cm:
            B.prepare_caption("two\nlines")
        self.assertEqual(cm.exception.code, "usage")
        self.note("alt strips []<>\\ and controls, empty -> attachment, duplicates -2/-3; caption markers escaped")
        img = self.tmp.png()
        for argv in (["comment", "-R", "o/push", "5", img], ["issue-edit", "-R", "o/push", "5", img, "--section", "Target"],
                     ["pr-edit", "-R", "o/push", "6", img, "--section", "Target"], ["issue-create", "-R", "o/push", "--title", "T", img]):
            rt = make_rt()
            rt.fake.add_issue("o/push", 5, "### Target\nx\n")
            rt.fake.add_issue("o/push", 6, "### Target\nx\n", pr=True)
            code, out, err = run_cli(rt, argv + ["--json", "--dry-run", "--caption", "thanks @someone"])
            self.assertEqual(envelope(out)["error"]["code"], "mention_refused", argv[0])
            code, out, err = run_cli(rt, argv + ["--json", "--dry-run", "--caption", "thanks @someone", "--allow-mentions"])
            self.assertEqual(code, 0, argv[0])
        self.note("@ refused on comment, issue-edit, pr-edit, issue-create; allowed with --allow-mentions")
        rt = make_rt()
        rt.fake.add_issue("o/push", 5, "x")
        code, out, err = run_cli(rt, ["comment", "--json", "--dry-run", "-R", "o/push", "5", img, "--body", "Hello there",
                                      "--caption", "c"])
        self.assertEqual(envelope(out)["intended_body"], "Hello there\n\n![shot](<gh-img-upload-1>)\n\nc")
        rt = make_rt()
        rt.fake.add_issue("o/push", 5, "### Target\nold\n")
        code, out, err = run_cli(rt, ["issue-edit", "--json", "--dry-run", "-R", "o/push", "5", img, "--section", "Target",
                                      "--body", "Above"])
        self.assertEqual(envelope(out)["inserted"], "\nAbove\n\n![shot](<gh-img-upload-1>)")
        self.assertEqual(envelope(out)["removed"], "old")
        self.note("--body text stays above the media in comments and edits")

    def test_o21(self):
        """O21: secret sources hit their real errors; no env, file or cookie-store source; forbidden flags are usage."""
        from gh_img.secret_sources import CommandSource, KeychainSource, PromptSource, parse_value
        rt = make_rt()
        rt.config = Config({}, None)
        code, out, err = run_cli(rt, ["auth", "status", "-R", "o/read", "--json"])
        self.assertEqual(envelope(out)["error"]["code"], "secret_source_missing")
        for label, behaviour in (("empty", (0, b"")), ("nonzero", (1, b"x\n")), ("4097 bytes", (0, b"a" * 4097)),
                                 ("noisy", (0, b"value\nnoise\n")), ("timeout", "timeout")):
            rt = make_rt()
            FAKE_CHILDREN.register("fake-secret", lambda a, i, t, p, e, b=behaviour: transport.ChildResult(-9, b"", b"", True, t)
                                   if b == "timeout" else transport.ChildResult(b[0], b[1], b"", False, 0))
            code, out, err = run_cli(rt, ["auth", "status", "-R", "o/read", "--json"])
            self.assertEqual((code, envelope(out)["error"]["code"]), (3, "secret_source_failed"), label)
            self.assertEqual([c for c in rt.fake.calls if c.boundary == "https"], [], label)
            self.note("command source %s -> secret_source_failed, nothing sent" % label)
        self.assertEqual(parse_value(b"a" * 4096 + b"\n", "x").reveal(), "a" * 4096)
        recorded = []
        FAKE_CHILDREN.register("security", lambda a, i, t, p, e: recorded.append(a) or transport.ChildResult(0, b"kc-value-1\n", b"", False, 0))
        transport.CHILD_RUNNER[:] = [FAKE_CHILDREN.run]
        self.assertEqual(KeychainSource("svc", "acct").fetch().reveal(), "kc-value-1")
        self.assertEqual(recorded[0], ["/usr/bin/security", "find-generic-password", "-s", "svc", "-a", "acct", "-w"])
        with self.assertRaises(errors.ValidationError):
            from gh_img import config as C
            C._validate({"store": {"type": "keychain", "service": "s", "account": "a"}})
        self.note("keychain fetch uses security -w; a keychain store is refused (it would need argv)")
        with self.assertRaises(errors.RouteUnavailable) as cm:
            PromptSource().fetch()
        self.assertEqual(cm.exception.code, "prompt_needs_tty")
        rt = make_rt()
        code, out, err = run_cli(rt, ["auth", "refresh", "--json"])
        self.assertEqual(envelope(out)["error"]["code"], "refresh_not_configured")
        from gh_img import config as C
        for t in ("env", "file", "cookie-store", "browser"):
            with self.assertRaises(errors.ValidationError):
                C._validate({"secret_source": {"type": t, "name": "X"}})
        self.note("env, file, cookie-store and browser sources are refused by config validation")
        for argv in (["upload", "--cookie", "x", "a.png"], ["upload", "--token", "x", "a.png"], ["upload", "--reuse-urls", "a.png"],
                     ["upload", "--quiet", "a.png"], ["upload", "--max-size", "10M", "a.png"], ["auth", "signin"],
                     ["upload", "--allow-foreign-repo", "a.png"], ["upload", "--rout", "web", "a.png"]):
            code, out, err = run_cli(make_rt(), argv + ["--json"])
            self.assertEqual((code, envelope(out)["error"]["code"]), (2, "usage"), argv)
        self.note("--cookie, --token, --reuse-urls, --quiet, --max-size, auth signin, --allow-foreign-repo and abbreviations are usage errors")

    def test_o22(self):
        """O22: with SSLKEYLOGFILE set, a full fake web flow creates no key-log file and uses only gh-img's TLS contexts."""
        keylog = os.path.join(self.tmp.path, "keys.log")
        os.environ["SSLKEYLOGFILE"] = keylog
        saved = (ssl.create_default_context, ssl._create_default_https_context)

        def boom(*a, **k):
            raise AssertionError("an implicit default TLS context was built")
        ssl.create_default_context = boom
        ssl._create_default_https_context = boom
        try:
            rt = make_rt()
            rt.fake.override(lambda c: c.method == "GET" and c.target == "https://github.com/o/push" and not getattr(c, "_seen", False),
                             lambda c: (301, [("Location", "/o/push?redirected=1")], b""), once=True)
            code, out, err = run_cli(rt, ["upload", "--json", "--route", "web", "-R", "o/push", self.tmp.png()])
            self.assertEqual(code, 0, out)
            rt.transport.send("GET", "https://github.com/user-attachments/assets/x", jar=None)
            ctxs = rt.factory.contexts
            self.assertGreaterEqual(len(ctxs), 5)
            for ctx in ctxs:
                self.assertIsInstance(ctx, ssl.SSLContext)
                self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
                self.assertTrue(ctx.check_hostname)
                if hasattr(ctx, "keylog_filename"):
                    self.assertIsNone(ctx.keylog_filename)
            self.assertFalse(os.path.exists(keylog))
            fresh = transport.make_ssl_context()
            self.assertFalse(os.path.exists(keylog))
            self.assertEqual(fresh.verify_mode, ssl.CERT_REQUIRED)
        finally:
            ssl.create_default_context, ssl._create_default_https_context = saved
            os.environ.pop("SSLKEYLOGFILE", None)
        self.note("redirect + policy + S3 + finalize + attachment fetch: %d explicit contexts, CERT_REQUIRED, hostname "
                  "checks on, keylog None where supported, no key-log file, default constructors never called" % len(ctxs))

    def test_o23(self):
        """O23: refresh --dry-run exits on readiness alone; a bad refresh value never reaches the store."""
        ready = self.tmp.file("refresh-ok", b"#!/bin/sh\nexit 0\n")
        os.chmod(ready, 0o755)
        cfg_cmd = {"auth": {"refresh": {"type": "command", "argv": [ready]}}, "store": {"type": "command", "argv": ["fake-store"]}}
        for label, session in (("valid", SESSION), ("expired", "expired-session-xyz"), ("mismatch", OTHER_SESSION),
                               ("missing", None), ("failing", "FAIL")):
            rt = make_rt(config=cfg_cmd, session=session if session not in (None, "FAIL") else SESSION)
            launches = []
            FAKE_CHILDREN.register("fake-store", lambda *a: launches.append("store") or transport.ChildResult(0, b"", b"", False, 0))
            FAKE_CHILDREN.register("refresh-ok", lambda *a: launches.append("refresh") or transport.ChildResult(0, b"", b"", False, 0))
            if session is None:
                rt.config.data.pop("secret_source")
            if session == "FAIL":
                FAKE_CHILDREN.register("fake-secret", lambda *a: transport.ChildResult(1, b"", b"", False, 0))
            code, out, err = run_cli(rt, ["auth", "refresh", "--dry-run", "--json", "-R", "o/read"])
            self.assertEqual(code, 0, (label, out))
            self.assertIn("current session:", err)
            self.assertEqual(launches, [])
            self.note("refresh --dry-run with %s current session -> exit 0 (entry ready), no refresh/store launch" % label)
        rt = make_rt()
        code, out, err = run_cli(rt, ["auth", "refresh", "--dry-run", "--json"])
        self.assertEqual((code, envelope(out)["error"]["code"]), (3, "refresh_not_configured"))
        sig = {"auth": {"refresh": {"type": "signin", "interpreter": "/nonexistent/python", "cdp_endpoint": "http://127.0.0.1:9",
                                    "attach_script": ready},
                        "username_command": ["u"], "password_command": ["p"], "totp_command": ["t"]},
               "store": {"type": "command", "argv": ["fake-store"]}}
        rt = make_rt(config=sig)
        code, out, err = run_cli(rt, ["auth", "refresh", "--dry-run", "--json"])
        self.assertEqual((code, envelope(out)["error"]["code"]), (7, "dependency_missing"))
        fake_interp = self.tmp.file("fake-python", b"#!/bin/sh\nexit 0\n")
        os.chmod(fake_interp, 0o755)
        sig["auth"]["refresh"]["interpreter"] = fake_interp
        probes = []
        orig = auth.cdp_alive
        for alive, want in ((False, (7, "browser_unreachable")), (True, (0, None))):
            rt = make_rt(config=sig)
            FAKE_CHILDREN.register("fake-python", lambda a, *r: probes.append(a[1:]) or transport.ChildResult(0, b"", b"", False, 0))
            auth.cdp_alive = lambda e, timeout=15.0, a=alive: a
            try:
                code, out, err = run_cli(rt, ["auth", "refresh", "--dry-run", "--json"])
            finally:
                auth.cdp_alive = orig
            env = envelope(out)
            self.assertEqual((code, (env["error"] or {}).get("code")), want)
        self.assertIn(["-I", "-c", "import playwright.sync_api"], probes)
        self.assertFalse([p for p in probes if "child.py" in " ".join(p)])
        self.note("signin readiness: missing interpreter -> 7, silent CDP -> 7 browser_unreachable, ready -> 0; no sign-in child started")
        # real refresh: invalid or mismatched value is never stored; next does not say to repeat the refresh
        for value, want in (("expired-session-xyz", "session_expired"), (OTHER_SESSION, "session_account_mismatch")):
            store_calls = []
            rt = make_rt(config={"auth": {"refresh": {"type": "command", "argv": ["fake-refresh"]}},
                                 "store": {"type": "command", "argv": ["fake-store"]}})
            FAKE_CHILDREN.register("fake-refresh", lambda *a, v=value: transport.ChildResult(0, (v + "\n").encode(), b"", False, 0))
            FAKE_CHILDREN.register("fake-store", lambda *a: store_calls.append(1) or transport.ChildResult(0, b"", b"", False, 0))
            orig_exe = auth._exe
            auth._exe = lambda p: p
            try:
                code, out, err = run_cli(rt, ["auth", "refresh", "--json", "-R", "o/read"])
            finally:
                auth._exe = orig_exe
            env = envelope(out)
            self.assertEqual((code, env["error"]["code"]), (3, want))
            self.assertEqual(store_calls, [])
            self.assertNotIn("run gh-img auth refresh", env["error"]["next"])
            self.assertIn("refresh entry", env["error"]["next"])
            self.note("refresh returning %s -> exit 3 %s, store never called, next names the refresh entry" % (want, want))

    def test_o24(self):
        """O24: repository and comment-target lookup failures and an un-commentable lock refuse before upload."""
        img = self.tmp.png()
        rt = make_rt()
        code, out, err = run_cli(rt, ["upload", "--json", "-R", "o/missing", img])
        env = envelope(out)
        self.assertEqual((code, env["error"]["code"]), (4, "lookup_failed"))
        self.assertEqual(rt.fake.uploads_attempted(), [])
        rt = make_rt()
        code, out, err = run_cli(rt, ["comment", "--json", "-R", "o/push", "404", img])
        self.assertEqual((code, envelope(out)["error"]["code"]), (4, "lookup_failed"))
        self.assertEqual(rt.fake.uploads_attempted(), [])
        rt = make_rt()
        rt.fake.add_issue("o/read", 5, "x", locked=True)
        code, out, err = run_cli(rt, ["comment", "--json", "-R", "o/read", "5", img])
        env = envelope(out)
        self.assertEqual((code, env["error"]["code"]), (4, "lookup_failed"))
        self.assertIn("locked", env["error"]["message"])
        self.assertEqual(rt.fake.uploads_attempted(), [])
        rt = make_rt()
        rt.fake.add_issue("o/push", 5, "x", locked=True)
        code, out, err = run_cli(rt, ["comment", "--json", "--dry-run", "-R", "o/push", "5", img])
        self.assertEqual(code, 0)
        self.note("missing repo, missing issue and a locked issue without push refuse with zero uploads; locked with push proceeds")
        rt = make_rt()
        transport.CHILD_RUNNER[:] = [lambda argv, **kw: transport.ChildResult(None, b"", b"cannot start gh: FileNotFoundError", False, 0)]
        code, out, err = run_cli(rt, ["upload", "--json", "-R", "o/push", img])
        env = envelope(out)
        self.assertEqual((code, env["error"]["code"]), (4, "lookup_failed"))
        self.assertIn("gh auth status", env["error"]["next"])
        self.note("gh missing or not logged in -> lookup_failed with the gh auth status remedy")

    # ------------------------------------------------------------- O25

    def _triggers(self):
        """code -> callable that reaches that code through its real trigger and returns (exc or exit, envelope)."""
        img = lambda: self.tmp.png()
        T = {}

        def cli(argv, prep=None, config=None, session=SESSION):
            rt = make_rt(config=config, session=session)
            rt.fake.add_issue("o/push", 5, "### Target\nold\n")
            rt.fake.add_issue("o/push", 6, "### Target\nold\n", pr=True)
            rt.fake.add_issue("o/push", 7, "### Target\na\n### Target\nb\n")
            if prep:
                prep(rt)
            code, out, err = run_cli(rt, argv + ["--json"])
            return code, envelope(out)
        T["usage"] = lambda: cli(["upload", "--bogus"])
        T["missing_repo"] = lambda: cli(["comment", "5", img()])
        T["missing_file"] = lambda: cli(["upload", "-R", "o/push", "/nonexistent.png"])
        T["unsupported_type"] = lambda: cli(["upload", "-R", "o/push", self.tmp.file("a.svg", b"<svg/>")])
        T["extension_mismatch"] = lambda: cli(["upload", "-R", "o/push", self.tmp.file("a.gif", SAMPLES[".png"])])
        T["too_large"] = lambda: cli(["upload", "-R", "o/push", sized(self.tmp, "big.png", SAMPLES[".png"][:32], 10000001)])

        def compress_failed():
            FakeFFmpeg([20000000, 20000000]).install()
            return cli(["upload", "--compress", "-R", "o/push", sized(self.tmp, "v.mp4", SAMPLES[".mp4"][:32], 30000000)],
                       prep=lambda rt: FakeFFmpeg([20000000, 20000000]).install())
        T["compress_failed"] = compress_failed
        T["mention_refused"] = lambda: cli(["comment", "-R", "o/push", "5", img(), "--caption", "@x"])
        T["mixed_line_endings"] = lambda: cli(["issue-edit", "-R", "o/push", "8", img(), "--section", "T"],
                                              prep=lambda rt: rt.fake.add_issue("o/push", 8, "### T\r\na\nb\r\n"))
        T["section_not_found"] = lambda: cli(["issue-edit", "-R", "o/push", "5", img(), "--section", "Nope"])
        T["section_ambiguous"] = lambda: cli(["issue-edit", "-R", "o/push", "7", img(), "--section", "Target"])
        T["section_unsafe"] = lambda: cli(["issue-edit", "-R", "o/push", "8", img(), "--section", "Target"],
                                          prep=lambda rt: rt.fake.add_issue("o/push", 8, "<pre>\n### Target\nx\n</pre>\n"))
        T["kind_mismatch"] = lambda: cli(["issue-edit", "-R", "o/push", "6", img()])
        T["assets_repo_missing"] = lambda: cli(["upload", "--route", "repo", img()])
        T["public_assets_not_allowed"] = lambda: cli(["upload", "--route", "repo", "--assets-repo", "o/assets", img()])
        T["public_confirmation_missing"] = lambda: cli(["upload", "--route", "repo", "--assets-repo", "o/assets", img()],
                                                       config={"allow_public_assets": True})
        T["assets_repo_unusable"] = lambda: cli(["upload", "--route", "repo", "--assets-repo", "o/privassets", "--yes-public", img()],
                                                config={"allow_public_assets": True})
        T["base_changed"] = lambda: cli(["issue-edit", "-R", "o/push", "5", img(), "--base-sha256", "f" * 64])
        T["session_expired"] = lambda: cli(["auth", "status", "-R", "o/read"], session="expired-session-xyz")
        T["repo_not_visible"] = lambda: cli(["auth", "status", "-R", "o/push"], session="expired-session-xyz")
        T["session_account_mismatch"] = lambda: cli(["auth", "status", "-R", "o/read"], session=OTHER_SESSION)

        def no_source():
            rt = make_rt()
            rt.config.data.pop("secret_source")
            code, out, err = run_cli(rt, ["auth", "status", "-R", "o/read", "--json"])
            return code, envelope(out)
        T["secret_source_missing"] = no_source
        T["secret_source_failed"] = lambda: cli(["auth", "status", "-R", "o/read"],
                                                prep=lambda rt: FAKE_CHILDREN.register("fake-secret", lambda *a: transport.ChildResult(1, b"", b"", False, 0)))
        T["prompt_needs_tty"] = lambda: cli(["auth", "status", "-R", "o/read"], config={"secret_source": {"type": "prompt"}})
        T["refresh_not_configured"] = lambda: cli(["auth", "refresh"])

        def dep():
            orig = shutil.which
            shutil.which = lambda n, *a, **k: None if n in ("ffmpeg", "ffprobe") else orig(n, *a, **k)
            try:
                return cli(["upload", "--compress", "-R", "o/push", sized(self.tmp, "w.mp4", SAMPLES[".mp4"][:32], 30000000)])
            finally:
                shutil.which = orig
        T["dependency_missing"] = dep
        T["upload_failed"] = lambda: cli(["upload", "-R", "o/push", img()],
                                         prep=lambda rt: rt.fake.override(lambda c: "uploads.github.com" in c.target, lambda c: (500, [], {})))
        T["unsafe_server_url"] = lambda: cli(["upload", "-R", "o/push", img()],
                                             prep=lambda rt: rt.fake.override(lambda c: "uploads.github.com" in c.target,
                                                                              lambda c: (201, [], {"url": "https://evil.example/x"})))
        T["lookup_failed"] = lambda: cli(["upload", "-R", "o/nothere", img()])
        T["web_flow_changed"] = lambda: cli(["upload", "--route", "web", "-R", "o/read", img()],
                                            prep=lambda rt: rt.fake.override(lambda c: c.boundary == "https" and c.method == "GET",
                                                                             lambda c: (200, [], rt.fake.page(LOGIN, token=False))))
        T["post_not_landed"] = lambda: cli(["comment", "-R", "o/push", "5", img()],
                                           prep=lambda rt: rt.fake.override(lambda c: c.method == "POST" and c.target.endswith("/comments"),
                                                                            lambda c: (422, [], {"message": "locked"})))
        T["write_unknown"] = lambda: cli(["issue-edit", "-R", "o/push", "5", img()],
                                         prep=lambda rt: rt.fake.override(lambda c: c.method == "PATCH", lambda c: (502, [], {}))
                                         or rt.fake.override(lambda c: c.method == "GET" and any(x.method == "PATCH" for x in rt.fake.calls),
                                                             lambda c: (500, [], {})))

        def store_failed():
            rt = make_rt(config={"auth": {"refresh": {"type": "command", "argv": ["fake-refresh"]}},
                                 "store": {"type": "command", "argv": ["fake-store"]}})
            FAKE_CHILDREN.register("fake-refresh", lambda *a: transport.ChildResult(0, (SESSION + "\n").encode(), b"", False, 0))
            FAKE_CHILDREN.register("fake-store", lambda *a: transport.ChildResult(2, b"", b"lookup failed", False, 0))
            orig = auth._exe
            auth._exe = lambda p: p
            try:
                code, out, err = run_cli(rt, ["auth", "refresh", "-R", "o/read", "--json"])
            finally:
                auth._exe = orig
            return code, envelope(out)
        T["store_failed"] = store_failed

        def browser_unreachable():
            interp = self.tmp.file("fake-python", b"#!/bin/sh\nexit 0\n")
            os.chmod(interp, 0o755)
            sig = {"auth": {"refresh": {"type": "signin", "interpreter": interp, "cdp_endpoint": "http://127.0.0.1:9",
                                        "attach_script": interp},
                            "username_command": ["u"], "password_command": ["p"], "totp_command": ["t"]},
                   "store": {"type": "command", "argv": ["fake-store"]}}
            orig = auth.cdp_alive
            auth.cdp_alive = lambda e, timeout=15.0: False
            try:
                return cli(["auth", "refresh", "--dry-run"], config=sig,
                           prep=lambda rt: FAKE_CHILDREN.register("fake-python", lambda *a: transport.ChildResult(0, b"", b"", False, 0)))
            finally:
                auth.cdp_alive = orig
        T["browser_unreachable"] = browser_unreachable

        def flow(first, creds=None, total=F.TOTAL_TIMEOUT):
            def go():
                clock = SF.FakeClock()
                drv = SF.FakeDriver(clock, first())
                guard = F.FrameGuard(drv, SF.FrameRecorder(drv), sleep=clock.sleep, mono=clock.mono)
                try:
                    F.SigninFlow(drv, guard, creds or SF.Creds(), 1765195200, now=clock.now, total=total).run()
                except errors.GhImgError as e:
                    return e.exit_code, {"error": {"code": e.code, "message": e.message, "next": e.next}, "cls": type(e)}
                return 0, {"error": None}
            return go
        T["wrong_password"] = flow(lambda: SF.login_page(SF.signed_in, wrong=True))
        T["totp_unavailable"] = flow(lambda: SF.login_page(lambda: SF.Page("2fa", "/sessions/two-factor")))
        T["totp_rejected"] = flow(lambda: SF.login_page(lambda: SF.totp_page(rejections=5)))

        def dev_rejected():
            def submit(drv):
                p = SF.Page("device", "/sessions/verified-device", fields=("otp",), present=("button[type=submit]",), flash=True)
                p.on_submit = submit
                return p
            return SF.login_page(lambda: SF.Page("device", "/sessions/verified-device", fields=("otp",),
                                                 present=("button[type=submit]",), on_submit=submit))
        T["verification_code_rejected"] = flow(dev_rejected)
        T["device_verification_required"] = flow(lambda: SF.login_page(lambda: SF.Page("device", "/sessions/verified-device", fields=("otp",))),
                                                 creds=SF.Creds(have_code=False))
        T["captcha_required"] = flow(lambda: SF.Page("captcha", "/login", present=("octocaptcha",)))
        T["passkey_only"] = flow(lambda: SF.login_page(lambda: SF.Page("webauthn", "/sessions/two-factor/webauthn")))
        T["signin_page_changed"] = flow(lambda: SF.Page("weird", "/unknown"))
        T["signin_timeout"] = flow(lambda: SF.Page("totp", "/sessions/two-factor/app", fields=("app_totp",)), total=20)

        def internal():
            rt = make_rt()
            rt.fake.override(lambda c: c.target.startswith("repos/o/push"), lambda c: (_ for _ in ()).throw(RuntimeError("boom")))
            code, out, err = run_cli(rt, ["upload", "-R", "o/push", self.tmp.png(), "--json"])
            return code, envelope(out)
        T["internal"] = internal
        return T

    def test_o25(self):
        """O25: all 44 codes through their real triggers; schemas, API, version, help, streams and config precedence."""
        T = self._triggers()
        self.assertEqual(set(T), set(CODE_TABLE))
        self.assertEqual(len(CODE_TABLE), 44)
        self.assertNotIn("route_unavailable", CODE_TABLE)
        for code in sorted(T):
            transport.CHILD_RUNNER[:] = [REAL_RUN_CHILD]
            exit_code, env = T[code]()
            self.assertEqual(env["error"]["code"], code)
            cls, want_exit = CODE_TABLE[code]
            self.assertEqual(exit_code, want_exit, code)
            self.assertTrue(env["error"]["message"])
            self.assertTrue(env["error"]["next"], code)
            if "cls" in env:
                self.assertIs(env["cls"], cls)
            else:
                self.assertEqual(sorted(env), sorted(["ok", "command", "dry_run", "route", "repo", "number", "files", "post", "diff",
                                                      "removed", "inserted", "intended_body", "base_sha256", "error"]))
                self.assertEqual(len(env["post"]), 6)
                for f in env["files"]:
                    self.assertEqual(len(f), 8)
                self.assertFalse(env["ok"])
            self.note("%s reached through its trigger: class %s, exit %d" % (code, cls.__name__, want_exit))
        # success envelopes
        rt = make_rt()
        rt.fake.add_issue("o/push", 5, "### Target\nold\n")
        for argv in (["upload", "-R", "o/push", self.tmp.png()], ["issue-edit", "-R", "o/push", "5", self.tmp.png(), "--section", "Target"],
                     ["auth", "status", "-R", "o/read"], ["auth", "refresh", "--dry-run", "-R", "o/read"]):
            if argv[0] == "auth" and argv[1] == "refresh":
                ready = self.tmp.file("r", b"#!/bin/sh\n")
                os.chmod(ready, 0o755)
                rt.config.data.update({"auth": {"refresh": {"type": "command", "argv": [ready]}},
                                       "store": {"type": "command", "argv": ["x"]}})
            code, out, err = run_cli(rt, argv + ["--json"])
            env = envelope(out)
            self.assertEqual(code, 0, (argv, env["error"]))
            self.assertEqual(len(env), 14)
            self.assertEqual(len(env["post"]), 6)
            self.assertTrue(all(len(f) == 8 for f in env["files"]))
            self.assertNotIn("\x1b", out + err)
        self.note("success envelopes: 14 fields, post 6, files 8; auth status, auth refresh --dry-run print the envelope")
        # API: six functions, seven option fields, validate_file signature
        sigs = {
            "upload": "(paths, *, repo=None, options=None, dry_run=False)",
            "comment": "(repo, number, paths, *, body=None, caption=None, options=None, dry_run=False)",
            "edit": "(repo, number, paths, *, kind='issue', section=None, caption=None, body=None, base_sha256=None, options=None, dry_run=False)",
            "create_issue": "(repo, title, paths, *, body=None, caption=None, options=None, dry_run=False)",
            "validate_file": "(path, *, assume_plan='free')",
            "auth_status": "(repo=None)",
        }
        for name, sig in sigs.items():
            self.assertEqual(str(inspect.signature(getattr(gh_img, name))), sig, name)
        self.assertEqual(gh_img.UploadOptions.FIELDS, ("route", "compress", "target_size", "assume_plan", "allow_mentions",
                                                       "assets_repo", "yes_public"))
        o = gh_img.UploadOptions()
        self.assertEqual((o.route, o.compress, o.target_size, o.assume_plan, o.allow_mentions, o.assets_repo, o.yes_public),
                         ("auto", False, None, "free", False, None, False))
        self.assertEqual(len(errors.ERROR_CLASSES), 12)
        self.note("6 API signatures exact, UploadOptions has 7 fields with the stated defaults, 12 exception classes")
        # version, help, mutual exclusion
        code, out, err = run_cli(make_rt(), ["--version"])
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("gh-img 0.1.0\ngh version"))
        for cmd in ("upload", "comment", "issue-edit", "pr-edit", "issue-create", "auth"):
            self.assertIn(cmd, gh_img.cli.build_parser().format_help())
        code, out, err = run_cli(make_rt(), ["comment", "-R", "o/push", "5", "a.png", "--body", "x", "--body-file", "y", "--json"])
        self.assertEqual(envelope(out)["error"]["code"], "usage")
        self.note("--version prints gh-img and gh versions; help lists every command; --body/--body-file exclusive")
        # standalone import: stdlib only, no hooks, no side effects
        probe = ("import sys, threading; before=(sys.excepthook, threading.excepthook); import http.client; "
                 "lvl=http.client.HTTPConnection.debuglevel; sys.path.insert(0, %r); import gh_img, gh_img.cli, gh_img.signin; "
                 "assert (sys.excepthook, threading.excepthook)==before; "
                 "assert 'playwright' not in sys.modules and 'requests' not in sys.modules; "
                 "assert http.client.HTTPConnection.debuglevel==lvl; print('import-ok')" % ROOT)
        res = REAL_RUN_CHILD([sys.executable, "-I", "-c", probe], timeout=60)
        self.assertEqual(res.stdout.strip(), b"import-ok", res.stderr)
        self.note("import under %s: stdlib only, no hooks installed, no global changes" % sys.version.split()[0])
        # stdout/stderr separation: notices on stderr only
        rt = make_rt()
        a = self.tmp.png()
        code, out, err = run_cli(rt, ["upload", "-R", "o/push", a, a])
        self.assertEqual(out.strip().splitlines()[0][:2], "![")
        self.assertNotIn("note:", out)
        self.assertIn("note:", err)
        # config precedence and refusal inside the repository
        from gh_img import config as C
        inside = os.path.join(ROOT, "tests", "config.json")
        with self.assertRaises(errors.ValidationError):
            C.load(inside)
        p = self.tmp.file("c.json", json.dumps({"default_repo": "o/push"}).encode())
        self.assertEqual(C.load(p).default_repo, "o/push")
        orig = C.DEFAULT_PATH
        C.DEFAULT_PATH = os.path.join(self.tmp.path, "absent.json")
        try:
            self.assertEqual(C.load().data, {})
            dflt = self.tmp.file("dflt.json", json.dumps({"default_repo": "o/read"}).encode())
            C.DEFAULT_PATH = dflt
            self.assertEqual(C.load().default_repo, "o/read")
            self.assertEqual(C.load(p).default_repo, "o/push")
        finally:
            C.DEFAULT_PATH = orig
        self.note("explicit --config wins over the default file; a config inside the repo is refused; cwd is never read")
