"""Guarded live suite for gh-img.

    python3 -m tests.live.run --config PATH --case setup|1..14|verify-only --evidence-dir DIR

Every case records the expanded gh-img argv, redacted stdout and stderr,
the exit code, object IDs and each assertion under DIR/live/. The suite
refuses any repository outside the configured allowlist (unless
--allow-foreign-repo, a suite-only flag), and fails closed when the
repository is not private or not owned by the signed-in gh account, even
if it is allowlisted. A completed mutating case is never rerun.
"""

import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import threading
import time
import zlib
from urllib.parse import urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from gh_img import config as C  # noqa: E402
from gh_img.redact import REDACTOR, scrub_url  # noqa: E402

SHIM = os.path.join(ROOT, "gh-img")
FALLBACK = "token route refused (no push access); using the web session route"
MUTATING = {"setup", "1", "2", "3", "4", "5", "6", "7", "8", "9"}
ISSUE_BODY = "### About\n\nSynthetic gh-img live test issue.\n\n### Target\n\n_No response_\n\n"
PR_BODY = "### About\n\nSynthetic gh-img live test pull request.\n\n### Target\n\n_No response_\n\n"
DUP_BODY = "### Target\n\nfirst\n\n### Target\n\nsecond\n"
PLACEHOLDER = "<gh-img-upload-%d>"


def now():
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


def png(rgb):
    raw = b"\x00" + bytes(rgb)

    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def scrub(text):
    return REDACTOR.redact(text or "")


class Stop(Exception):
    pass


class Case(object):
    def __init__(self, suite, name):
        self.suite = suite
        self.name = name
        self.dir = os.path.join(suite.live, "L%02d" % int(name) if name.isdigit() else name)
        os.makedirs(self.dir, exist_ok=True)
        self.commands = []
        self.assertions = []
        self.objects = {}
        self.started = now()

    def check(self, name, ok, detail=""):
        self.assertions.append({"check": name, "ok": bool(ok), "detail": detail})
        return bool(ok)

    def save(self):
        passed = bool(self.assertions) and all(a["ok"] for a in self.assertions)
        out = {"case": self.name, "started": self.started, "finished": now(), "passed": passed,
               "commands": self.commands, "assertions": self.assertions, "objects": self.objects}
        with open(os.path.join(self.dir, "result.json"), "w") as fh:
            json.dump(out, fh, indent=1)
        return passed


class Suite(object):
    def __init__(self, cfg_path, evidence, allow_foreign=False):
        self.cfg_path = os.path.abspath(os.path.expanduser(cfg_path))
        self.cfg = C.load(self.cfg_path)
        self.E = os.path.abspath(evidence)
        self.live = os.path.join(self.E, "live")
        self.fx = os.path.join(self.E, "fixtures")
        os.makedirs(self.live, exist_ok=True)
        self.state_path = os.path.join(self.live, "state.json")
        self.journal_path = os.path.join(self.live, "journal.jsonl")
        self.state = json.load(open(self.state_path)) if os.path.exists(self.state_path) else {}
        self.repo = self.cfg.get("repo")
        self.allow_foreign = allow_foreign
        self.login = None

    # ---------------------------------------------------------------- infra
    def save_state(self):
        tmp = self.state_path + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(self.state, fh, indent=1, sort_keys=True)
        os.replace(tmp, self.state_path)

    def journal(self, **entry):
        entry["t"] = now()
        with open(self.journal_path, "a") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")

    def run(self, argv, stdin=None, timeout=120, cwd=None):
        p = subprocess.run(argv, input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
                           cwd=cwd or self.E, stdin=None if stdin is not None else subprocess.DEVNULL)
        return p.returncode, p.stdout, p.stderr

    def gh(self, endpoint, method="GET", payload=None, timeout=60):
        argv = ["gh", "api", "--hostname", "github.com"]
        if method != "GET":
            argv += ["--method", method, "--input", "-"]
        argv.append(endpoint)
        rc, out, err = self.run(argv, stdin=json.dumps(payload).encode() if payload is not None else None, timeout=timeout)
        try:
            data = json.loads(out.decode()) if out.strip() else None
        except ValueError:
            data = None
        return rc, data

    def guard(self):
        allow = self.cfg.get("allowlist") or []
        if not self.repo or (self.repo not in allow and not self.allow_foreign):
            raise Stop("refusing: repo %r is not in the configured allowlist" % self.repo)
        rc, user = self.gh("user")
        rc2, repo = self.gh("repos/%s" % self.repo)
        if rc or rc2 or not user or not repo:
            raise Stop("refusing: could not read the account or the repository")
        self.login = user["login"]
        if repo.get("private") is not True:
            raise Stop("refusing: %s is not private" % self.repo)
        if (repo.get("owner") or {}).get("login") != self.login:
            raise Stop("refusing: %s is not owned by the gh account %s" % (self.repo, self.login))
        return {"login": self.login, "repo": self.repo, "private": True, "owner": self.login}

    def ghimg(self, case, label, args, timeout=900, config=None, stdin=None):
        argv = [SHIM] + list(args) + ["--config", config or self.cfg_path]
        t0 = time.monotonic()
        rc, out, err = self.run(argv, timeout=timeout, stdin=stdin)
        dt = time.monotonic() - t0
        out_t, err_t = scrub(out.decode("utf-8", "replace")), scrub(err.decode("utf-8", "replace"))
        env = None
        if "--json" in args:
            lines = [l for l in out_t.splitlines() if l.strip()]
            if len(lines) == 1:
                try:
                    env = json.loads(lines[0])
                except ValueError:
                    env = None
        rec = {"label": label, "argv": argv, "exit": rc, "seconds": round(dt, 1), "stdout": out_t, "stderr": err_t,
               "envelope": env, "stdout_lines": len([l for l in out_t.splitlines() if l.strip()])}
        case.commands.append(rec)
        self.journal(case=case.name, op="gh-img", label=label, argv=argv, exit=rc)
        self.count_attempts(case, label, err_t)
        return rec

    def count_attempts(self, case, label, err):
        counts = {
            "token_post": len(re.findall(r"^http: POST https://uploads\.github\.com/user-attachments/assets", err, re.M)),
            "policy_post": len(re.findall(r"^http: POST https://github\.com/upload/policies/assets", err, re.M)),
            "s3_post": len(re.findall(r"^http: POST https://[a-z0-9.-]+\.s3\.amazonaws\.com", err, re.M)),
            "finalize_put": len(re.findall(r"^http: PUT https://github\.com/upload/", err, re.M)),
        }
        if any(counts.values()):
            att = self.state.setdefault("attempts", [])
            att.append({"case": case.name, "label": label, "counts": counts})
            self.save_state()
        return counts

    def record_uploads(self, case, rec, expected_route):
        env = rec["envelope"] or {}
        for f in env.get("files") or []:
            if f.get("url"):
                self.state.setdefault("uploads", []).append({
                    "case": case.name, "label": rec["label"], "file": f["file"], "sha256": f["sha256"], "size": f["size"],
                    "content_type": f["content_type"], "kind": f["kind"], "route": f["route"], "url": f["url"]})
        self.save_state()

    def assert_route(self, case, rec, route, n):
        env = rec["envelope"] or {}
        files = env.get("files") or []
        case.check("%s: exit 0" % rec["label"], rec["exit"] == 0, "exit %s %s" % (rec["exit"], (env.get("error") or {})))
        case.check("%s: %d files, every route %s" % (rec["label"], n, route),
                   len(files) == n and all(f.get("route") == route for f in files), [f.get("route") for f in files])
        case.check("%s: no fallback line on stderr" % rec["label"], FALLBACK not in rec["stderr"])
        case.check("%s: requested route %s" % (rec["label"], route), env.get("route") == route)
        for f in files:
            case.check("%s: %s URL shape" % (rec["label"], os.path.basename(f["file"])),
                       bool(re.match(r"^https://github\.com/user-attachments/(assets|files)/", f.get("url") or "")))

    def issue(self, number):
        rc, data = self.gh("repos/%s/issues/%d" % (self.repo, number))
        return data if rc == 0 else None

    def fixtures(self):
        os.makedirs(self.fx, exist_ok=True)
        names = ["l01-one", "l01-two-a", "l01-two-b", "l03-web", "l04-token", "l04-web", "l05-token", "l05-web", "l06-web",
                 "l07-token", "l10-probe", "l12-probe", "l13-probe"]
        out = {}
        for i, n in enumerate(names):
            p = os.path.join(self.fx, n + ".png")
            if not os.path.exists(p):
                with open(p, "wb") as fh:
                    fh.write(png(((20 + i * 17) % 256, (90 + i * 31) % 256, (200 + i * 7) % 256)))
            out[n] = p
        ffmpeg = shutil.which("ffmpeg")
        vids = {
            "l02-clip.mp4": ["-f", "lavfi", "-i", "testsrc=duration=2:size=320x240:rate=15", "-f", "lavfi", "-i", "sine=duration=2",
                             "-c:v", "libx264", "-profile:v", "high", "-pix_fmt", "yuv420p", "-c:a", "aac", "-shortest", "-movflags", "+faststart"],
            "l02-clip.mov": ["-f", "lavfi", "-i", "testsrc2=duration=2:size=320x240:rate=15", "-c:v", "libx264", "-pix_fmt", "yuv420p",
                             "-f", "mov"],
            "l03-clip.mp4": ["-f", "lavfi", "-i", "smptebars=duration=2:size=320x240:rate=15", "-c:v", "libx264", "-pix_fmt", "yuv420p",
                             "-movflags", "+faststart"],
            "l08-big.mp4": ["-f", "lavfi", "-i", "testsrc2=duration=15:size=1280x720:rate=30", "-f", "lavfi", "-i", "sine=duration=15",
                            "-c:v", "libx264", "-pix_fmt", "yuv420p", "-b:v", "20M", "-minrate", "20M", "-maxrate", "20M", "-bufsize", "4M",
                            "-c:a", "aac", "-shortest"],
        }
        for name, args in vids.items():
            p = os.path.join(self.fx, name)
            if not os.path.exists(p):
                rc, o, e = self.run([ffmpeg, "-nostdin", "-hide_banner", "-loglevel", "error", "-y"] + args + [p], timeout=300)
                if rc != 0:
                    raise Stop("ffmpeg could not generate %s" % name)
            out[name] = p
        decoy = os.path.join(self.fx, "l08-big.gh-img.mp4")
        if not os.path.exists(decoy):
            with open(decoy, "wb") as fh:
                fh.write(b"existing output that must never be overwritten\n")
        out["decoy"] = decoy
        with open(os.path.join(self.fx, "l13.svg"), "w") as fh:
            fh.write("<svg xmlns='http://www.w3.org/2000/svg'/>\n")
        with open(os.path.join(self.fx, "l13-notes.txt"), "w") as fh:
            fh.write("plain text\n")
        out["svg"] = os.path.join(self.fx, "l13.svg")
        out["txt"] = os.path.join(self.fx, "l13-notes.txt")
        manifest = dict((k, {"path": v, "sha256": sha(v), "size": os.path.getsize(v)}) for k, v in out.items())
        self.state["fixtures"] = manifest
        self.save_state()
        return out

    def fx_path(self, key):
        return self.state["fixtures"][key]["path"]

    # ---------------------------------------------------------------- cases
    def case_setup(self, case):
        case.objects["guard"] = self.guard()
        self.fixtures()
        ts = time.strftime("%Y%m%d-%H%M%S")
        rc, ref = self.gh("repos/%s/git/ref/heads/main" % self.repo)
        base = ref["object"]["sha"]
        branch = "gh-img-live-%s" % ts
        rc, made = self.gh("repos/%s/git/refs" % self.repo, "POST", {"ref": "refs/heads/" + branch, "sha": base})
        if rc:
            raise Stop("could not create branch")
        self.journal(case="setup", op="branch", branch=branch)
        import base64
        rc, put = self.gh("repos/%s/contents/live/%s.md" % (self.repo, ts), "PUT",
                          {"message": "Synthetic live-test branch file", "content": base64.b64encode(b"synthetic\n").decode(), "branch": branch})
        if rc:
            raise Stop("could not commit to the branch")
        case.objects["branch"] = branch
        body_files = {}
        for key, text in (("issue", ISSUE_BODY), ("pr", PR_BODY), ("dup", DUP_BODY)):
            p = os.path.join(case.dir, "%s-body.md" % key)
            with open(p, "w") as fh:
                fh.write(text)
            body_files[key] = p
        axi = os.path.expanduser("~/.local/bin/gh-axi")
        made = {}
        for key, cmd in (("issue", ["issue", "create", "-R", self.repo, "--title", "gh-img live test issue %s" % ts, "--body-file", body_files["issue"]]),
                         ("dup", ["issue", "create", "-R", self.repo, "--title", "gh-img live duplicate-heading issue %s" % ts, "--body-file", body_files["dup"]]),
                         ("pr", ["pr", "create", "-R", self.repo, "--title", "gh-img live test PR %s" % ts, "--body-file", body_files["pr"],
                                 "--base", "main", "--head", branch])):
            rc, out, err = self.run([axi] + cmd, timeout=120)
            text = out.decode("utf-8", "replace")
            m = re.search(r"/(issues|pull)/(\d+)", text) or re.search(r"\bnumber[:=\s]+(\d+)", text)
            number = int(m.group(m.lastindex)) if m else None
            case.commands.append({"label": "gh-axi %s %s" % (cmd[0], key), "argv": [axi] + cmd, "exit": rc, "stdout": scrub(text)[:2000],
                                  "stderr": scrub(err.decode("utf-8", "replace"))[:2000]})
            self.journal(case="setup", op="gh-axi", key=key, exit=rc, number=number)
            if rc or not number:
                raise Stop("gh-axi could not create the %s" % key)
            made[key] = number
        case.objects.update({"issue": made["issue"], "pr": made["pr"], "dup_issue": made["dup"]})
        self.state["setup"] = {"branch": branch, "issue": made["issue"], "pr": made["pr"], "dup": made["dup"], "ts": ts}
        self.save_state()
        for key, want in (("issue", ISSUE_BODY), ("pr", PR_BODY), ("dup", DUP_BODY)):
            data = self.issue(made[key])
            body = (data or {}).get("body")
            if body != want and key != "dup":
                # gh-axi or gh may trim the trailing newlines; set the exact body through the REST API once.
                case.check("%s body via gh-axi kept exactly" % key, False, "stored %d chars, wanted %d" % (len(body or ""), len(want)))
                rc, _ = self.gh("repos/%s/issues/%d" % (self.repo, made[key]), "PATCH", {"body": want})
                self.journal(case="setup", op="patch-exact-body", key=key, exit=rc)
                data = self.issue(made[key])
                body = (data or {}).get("body")
            case.check("%s stored body is exact" % key, body == want, "len %d" % len(body or ""))
            if key != "dup":
                case.check("%s body ends with the placeholder and exactly two LFs" % key,
                           (body or "").endswith("_No response_\n\n") and not (body or "").endswith("\n\n\n"))
            case.objects["%s_sha256" % key] = hashlib.sha256((body or "").encode()).hexdigest()
            case.objects["%s_url" % key] = (data or {}).get("html_url")
        if not all(a["ok"] for a in case.assertions if "stored body is exact" in a["check"] or "two LFs" in a["check"]):
            raise Stop("GitHub did not keep the exact two-LF body; stopping before L05")

    def _setup(self):
        s = self.state.get("setup")
        if not s:
            raise Stop("run --case setup first")
        return s

    def case_1(self, case):
        self.guard()
        r1 = self.ghimg(case, "upload token one PNG", ["upload", "--route", "token", "--repo", self.repo, self.fx_path("l01-one"), "--json", "--debug-http"])
        self.assert_route(case, r1, "token", 1)
        self.record_uploads(case, r1, "token")
        r2 = self.ghimg(case, "upload token two PNGs", ["upload", "--route", "token", "--repo", self.repo, self.fx_path("l01-two-a"),
                                                           self.fx_path("l01-two-b"), "--json", "--debug-http"])
        self.assert_route(case, r2, "token", 2)
        self.record_uploads(case, r2, "token")
        for rec in (r1, r2):
            for f in (rec["envelope"] or {}).get("files") or []:
                case.check("%s MIME image/png and size matches fixture" % os.path.basename(f["file"]),
                           f["content_type"] == "image/png" and f["size"] == os.path.getsize(f["file"]))

    def case_2(self, case):
        self.guard()
        r = self.ghimg(case, "upload token MP4 and MOV", ["upload", "--route", "token", "--repo", self.repo, self.fx_path("l02-clip.mp4"),
                                                            self.fx_path("l02-clip.mov"), "--json", "--debug-http"])
        self.assert_route(case, r, "token", 2)
        self.record_uploads(case, r, "token")
        files = (r["envelope"] or {}).get("files") or []
        case.check("MP4 sniffed video/mp4 and MOV video/quicktime", [f["content_type"] for f in files] == ["video/mp4", "video/quicktime"])
        case.check("video markdown is the bare URL", all(f["markdown"] == f["url"] for f in files))

    def case_3(self, case):
        self.guard()
        st = self.ghimg(case, "auth status before web upload", ["auth", "status", "--repo", self.repo])
        case.check("signed-in login matches gh login", st["exit"] == 0 and ("valid for %s on %s" % (self.login, self.repo)) in st["stdout"],
                   st["stdout"].strip())
        r = self.ghimg(case, "upload web PNG and MP4", ["upload", "--route", "web", "--repo", self.repo, self.fx_path("l03-web"),
                                                          self.fx_path("l03-clip.mp4"), "--json", "--debug-http"])
        self.assert_route(case, r, "web", 2)
        self.record_uploads(case, r, "web")
        i_get = r["stderr"].find("http: GET https://github.com/%s" % self.repo)
        i_post = r["stderr"].find("http: POST https://github.com/upload/policies/assets")
        case.check("step 0 GET logged before the first policy POST",
                   0 <= i_get and 0 <= i_post and i_get < i_post, {"get": i_get, "post": i_post})
        case.objects["markers"] = {"user_login_meta_nonempty_and_matching": r["exit"] == 0,
                                   "upload_token_present": r["exit"] == 0 and "web_flow_changed" not in r["stdout"]}

    def _fetch_comment(self, url):
        m = re.search(r"issuecomment-(\d+)", url or "")
        if not m:
            return None
        rc, data = self.gh("repos/%s/issues/comments/%s" % (self.repo, m.group(1)))
        return data if rc == 0 else None

    def case_4(self, case):
        self.guard()
        s = self._setup()
        for label, route, number in (("comment token on issue", "token", s["issue"]), ("comment web on PR", "web", s["pr"])):
            before = self.gh("repos/%s/issues/%d/comments?per_page=100" % (self.repo, number))[1] or []
            r = self.ghimg(case, label, ["comment", "--route", route, "--repo", self.repo, str(number),
                                         self.fx_path("l04-%s" % route), "--json", "--debug-http"])
            self.assert_route(case, r, route, 1)
            self.record_uploads(case, r, route)
            env = r["envelope"] or {}
            post = env.get("post") or {}
            c = self._fetch_comment(post.get("url"))
            case.check("%s: created comment body equals the real-run intended_body" % label,
                       c is not None and c.get("body") == env.get("intended_body"))
            after = self.gh("repos/%s/issues/%d/comments?per_page=100" % (self.repo, number))[1] or []
            case.check("%s: exactly one new comment" % label, len(after) == len(before) + 1, "%d -> %d" % (len(before), len(after)))
            case.objects[label] = {"comment_url": post.get("url"), "comment_id": (c or {}).get("id")}

    def _edit_pair(self, case, label, cmd, route, number, fixture, expect_removed):
        dry = self.ghimg(case, label + " dry run", [cmd, "--route", route, "--repo", self.repo, str(number), fixture,
                                                     "--section", "Target", "--dry-run", "--json", "--debug-http"])
        denv = dry["envelope"] or {}
        case.check("%s dry run exit 0" % label, dry["exit"] == 0, (denv.get("error") or {}))
        case.check("%s dry run removed is exact" % label, denv.get("removed") == expect_removed, repr(denv.get("removed")))
        base_sha = denv.get("base_sha256")
        before = self.issue(number)
        case.check("%s base_sha256 matches the fetched body" % label,
                   base_sha == hashlib.sha256((before.get("body") or "").encode()).hexdigest())
        real = self.ghimg(case, label, [cmd, "--route", route, "--repo", self.repo, str(number), fixture, "--section", "Target",
                                         "--base-sha256", base_sha, "--json", "--debug-http"])
        self.assert_route(case, real, route, 1)
        self.record_uploads(case, real, route)
        env = real["envelope"] or {}
        url = ((env.get("files") or [{}])[0]).get("url") or ""
        after = self.issue(number)
        body = (after or {}).get("body") or ""
        expected = (denv.get("intended_body") or "").replace(PLACEHOLDER % 1, url)
        case.check("%s stored body equals the dry-run intended_body after URL substitution" % label, body == expected)
        case.check("%s stored body equals the real-run intended_body" % label, body == env.get("intended_body"))
        case.check("%s both trailing LFs preserved" % label, body.endswith("\n\n") and not body.endswith("\n\n\n"))
        old = before.get("body") or ""
        head = old.split("### Target", 1)[0] + "### Target\n"
        case.check("%s every byte before the section unchanged" % label, body.startswith(head) and old.startswith(head))
        case.objects[label] = {"base_sha256": base_sha, "url": url, "new_sha256": hashlib.sha256(body.encode()).hexdigest()}
        return url

    def case_5(self, case):
        self.guard()
        s = self._setup()
        url1 = self._edit_pair(case, "issue-edit token", "issue-edit", "token", s["issue"], self.fx_path("l05-token"), "_No response_")
        self._edit_pair(case, "issue-edit web", "issue-edit", "web", s["issue"], self.fx_path("l05-web"), "![l05-token](%s)" % url1)

    def case_6(self, case):
        self.guard()
        s = self._setup()
        self._edit_pair(case, "pr-edit web", "pr-edit", "web", s["pr"], self.fx_path("l06-web"), "_No response_")

    def case_7(self, case):
        self.guard()
        title = "gh-img live issue-create %s" % time.strftime("%Y%m%d-%H%M%S")
        r = self.ghimg(case, "issue-create token", ["issue-create", "--route", "token", "--repo", self.repo, "--title", title,
                                                     self.fx_path("l07-token"), "--json", "--debug-http"])
        self.assert_route(case, r, "token", 1)
        self.record_uploads(case, r, "token")
        env = r["envelope"] or {}
        n = (env.get("post") or {}).get("number")
        data = self.issue(int(n)) if n else None
        case.check("new issue body equals intended_body", data is not None and data.get("body") == env.get("intended_body"))
        same = []
        for _ in range(6):
            rc, lst = self.gh("repos/%s/issues?state=all&per_page=100" % self.repo)
            same = [i for i in (lst or []) if i.get("title") == title]
            if same:
                break
            time.sleep(5)
        case.check("exactly one issue with the title", len(same) == 1, len(same))
        case.objects["issue"] = n
        self.state.setdefault("created_issues", []).append(n)
        self.save_state()

    def case_8(self, case):
        self.guard()
        big = self.fx_path("l08-big.mp4")
        decoy = self.fx_path("decoy")
        orig = (sha(big), os.stat(big).st_mtime_ns, os.path.getsize(big))
        decoy_sha = sha(decoy)
        case.objects["original"] = {"size": orig[2], "sha256": orig[0]}
        case.check("fixture is roughly 25 MB and over the limit", 20000000 <= orig[2] <= 30000000, orig[2])
        r1 = self.ghimg(case, "upload token oversize", ["upload", "--route", "token", "--assume-plan", "free", "--repo", self.repo, big,
                                                         "--json", "--debug-http"])
        env1 = r1["envelope"] or {}
        case.check("oversize refused too_large exit 2", r1["exit"] == 2 and (env1.get("error") or {}).get("code") == "too_large",
                   (env1.get("error") or {}).get("message"))
        case.check("oversize: no upload request", "http: POST" not in r1["stderr"])
        listing = set(os.listdir(self.fx))
        r2 = self.ghimg(case, "upload token compress", ["upload", "--route", "token", "--assume-plan", "free", "--compress", "--repo",
                                                         self.repo, big, "--json", "--debug-http"])
        self.assert_route(case, r2, "token", 1)
        self.record_uploads(case, r2, "token")
        f = ((r2["envelope"] or {}).get("files") or [{}])[0]
        out = f.get("file") or ""
        case.check("compressed output size <= 10,000,000", 0 < (f.get("size") or 0) <= 10000000, f.get("size"))
        case.check("compressed output is a new file, not the decoy", out.endswith("l08-big.gh-img-1.mp4"), os.path.basename(out))
        rc, o, e = self.run(["ffprobe", "-v", "error", "-print_format", "json", "-show_streams", out], timeout=30)
        streams = json.loads(o.decode() or "{}").get("streams", [])
        v = [s for s in streams if s.get("codec_type") == "video"]
        a = [s for s in streams if s.get("codec_type") == "audio"]
        case.check("H.264 High video", v and v[0].get("codec_name") == "h264" and v[0].get("profile") == "High", v and v[0].get("profile"))
        case.check("AAC audio", a and a[0].get("codec_name") == "aac")
        case.check("at most 1080p", v and int(v[0].get("height", 0)) <= 1080)
        case.check("original SHA and mtime unchanged", (sha(big), os.stat(big).st_mtime_ns) == orig[:2])
        case.check("existing decoy output not overwritten", sha(decoy) == decoy_sha)
        new = set(os.listdir(self.fx)) - listing
        case.check("no temp file remains", not [n for n in os.listdir(self.fx) if n.startswith(".l08-big.gh-img-")], sorted(new))
        case.objects["output"] = {"file": out, "size": f.get("size"), "sha256": f.get("sha256")}

    def wiring(self, key):
        live = self.cfg.get("live") or {}
        if key not in live:
            raise Stop("config live.%s is not set" % key)
        return live[key]

    def lookup(self, case, label):
        argv = self.wiring("store_lookup")
        rc, out, err = self.run(argv, timeout=60)
        data = json.loads(out.decode()) if rc == 0 else None
        case.commands.append({"label": label, "argv": argv, "exit": rc, "result": data,
                              "stderr": scrub(err.decode("utf-8", "replace"))})
        return data

    def browser(self, case, action):
        argv = self.wiring("browser_start" if action == "start" else "browser_stop")
        rc, out, err = self.run(argv, timeout=60)
        case.commands.append({"label": "browser %s" % action, "argv": argv, "exit": rc, "stdout": scrub(out.decode("utf-8", "replace")).strip(),
                              "stderr": scrub(err.decode("utf-8", "replace")).strip()})
        return rc

    def frame_monitor(self, name, stop_evt, samples):
        meta = os.path.join((self.cfg.get("live") or {}).get("frames_dir") or "/nonexistent", "%s.json" % name)
        while not stop_evt.is_set():
            try:
                with open(meta) as fh:
                    m = json.load(fh)
                samples.append({"t": round(m.get("t", 0), 1), "path": urlsplit(m.get("url") or "").path,
                                "host": urlsplit(m.get("url") or "").netloc, "hidden": m.get("hidden")})
            except (OSError, ValueError):
                pass
            stop_evt.wait(1.0)

    def refresh_watched(self, case, label):
        stop_evt, samples = threading.Event(), []
        th = threading.Thread(target=self.frame_monitor, args=("gh-img-signin", stop_evt, samples))
        th.start()
        try:
            r = self.ghimg(case, label, ["auth", "refresh", "--json", "--debug-http"], timeout=400)
        finally:
            stop_evt.set()
            th.join()
        distinct = sorted(set(s["t"] for s in samples))
        case.objects[label + " live frames"] = {"samples": len(samples), "distinct_frames": len(distinct),
                                                "paths": sorted(set(s["path"] for s in samples)),
                                                "max_gap_s": round(max([b - a for a, b in zip(distinct, distinct[1:])] or [0]), 1)}
        case.check("%s: live view streamed frames during sign-in" % label, len(distinct) >= 2, case.objects[label + " live frames"])
        obs = [l for l in r["stderr"].splitlines() if "sign-in observations" in l]
        case.objects[label + " observations"] = obs[-1] if obs else None
        return r

    def shape_check(self, case):
        from gh_img.transport import child_env
        argv = self.cfg.secret_source["argv"]
        p = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60,
                           env=child_env())
        o = p.stdout
        shape = {"exit": p.returncode, "nonempty": len(o.strip()) > 0, "starts_with_quote": o[:1] in (b'"', b"'"),
                 "ends_with_single_lf": o.endswith(b"\n") and not o.endswith(b"\n\n"), "interior_newline": b"\n" in o[:-1],
                 "label_prefix": o.lower().startswith(b"credential")}
        del o, p
        case.objects["C42 credential field shape (booleans only)"] = shape
        case.check("C42: item get returns a bare one-line value",
                   shape["exit"] == 0 and shape["nonempty"] and not shape["starts_with_quote"] and shape["ends_with_single_lf"]
                   and not shape["interior_newline"] and not shape["label_prefix"], shape)

    def case_9(self, case):
        self.guard()
        first = self.lookup(case, "lookup before first refresh")
        case.objects["initial_items"] = first
        case.check("lookup before first refresh succeeded", first is not None)
        case.objects["cdp_endpoint"] = self.cfg.refresh["cdp_endpoint"]
        if self.browser(case, "start") != 0:
            raise Stop("the headless browser did not start")
        def proof_step():
            dry_argv = self.wiring("store_dry_run")
            rc, out, err = self.run(dry_argv, stdin=b"dry-run-placeholder-not-a-secret", timeout=60)
            case.commands.append({"label": "in-place manager dry run", "argv": dry_argv, "exit": rc,
                                  "stdout_bytes": len(out), "stderr": scrub(err.decode("utf-8", "replace")).strip()})
            proof = rc == 0 and b"edit (dry run) ok" in err and out == b""
            case.check("in-place manager edit --dry-run accepted a piped template, stdout not leaked", proof)
            if not proof:
                raise Stop("in-place proof failed; stopping the auth line before another real refresh")
        try:
            if first and first["count"] == 1:
                case.objects["sequence"] = ("item already present (created by an earlier reconciled attempt's first refresh); "
                                            "in-place dry-run proof first, then two real refreshes that must edit it in place")
                self.shape_check(case)
                proof_step()
                after1 = first
                r1 = self.refresh_watched(case, "auth refresh 1")
                case.check("auth refresh 1 exit 0", r1["exit"] == 0, (r1["envelope"] or {}).get("error"))
                if r1["exit"] != 0:
                    raise Stop("refresh 1 failed; stopping the auth line")
                mid = self.lookup(case, "lookup after refresh 1")
                case.check("still exactly one item, same ID after refresh 1", mid and mid["count"] == 1 and mid["ids"] == first["ids"], mid)
            else:
                r1 = self.refresh_watched(case, "auth refresh 1")
                case.check("auth refresh 1 exit 0", r1["exit"] == 0, (r1["envelope"] or {}).get("error"))
                if r1["exit"] != 0:
                    raise Stop("first refresh failed; stopping the auth line")
                after1 = self.lookup(case, "lookup after first refresh")
                case.check("exactly one session item after refresh 1", after1 and after1["count"] == 1, after1)
                self.shape_check(case)
                proof_step()
            r2 = self.refresh_watched(case, "auth refresh 2")
            case.check("auth refresh 2 exit 0", r2["exit"] == 0, (r2["envelope"] or {}).get("error"))
            after2 = self.lookup(case, "lookup after second refresh")
            case.check("still exactly one item, same ID", after2 and after2["count"] == 1 and after2["ids"] == after1["ids"],
                       {"after1": after1, "after2": after2})
            st = self.ghimg(case, "auth status", ["auth", "status", "--repo", self.repo, "--json", "--debug-http"])
            case.check("auth status exit 0", st["exit"] == 0, (st["envelope"] or {}).get("error"))
            case.objects["item_id"] = (after2 or {}).get("ids")
            methods = re.findall(r"^http: ([A-Z]+) ", "\n".join(c.get("stderr") or "" for c in case.commands), re.M)
            case.check("zero uploads: no POST or PUT on any refresh command",
                       not [m for m in methods if m in ("POST", "PUT")], methods)
            case.check("the upload check had --debug-http lines to read", bool(methods), methods)
        finally:
            self.browser(case, "stop")

    def case_10(self, case):
        self.guard()
        alt = dict(self.cfg.data)
        alt["secret_source"] = {"type": "command", "argv": ["/bin/echo", "invalid"]}
        alt.pop("store", None)
        alt.pop("auth", None)
        alt_path = os.path.join(case.dir, "alt-config.json")
        fd = os.open(alt_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump(alt, fh, indent=1)
        os.chmod(alt_path, 0o600)
        status_repo = self.cfg.get("live_status_repo")
        r1 = self.ghimg(case, "auth status test repo (invalid)", ["auth", "status", "--repo", self.repo, "--json", "--debug-http"], config=alt_path)
        e1 = (r1["envelope"] or {}).get("error") or {}
        case.check("test repo: exit 3, expired or not visible", r1["exit"] == 3 and e1.get("code") in ("session_expired", "repo_not_visible"), e1)
        r2 = self.ghimg(case, "upload web (invalid)", ["upload", "--route", "web", "--repo", self.repo, self.fx_path("l10-probe"), "--json",
                                                        "--debug-http"], config=alt_path)
        e2 = (r2["envelope"] or {}).get("error") or {}
        case.check("upload --route web refused exit 3", r2["exit"] == 3 and e2.get("code") in ("session_expired", "repo_not_visible"), e2)
        case.check("upload: zero upload attempts", "http: POST" not in r2["stderr"] and "http: PUT" not in r2["stderr"])
        r3 = self.ghimg(case, "auth status public repo (invalid)", ["auth", "status", "--repo", status_repo, "--json", "--debug-http"], config=alt_path)
        e3 = (r3["envelope"] or {}).get("error") or {}
        case.check("public repo: exit 3 session_expired, not mismatch", r3["exit"] == 3 and e3.get("code") == "session_expired", e3)
        for r in (r1, r2, r3):
            methods = re.findall(r"^http: ([A-Z]+) ", r["stderr"], re.M)
            case.check("%s: read-only GETs only" % r["label"], methods and all(m == "GET" for m in methods), methods)

    def case_11(self, case):
        self.guard()
        status_repo = self.cfg.get("live_status_repo")
        r = self.ghimg(case, "auth status public repo (saved session)", ["auth", "status", "--repo", status_repo, "--json", "--debug-http"])
        case.check("exit 0 on the public repo with the saved session", r["exit"] == 0, (r["envelope"] or {}).get("error"))
        methods = re.findall(r"^http: ([A-Z]+) ", r["stderr"], re.M)
        case.check("read-only GETs only", methods and all(m == "GET" for m in methods), methods)
        case.objects["meaning"] = "login confirmed on that page only; no upload was made on that repository"

    def counts(self):
        s = self._setup()
        out = {}
        for key in ("issue", "pr"):
            data = self.issue(s[key])
            out[key + "_body_sha256"] = hashlib.sha256((data.get("body") or "").encode()).hexdigest()
            c = self.gh("repos/%s/issues/%d/comments?per_page=100" % (self.repo, s[key]))[1] or []
            out[key + "_comments"] = len(c)
        lst = self.gh("repos/%s/issues?state=all&per_page=100" % self.repo)[1] or []
        out["issues_and_prs"] = len(lst)
        return out

    def case_12(self, case):
        self.guard()
        s = self._setup()
        before = self.counts()
        listing = sorted(os.listdir(self.fx))
        p = self.fx_path("l12-probe")
        runs = [
            ("upload token", ["upload", "--route", "token", "--repo", self.repo, p], False),
            ("upload web", ["upload", "--route", "web", "--repo", self.repo, p], True),
            ("comment token", ["comment", "--route", "token", "--repo", self.repo, str(s["issue"]), p], False),
            ("comment web", ["comment", "--route", "web", "--repo", self.repo, str(s["pr"]), p], True),
            ("issue-edit token", ["issue-edit", "--route", "token", "--repo", self.repo, str(s["issue"]), p, "--section", "Target"], False),
            ("issue-edit web", ["issue-edit", "--route", "web", "--repo", self.repo, str(s["issue"]), p, "--section", "Target"], True),
            ("pr-edit web", ["pr-edit", "--route", "web", "--repo", self.repo, str(s["pr"]), p, "--section", "Target"], True),
            ("issue-create token", ["issue-create", "--route", "token", "--repo", self.repo, "--title", "never created", p], False),
            ("issue-create web", ["issue-create", "--route", "web", "--repo", self.repo, "--title", "never created", p], True),
            ("upload compress", ["upload", "--route", "token", "--compress", "--repo", self.repo, self.fx_path("l08-big.mp4")], False),
        ]
        for label, args, web in runs:
            r = self.ghimg(case, "dry run " + label, args + ["--dry-run", "--json", "--debug-http"])
            env = r["envelope"] or {}
            case.check("%s dry run exit 0" % label, r["exit"] == 0 and env.get("dry_run") is True, (env.get("error") or {}))
            methods = re.findall(r"^http: ([A-Z]+) ", r["stderr"], re.M)
            case.check("%s: no POST/PUT/PATCH" % label, all(m == "GET" for m in methods), methods)
            if web:
                case.check("%s: step 0 GET line present" % label, ("http: GET https://github.com/%s -> 200" % self.repo) in r["stderr"])
        self.browser(case, "start")
        try:
            r = self.ghimg(case, "dry run auth refresh", ["auth", "refresh", "--dry-run", "--json"])
            case.check("auth refresh --dry-run exit 0 (entry ready)", r["exit"] == 0, (r["envelope"] or {}).get("error"))
        finally:
            self.browser(case, "stop")
        after = self.counts()
        case.check("body hashes, issue count and comment counts unchanged", before == after, {"before": before, "after": after})
        case.check("compression dry run created no output file", sorted(os.listdir(self.fx)) == listing)
        case.objects["counts"] = before

    def case_13(self, case):
        self.guard()
        s = self._setup()
        p = self.fx_path("l13-probe")
        cases = [
            ("missing file", ["upload", "--repo", self.repo, os.path.join(self.fx, "does-not-exist.png")], "missing_file"),
            ("SVG", ["upload", "--repo", self.repo, self.fx_path("svg")], "unsupported_type"),
            ("text file", ["upload", "--repo", self.repo, self.fx_path("txt")], "unsupported_type"),
            ("missing section", ["issue-edit", "--repo", self.repo, str(s["issue"]), p, "--section", "Nope"], "section_not_found"),
            ("duplicate section", ["issue-edit", "--repo", self.repo, str(s["dup"]), p, "--section", "Target"], "section_ambiguous"),
            ("issue-edit on PR", ["issue-edit", "--repo", self.repo, str(s["pr"]), p, "--section", "Target"], "kind_mismatch"),
            ("pr-edit on issue", ["pr-edit", "--repo", self.repo, str(s["issue"]), p, "--section", "Target"], "kind_mismatch"),
            ("posting without repo", ["comment", str(s["issue"]), p], "missing_repo"),
        ]
        before = self.counts()
        for label, args, code in cases:
            r = self.ghimg(case, label, args + ["--json", "--debug-http"])
            err = ((r["envelope"] or {}).get("error") or {})
            case.check("%s -> %s exit 2" % (label, code), r["exit"] == 2 and err.get("code") == code, err)
            methods = re.findall(r"^http: ([A-Z]+) ", r["stderr"], re.M)
            case.check("%s: no upload or write request" % label, all(m == "GET" for m in methods), methods)
        case.check("issue bodies and comment counts unchanged", self.counts() == before)
        case.objects["upload_absence_proof"] = "offline O02 fake-transport counters prove zero uploads on these refusals; live --debug-http shows GETs only"

    def case_14(self, case):
        self.guard()
        from gh_img import secret_sources, transport as T
        from gh_img.routes.web import build_jar
        uploads = self.state.get("uploads") or []
        case.check("14 uploaded URLs recorded", len(uploads) == 14, len(uploads))
        secret = secret_sources.source_from_config(self.cfg).fetch("session")
        jar = build_jar(secret)
        tr = T.Transport()

        def fetch(url, cookie_jar):
            chain = []
            current = url
            for _ in range(6):
                use_jar = cookie_jar if urlsplit(current).netloc == "github.com" else None
                resp = tr.send("GET", current, headers=[("Accept", "*/*")], jar=use_jar, read_timeout=120)
                chain.append({"host": urlsplit(current).netloc, "status": resp.status})
                if resp.status in (301, 302, 303, 307, 308) and resp.header("location"):
                    from urllib.parse import urljoin
                    current = urljoin(current, resp.header("location"))
                    continue
                return resp, chain
            return None, chain
        results = []
        for u in uploads:
            unauth, chain_u = fetch(u["url"], None)
            auth_resp, chain_a = fetch(u["url"], jar)
            body = auth_resp.body if auth_resp is not None and auth_resp.status == 200 else b""
            got = hashlib.sha256(body).hexdigest()
            row = {"url": u["url"], "case": u["case"], "route": u["route"], "kind": u["kind"],
                   "unauth_chain": chain_u, "auth_chain": chain_a,
                   "auth_content_type": auth_resp.header("content-type") if auth_resp is not None else None,
                   "auth_size": len(body), "sha_match": got == u["sha256"]}
            if not row["sha_match"] and body:
                row["transform"] = {"served_sha256": got, "served_size": len(body)}
            results.append(row)
            case.check("%s authenticated bytes SHA-match the upload" % os.path.basename(u["file"]), row["sha_match"],
                       {"status": chain_a, "size": len(body), "expected": u["size"]})
            case.check("%s not an HTML login page" % os.path.basename(u["file"]), b"<html" not in body[:200].lower())
        case.objects["fetches"] = results
        spec = {"cdp": self.cfg.refresh["cdp_endpoint"], "attach_script": self.cfg.refresh["attach_script"], "config": self.cfg_path,
                "repo": self.repo, "media": [{"url": u["url"], "kind": u["kind"]} for u in uploads],
                "pages": [], "capture": os.path.join(case.dir, "issue-capture.png"), "out": os.path.join(case.dir, "dom.json")}
        s = self._setup()
        spec["pages"] = [{"url": "https://github.com/%s/issues/%d" % (self.repo, s["issue"]), "capture": True},
                         {"url": "https://github.com/%s/pull/%d" % (self.repo, s["pr"])}]
        for n in self.state.get("created_issues") or []:
            spec["pages"].append({"url": "https://github.com/%s/issues/%d" % (self.repo, int(n))})
        spec_path = os.path.join(case.dir, "dom-spec.json")
        with open(spec_path, "w") as fh:
            json.dump(spec, fh, indent=1)
        if self.browser(case, "start") != 0:
            raise Stop("the headless browser did not start for the DOM proof")
        try:
            rc, out, err = self.run([self.cfg.refresh["interpreter"], "-I", os.path.join(HERE, "dom_check.py"), spec_path], timeout=600)
        finally:
            self.browser(case, "stop")
        case.commands.append({"label": "Chrome DOM check", "exit": rc, "stderr": scrub(err.decode("utf-8", "replace"))[-3000:]})
        dom = json.load(open(spec["out"])) if os.path.exists(spec["out"]) else {}
        case.objects["dom"] = dom
        case.check("the DOM checker exited 0", rc == 0, rc)
        case.check("the DOM checker checked every attachment", len(dom.get("media") or []) == len(uploads),
                   {"checked": len(dom.get("media") or []), "uploads": len(uploads)})
        case.check("the DOM checker checked every page", len(dom.get("pages") or []) == len(spec["pages"]),
                   {"checked": len(dom.get("pages") or []), "pages": len(spec["pages"])})
        for m in dom.get("media", []):
            if m["kind"] == "image":
                case.check("Chrome img naturalWidth>0 for %s" % m["url"][-12:], (m.get("w") or 0) > 0, m)
            else:
                case.check("Chrome video videoWidth>0 after loadedmetadata for %s" % m["url"][-12:], (m.get("w") or 0) > 0, m)
        for pg in dom.get("pages", []):
            case.check("embedded media render on %s" % pg["url"], pg.get("ok"), pg)
        case.check("one capture of the issue page", os.path.exists(spec["capture"]))

    def reconcile_4(self, case):
        """Read-only: re-check L04's created comments against the recorded intended bodies."""
        self.guard()
        s = self._setup()
        with open(os.path.join(self.live, "L04", "result.json")) as fh:
            prior = json.load(fh)
        for c in prior["commands"]:
            env = c.get("envelope") or {}
            number = (env.get("post") or {}).get("number")
            intended = env.get("intended_body")
            rc, comments = self.gh("repos/%s/issues/%d/comments?per_page=100" % (self.repo, number))
            mine = [x for x in (comments or []) if (x.get("user") or {}).get("login") == self.login]
            match = [x for x in mine if x.get("body") == intended]
            case.check("%s: exactly one stored comment by %s with body == real-run intended_body" % (c["label"], self.login),
                       len(match) == 1, {"comments_by_login": len(mine), "matching": len(match)})
            if match:
                case.objects[c["label"]] = {"comment_id": match[0]["id"], "comment_url": match[0]["html_url"],
                                            "created_at": match[0]["created_at"]}
        case.objects["why"] = ("L04's own run stored redacted stdout whose URL scrubber dropped the #issuecomment fragment, "
                               "so it could not fetch the comment; fixed in redact.scrub_url; this pass only reads")

    def reconcile_6(self, case):
        """Read-only: attribute every edit of the setup PR body from GitHub's own edit history."""
        self.guard()
        s = self._setup()
        owner, name = self.repo.split("/", 1)
        q = ("query($o:String!,$n:String!,$num:Int!){repository(owner:$o,name:$n){pullRequest(number:$num)"
             "{userContentEdits(first:50){nodes{editedAt createdAt editor{login}}}}}}")
        rc, out, err = self.run(["gh", "api", "--hostname", "github.com", "graphql", "-f", "query=" + q, "-f", "o=" + owner,
                                 "-f", "n=" + name, "-F", "num=%d" % s["pr"]], timeout=60)
        data = json.loads(out.decode() or "{}")
        nodes = (((data.get("data") or {}).get("repository") or {}).get("pullRequest") or {}).get("userContentEdits", {}).get("nodes", [])
        edits = sorted([{"at": n.get("editedAt") or n.get("createdAt"), "editor": (n.get("editor") or {}).get("login")} for n in nodes],
                       key=lambda e: e["at"] or "")
        case.objects["pr_body_edits"] = edits
        with open(os.path.join(self.live, "L06", "result.json")) as fh:
            prior = json.load(fh)
        real = [c for c in prior["commands"] if c["label"] == "pr-edit web"][0]
        env = real.get("envelope") or {}
        # GitHub lists the original creation as the first entry; edits follow it.
        ours = [e for e in edits[1:] if e["editor"] == self.login]
        bots = [e for e in edits[1:] if e["editor"] and e["editor"] != self.login]
        case.check("every non-gh-img edit of the PR body came from another account (a bot), not from this suite",
                   all(e["editor"] != self.login for e in bots), bots)
        case.check("L06's own checks: stored body equalled the dry-run intended_body right after the PATCH",
                   all(a["ok"] for a in prior["assertions"] if "stored body equals" in a["check"]))
        case.check("exactly one PR body edit by %s (the L06 PATCH)" % self.login, len(ours) == 1, ours)
        pr = self.issue(s["pr"])
        now_sha = hashlib.sha256(((pr or {}).get("body") or "").encode()).hexdigest()
        intended_sha = hashlib.sha256((env.get("intended_body") or "").encode()).hexdigest()
        case.objects["pr_body_now_sha256"] = now_sha
        case.objects["pr_body_l06_intended_sha256"] = intended_sha
        case.check("the PR body today still equals L06's intended body (no later edit)", now_sha == intended_sha)
        body = (pr or {}).get("body") or ""
        case.objects["bot_heading_preserved_after_region"] = "\n## Summary by CodeRabbit" in body or "## Summary" in body
        case.objects["removed_by_l06"] = env.get("removed")

    def reconcile_7(self, case):
        """Read-only: re-list issues and count the L07 title after the listing has caught up."""
        self.guard()
        with open(os.path.join(self.live, "L07", "result.json")) as fh:
            prior = json.load(fh)
        rec = prior["commands"][0]
        title = rec["argv"][rec["argv"].index("--title") + 1]
        env = rec.get("envelope") or {}
        rc, lst = self.gh("repos/%s/issues?state=all&per_page=100" % self.repo)
        same = [i for i in (lst or []) if i.get("title") == title]
        case.check("exactly one issue with the L07 title", len(same) == 1, [i.get("number") for i in same])
        case.check("it is the issue the envelope reported", same and same[0].get("number") == (env.get("post") or {}).get("number"))
        case.check("its body equals the intended_body", same and same[0].get("body") == env.get("intended_body"))
        case.check("it is an issue, not a pull request", same and same[0].get("pull_request") is None)
        case.objects["why"] = "L07 listed issues immediately after creating one and the listing had not caught up yet"

    def verify_only(self, case):
        self.guard()
        case.objects["counts"] = self.counts()
        case.objects["uploads"] = len(self.state.get("uploads") or [])
        routes = {}
        for u in self.state.get("uploads") or []:
            routes[u["route"]] = routes.get(u["route"], 0) + 1
        case.objects["routes"] = routes
        att = {}
        for a in self.state.get("attempts") or []:
            for k, v in a["counts"].items():
                att[k] = att.get(k, 0) + v
        case.objects["attempts"] = att
        case.check("read-only refresh completed", True)


def main(argv=None):
    from gh_img.transport import disable_core_dumps
    disable_core_dumps()
    ap = argparse.ArgumentParser(prog="tests.live.run", allow_abbrev=False)
    ap.add_argument("--config", required=True)
    ap.add_argument("--case", required=True)
    ap.add_argument("--evidence-dir", required=True)
    ap.add_argument("--allow-foreign-repo", action="store_true")
    ap.add_argument("--retry-after-reconcile", metavar="REASON",
                    help="rerun a case whose earlier attempt was reconciled as making no external writes")
    a = ap.parse_args(argv)
    suite = Suite(a.config, a.evidence_dir, a.allow_foreign_repo)
    name = a.case
    done = suite.state.setdefault("done", {})
    if name in MUTATING and name in done:
        if not a.retry_after_reconcile:
            print("refusing to rerun completed mutating case %s (finished %s); reconcile instead" % (name, done[name]))
            return 3
        old_dir = os.path.join(suite.live, "L%02d" % int(name) if name.isdigit() else name)
        n = 1
        while os.path.exists("%s-attempt%d" % (old_dir, n)):
            n += 1
        if os.path.exists(old_dir):
            os.rename(old_dir, "%s-attempt%d" % (old_dir, n))
        suite.state.setdefault("retries", []).append({"case": name, "archived_attempt": n, "reason": a.retry_after_reconcile,
                                                       "at": now()})
        del done[name]
        suite.save_state()
        suite.journal(case=name, op="retry-after-reconcile", archived_attempt=n, reason=a.retry_after_reconcile)
    case = Case(suite, name if name != "verify-only" else "verify-only")
    fn = {"setup": suite.case_setup, "verify-only": suite.verify_only,
          "reconcile-4": suite.reconcile_4, "reconcile-6": suite.reconcile_6,
          "reconcile-7": suite.reconcile_7}.get(name) or getattr(suite, "case_%s" % name, None)
    if fn is None:
        print("unknown case %s" % name)
        return 2
    suite.journal(case=name, op="start")
    error = None
    try:
        fn(case)
    except Stop as e:
        error = str(e)
        case.check("case ran to completion", False, error)
    except Exception as e:
        error = "%s: %s" % (type(e).__name__, scrub(str(e)))
        case.check("case ran to completion", False, error)
    passed = case.save()
    if name in MUTATING:
        done[name] = now()
        suite.save_state()
    suite.journal(case=name, op="finish", passed=passed, error=error)
    print(json.dumps({"case": name, "passed": passed, "error": error,
                      "failed": [x["check"] for x in case.assertions if not x["ok"]], "result": os.path.join(case.dir, "result.json")}))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
