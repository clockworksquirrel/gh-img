"""Sign-in child process. Run only by ``gh-img auth refresh``.

    <interpreter> -I child.py --result-fd N --cdp URL --attach-script PATH
                  --config PATH --start UNIX [--repo owner/name]

The value is written only to the result descriptor, which must be a pipe;
the module refuses to start otherwise. stdout and stderr carry nothing
but noise, which the parent discards. The result is one JSON header line,
followed on success by the value.
"""

import importlib.util
import json
import os
import stat
import sys
import time

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

FRAME_NAME = "gh-img-signin"


def _parse(argv):
    out = {"repo": None}
    i = 0
    keys = {"--result-fd": "fd", "--cdp": "cdp", "--attach-script": "attach", "--config": "config",
            "--start": "start", "--repo": "repo"}
    while i < len(argv):
        k = argv[i]
        if k not in keys or i + 1 >= len(argv):
            raise SystemExit(2)
        out[keys[k]] = argv[i + 1]
        i += 2
    for k in ("fd", "cdp", "attach", "config", "start"):
        if k not in out:
            raise SystemExit(2)
    return out


def result_fd_ok(fd):
    try:
        mode = os.fstat(fd).st_mode
    except OSError:
        return False
    return stat.S_ISFIFO(mode) and not os.isatty(fd)


def write_result(fd, header, value=None):
    data = json.dumps(header).encode("utf-8") + b"\n"
    if value is not None:
        # Reveal site: the sign-in module's write of its result.
        data += value.reveal().encode("utf-8")
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        view = view[n:]
    os.close(fd)


def load_attach(path):
    spec = importlib.util.spec_from_file_location("gh_img_live_view", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    if not hasattr(mod, "attach") or not hasattr(mod, "detach"):
        raise RuntimeError("attach script lacks attach/detach")
    return mod


class Creds(object):
    def __init__(self, auth):
        from gh_img.secret_sources import CommandSource
        self._auth = auth
        self._src = CommandSource

    def _get(self, key, what, timeout=30.0):
        argv = self._auth.get(key)
        if not argv:
            return None
        return self._src(argv, what=what, timeout=timeout).fetch()

    def username(self):
        return self._get("username_command", "the username command")

    def password(self):
        return self._get("password_command", "the password command")

    def totp(self):
        return self._get("totp_command", "the one-time-code command")

    def code(self, since, timeout):
        argv = self._auth.get("verification_code_command")
        if not argv:
            return None
        from gh_img.secret_sources import CommandSource
        return CommandSource(list(argv) + ["--since", str(int(since))], what="the verification-code command",
                             timeout=max(1.0, timeout)).fetch()


def main(argv=None):
    args = _parse(sys.argv[1:] if argv is None else argv)
    fd = int(args["fd"])
    if not result_fd_ok(fd):
        sys.stderr.write("refusing to start: the result descriptor is not a pipe\n")
        return 2
    from gh_img.transport import disable_core_dumps
    disable_core_dumps()
    for k in ("SSLKEYLOGFILE", "DEBUG", "PWDEBUG"):
        os.environ.pop(k, None)
    from gh_img.errors import GhImgError
    from gh_img.redact import REDACTOR
    from gh_img import config as config_mod
    header = None
    value = None
    obs = None
    try:
        try:
            from playwright.sync_api import sync_playwright
        except Exception:
            header = {"status": "stopped", "code": "dependency_missing",
                      "message": "Playwright does not import under this interpreter"}
            raise
        cfg = config_mod.load(args["config"]) if args["config"] else config_mod.Config({}, None)
        creds = Creds(cfg.auth)
        try:
            live = load_attach(args["attach"])
        except Exception:
            header = {"status": "stopped", "code": "dependency_missing",
                      "message": "the live-view attach script could not be loaded; refusing to sign in without a live view",
                      "next": "fix auth.refresh.attach_script"}
            raise
        from gh_img.signin.flow import FrameGuard, PlaywrightDriver, SigninFlow
        with sync_playwright() as pw:
            try:
                browser = pw.chromium.connect_over_cdp(args["cdp"], timeout=30000)
            except Exception:
                header = {"status": "stopped", "code": "browser_unreachable",
                          "message": "the configured browser does not answer on its CDP endpoint",
                          "next": "start the configured browser, then run gh-img auth refresh again"}
                raise
            context = browser.new_context()  # off-the-record over CDP
            guard = None
            try:
                page = context.new_page()
                page.set_default_timeout(1500)
                drv = PlaywrightDriver(page, context)
                before = set(vars(page)) if hasattr(page, "__dict__") else set()
                try:
                    raw = live.attach(page, FRAME_NAME)  # before the first navigation
                except Exception:
                    header = {"status": "stopped", "code": "dependency_missing",
                              "message": "the live view did not attach; refusing to sign in without a live view",
                              "next": "check the live-view attach script"}
                    raise
                guard = FrameGuard(drv, raw)
                # Every capture path the live-view script exposes goes through the guard:
                # its patched wait_for_timeout and any frame callable it added to the page.
                page.wait_for_timeout = guard.wait_for_timeout_ms
                added = (set(vars(page)) - before) if hasattr(page, "__dict__") else set()
                for attr in added:
                    if attr != "wait_for_timeout" and callable(getattr(page, attr, None)):
                        setattr(page, attr, guard.safe_frame)
                flow = SigninFlow(drv, guard, creds, start_time=float(args["start"]))
                try:
                    value = flow.run()
                finally:
                    obs = flow.obs.to_dict(guard)
                if value is None:
                    header = {"status": "stopped", "code": "signin_page_changed",
                              "message": "signed in but no session cookie was found"}
                else:
                    header = {"status": "ok"}
            finally:
                try:
                    live.detach(FRAME_NAME)
                except Exception:
                    pass
                try:
                    context.close()
                except Exception:
                    pass
                try:
                    browser.close()  # disconnects; the browser itself is stopped by its owner
                except Exception:
                    pass
    except GhImgError as e:
        header = {"status": "stopped", "code": e.code, "message": REDACTOR.redact(e.message),
                  "next": REDACTOR.redact(e.next or "")}
    except Exception as e:
        if header is None:
            header = {"status": "stopped", "code": "signin_page_changed",
                      "message": "the sign-in helper hit %s" % type(e).__name__}
    if obs is not None:
        header["observations"] = obs
    write_result(fd, header, value if header.get("status") == "ok" else None)
    return 0


if __name__ == "__main__":
    sys.exit(main())
