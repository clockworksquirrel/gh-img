"""Fakes for the sign-in helper: a scripted page, a fake clock, a fake
Playwright module and a fake live-view attach script. Synthetic values only."""

import os
import sys
import types

from gh_img.redact import Secret


class FakeClock(object):
    def __init__(self, start=1000.0, wall=1765195200.0):
        self.t = start
        self.wall0 = wall
        self.start = start
        self.sleeps = []

    def mono(self):
        return self.t

    def now(self):
        return self.wall0 + (self.t - self.start)

    def sleep(self, d):
        self.sleeps.append(d)
        self.t += max(0.0, d)


class Page(object):
    """One scripted page state."""

    def __init__(self, kind, path, fields=(), present=(), flash=False, text="", on_submit=None, cookie=False):
        self.kind = kind
        self.path = path
        self.fields = dict((f, "") for f in fields)
        self.present = set(present) | set(fields)
        self.flash = flash
        self.text = text
        self.on_submit = on_submit  # callable(driver) -> next Page
        self.cookie = cookie


class FakeDriver(object):
    """Implements the PlaywrightDriver surface over scripted pages."""

    def __init__(self, clock, first_page, events=None, load_delay=0.0):
        self.clock = clock
        self.page = Page("blank", "about:blank")
        self.first = first_page
        self.events = events if events is not None else []
        self.waits = []
        self.load_delay = load_delay  # seconds of "loading" after each navigation
        self.loading_left = 0.0
        self.fail_inspect = 0
        self.goto_args = []
        self.cookie_set = False
        self.filled_values = []
        self.pending = None  # (time, page): the page changes once the clock passes time

    # --- driver surface
    def goto(self, url, timeout):
        self.events.append(("goto", url))
        self.goto_args.append((url, timeout))
        targets = getattr(self.page, "goto_map", None) or {}
        self.page = targets[url]() if url in targets else self.first
        self.loading_left = self.load_delay

    def wait_slice(self, seconds):
        self.waits.append(seconds)
        assert seconds <= 1.5 + 1e-9, "wait slice over 1.5 s"
        step = min(seconds, max(self.loading_left, 0.0)) if self.loading_left > 0 else 0.0
        self.clock.t += step
        self.loading_left -= step
        if self.pending is not None and self.clock.t >= self.pending[0]:
            self.page = self.pending[1]
            self.pending = None
        return self.loading_left <= 0

    def url(self):
        return "https://github.com" + self.page.path if self.page.path.startswith("/") else self.page.path

    def has(self, selector):
        if self.loading_left > 0:
            return False
        if getattr(self.page, "hidden", None) and not getattr(self.page, "expanded", False):
            if all(h not in selector for h in self.page.hidden):
                pass
            else:
                return False
        for part in selector.split(","):
            part = part.strip()
            if part.startswith("#"):
                if part[1:] in self.page.fields or part[1:] in self.page.present:
                    return True
                continue
            for token in self.page.present - set(self.page.fields):
                if token in part:
                    return True
        return False

    def visible(self, selector):
        if any(s in selector for s in (".flash-error", ".js-flash-alert", "[role=alert]")):
            return self.page.flash
        if any(h in selector for h in getattr(self.page, "hidden", ())) and not getattr(self.page, "expanded", False):
            return False
        return self.has(selector)

    def text(self):
        return self.page.text

    def fill(self, selector, secret):
        assert isinstance(secret, Secret)
        key = self._field(selector)
        self.page.fields[key] = secret.reveal()
        self.filled_values.append(key)
        self.events.append(("fill", key))

    def click(self, selector):
        self.events.append(("click", selector))
        if any(x in selector for x in getattr(self.page, "click_fails", ())):
            raise RuntimeError("element is not clickable")
        if any(h in selector for h in ("More options", "Having problems")):
            # Expanding the collapsed area reveals the authenticator-app link.
            self.page.expanded = True
            self.events.append(("expand", selector))
            return
        if self.page.on_submit is not None and ("submit" in selector or "commit" in selector):
            nxt = self.page.on_submit(self)
            if nxt is not None:
                self.page = nxt
                self.loading_left = self.load_delay
        elif self.page.on_submit is not None and "two-factor/app" in selector:
            self.page = self.page.on_submit(self)

    def press(self, selector, key):
        self.events.append(("press", selector, key))

    def href(self, selector):
        if getattr(self.page, "hidden", None) and not getattr(self.page, "expanded", False):
            return None
        return getattr(self.page, "href", None)

    def form_action(self, selector):
        self.events.append(("form_action", selector))
        return self.form_action_value(selector)

    def form_action_value(self, selector):
        return getattr(self.page, "form_action", None)

    def option_texts(self):
        return list(getattr(self.page, "options", []))

    def filled_inputs(self):
        if self.fail_inspect:
            self.fail_inspect -= 1
            raise RuntimeError("element detached")
        return [i for i, (k, v) in enumerate(sorted(self.page.fields.items())) if v]

    def clear_input(self, index):
        key = sorted(self.page.fields)[index]
        self.page.fields[key] = ""
        self.events.append(("clear", key))

    def has_cookie(self, name):
        return self.page.cookie and name == "user_session"

    def cookie(self, name):
        return Secret("synthetic-new-session-value") if self.has_cookie(name) else None

    def _field(self, selector):
        for k in self.page.fields:
            if k in selector:
                return k
        raise AssertionError("no field for %s on %s" % (selector, self.page.kind))


class FrameRecorder(object):
    """Stands in for the live-view frame function."""

    def __init__(self, driver):
        self.driver = driver
        self.frames = []

    def __call__(self, force=False):
        snapshot = dict(self.driver.page.fields)
        self.frames.append((self.driver.page.kind, snapshot))
        self.driver.events.append(("frame", self.driver.page.kind))


class Creds(object):
    def __init__(self, totp_codes=("111111", "222222"), code="333333", have_code=True, clock=None):
        self.totp_codes = list(totp_codes)
        self.code_value = code
        self.have_code = have_code
        self.totp_calls = 0
        self.code_calls = []
        self.clock = clock
        self.totp_times = []  # wall-clock time of each TOTP fetch

    def window(self, when):
        return int(when // 30)

    def username(self):
        return Secret("synthetic-user")

    def password(self):
        return Secret("synthetic-password")

    def totp(self):
        self.totp_calls += 1
        if self.clock is not None:
            self.totp_times.append(self.clock.now())
        return Secret(self.totp_codes[min(self.totp_calls - 1, len(self.totp_codes) - 1)])

    def code(self, since, timeout):
        self.code_calls.append((since, timeout))
        return Secret(self.code_value) if self.have_code else None


# ------------------------------------------------------------- scripted flows

def signed_in():
    return Page("home", "/", cookie=True)


def totp_page(accept=True, rejections=0):
    state = {"n": 0}

    def submit(drv):
        state["n"] += 1
        if state["n"] <= rejections:
            p = totp_page(accept, rejections)
            p.flash = True
            p.on_submit = submit
            return p
        return signed_in()
    p = Page("totp", "/sessions/two-factor/app", fields=("app_totp",), present=("button[type=submit]",),
             on_submit=submit)
    return p


def login_page(after, wrong=False):
    def submit(drv):
        if wrong:
            p = login_page(after, wrong=True)
            p.flash = True
            p.fields["login_field"] = "synthetic-user"
            return p
        return after()
    return Page("login", "/login", fields=("login_field", "password"),
                present=("input[type=submit][name=commit]",), on_submit=submit)


# ------------------------------------------------------------- fake Playwright

class _Loc(object):
    def __init__(self, page, sel):
        self.page = page
        self.sel = sel

    def count(self):
        return 1 if self.page.drv.has(self.sel) else 0

    @property
    def first(self):
        return self

    def nth(self, i):
        return self

    def fill(self, value, timeout=None):
        if value == "":
            for k in self.page.drv.page.fields:
                self.page.drv.page.fields[k] = ""
            return
        self.page.drv.fill(self.sel, Secret(value))

    def click(self, timeout=None):
        self.page.drv.click(self.sel)

    def is_visible(self):
        return self.page.drv.visible(self.sel)

    def press(self, key, timeout=None):
        pass

    def evaluate(self, expression, timeout=None):
        # Only the form-action lookup is used on an element.
        return self.page.drv.form_action_value(self.sel)


class FakePWPage(object):
    def __init__(self, drv, log):
        self.drv = drv
        self.log = log

    def set_default_timeout(self, ms):
        self.log.append(("default_timeout", ms))

    def goto(self, url, wait_until=None, timeout=None):
        self.log.append(("goto", url, wait_until))
        if self.drv.page.kind == "blank":
            self.drv.goto(url, timeout)

    def wait_for_load_state(self, state, timeout=None):
        assert timeout <= 1500
        self.drv.wait_slice(timeout / 1000.0)

    def wait_for_timeout(self, ms):
        pass

    @property
    def url(self):
        return self.drv.url()

    def locator(self, sel):
        return _Loc(self, sel)

    def inner_text(self, sel, timeout=None):
        return self.drv.text()

    def evaluate(self, js, arg=None):
        return self.drv.filled_inputs()

    def screenshot(self, **kw):
        self.log.append(("screenshot",))
        return b"\xff\xd8\xff"

    def title(self):
        return "t"


class FakeContext(object):
    def __init__(self, drv, log):
        self.drv = drv
        self.log = log

    def new_page(self):
        self.log.append(("new_page",))
        return FakePWPage(self.drv, self.log)

    def cookies(self, url=None):
        return [{"name": "user_session", "value": "synthetic-new-session-value"}] if self.drv.page.cookie else []

    def add_cookies(self, cookies):
        self.log.append(("add_cookies", [c["name"] for c in cookies]))

    def close(self):
        self.log.append(("context_close",))


class FakeBrowser(object):
    def __init__(self, drv, log):
        self.drv = drv
        self.log = log

    def new_context(self):
        self.log.append(("new_context",))
        return FakeContext(self.drv, self.log)

    def close(self):
        self.log.append(("browser_close",))


def install_fake_playwright(drv, log, unreachable=False):
    mod = types.ModuleType("playwright.sync_api")

    class _PW(object):
        def __enter__(self_inner):
            log.append(("pw_start",))

            class Chromium(object):
                def connect_over_cdp(self, endpoint, timeout=None):
                    log.append(("connect", endpoint))
                    if unreachable:
                        raise RuntimeError("connect ECONNREFUSED")
                    return FakeBrowser(drv, log)
            self_inner.chromium = Chromium()
            return self_inner

        def __exit__(self_inner, *a):
            log.append(("pw_stop",))
            return False
    mod.sync_playwright = lambda: _PW()
    pkg = types.ModuleType("playwright")
    pkg.sync_api = mod
    sys.modules["playwright"] = pkg
    sys.modules["playwright.sync_api"] = mod


def remove_fake_playwright():
    sys.modules.pop("playwright.sync_api", None)
    sys.modules.pop("playwright", None)


ATTACH_SCRIPT = '''
EVENTS = []
def attach(page, name):
    EVENTS.append(("attach", name))
    page.log.append(("attach", name))
    def frame(force=False):
        page.log.append(("live_frame",))
    frame(True)
    return frame
def detach(name):
    import builtins
    builtins.__dict__.setdefault("_gh_img_test_detached", []).append(name)
'''


def lingering_totp_page(delay=4.0):
    """After submit the page stays, code still typed, then navigates."""
    def submit(drv):
        drv.pending = (drv.clock.t + delay, signed_in())
        return None
    return Page("totp", "/sessions/two-factor/app", fields=("app_totp",), present=("button[type=submit]",), on_submit=submit)


def passkey_page_with_hidden_link():
    """GitHub preselects the passkey page; the authenticator link sits in a collapsed area."""
    p = Page("webauthn", "/sessions/two-factor/webauthn",
             present=("a[href*='/sessions/two-factor/app']", "summary:has-text('More options')"))
    p.hidden = ("two-factor/app",)
    p.href = "/sessions/two-factor/app"
    # The revealed link is present but not clickable, which is what drives
    # the helper's own-address fallback after the expand click.
    p.click_fails = ("two-factor/app",)
    p.form_action = "https://github.com/sessions/two-factor/webauthn"
    p.options = ["Use passkey", "More options", "Use your authenticator app"]
    p.goto_map = {"https://github.com/sessions/two-factor/app": lambda: totp_page()}
    return p
