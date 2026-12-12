"""Sign-in flow, frame guard and page driver.

Frame safety, five rules:

1. Waits run in slices of at most 1.5 s, so a live-view frame can land
   about every two seconds.
2. Before every frame, every visible username, password or code field
   that holds a value is cleared with fill(''), then checked again. If the
   helper cannot confirm the fields are empty, it skips the frame.
3. Filling credentials or a code and submitting happen in one window with
   no frame in between.
4. After submit, waits are sliced like every other wait.
5. The live view is detached in a finally block on every exit path.

Page stops are machine-readable codes. The helper never solves a captcha,
never waits for a phone and never prompts on a screen.
"""

import time
from contextlib import contextmanager
from urllib.parse import urlsplit

from ..errors import SigninStopped
from ..redact import Secret

SLICE = 1.5
PAGE_TIMEOUT = 60.0
MAIL_TIMEOUT = 180.0
TOTAL_TIMEOUT = 300.0
LOGIN_URL = "https://github.com/login"

SENSITIVE_SELECTOR = ("input:not([type]), input[type=text], input[type=email], input[type=password], "
                      "input[type=tel], input[type=number], input[type=search]")
_SENSITIVE_JS = """(sel) => { const out = []; document.querySelectorAll(sel).forEach((e, i) => {
  const r = e.getClientRects(); const st = window.getComputedStyle(e);
  if (r.length && st.visibility !== 'hidden' && st.display !== 'none' && e.value) out.push(i); });
  return out; }"""

_OPTIONS_JS = """() => Array.from(document.querySelectorAll('main a, main button, main summary, form a, form button'))
  .filter(e => e.getClientRects().length && window.getComputedStyle(e).visibility !== 'hidden')
  .map(e => (e.innerText || '').trim().replace(/\\s+/g, ' ')).filter(t => t && t.length < 80).slice(0, 25)"""

CAPTCHA_SELECTORS = ("iframe[src*='octocaptcha']", "iframe[src*='arkoselabs']", "iframe[src*='funcaptcha']",
                     "#captcha-container", "[data-octocaptcha]", "iframe[src*='hcaptcha']", "iframe[src*='recaptcha']")
AUTHENTICATOR_LINKS = ("a[href*='/sessions/two-factor/app']", "a:has-text('authenticator app')",
                       "button:has-text('authenticator app')", "a:has-text('Authenticator app')")
MORE_OPTIONS = ("button:has-text('More options')", "summary:has-text('More options')", "a:has-text('More options')",
                "summary:has-text('Having problems')", "a:has-text('Having problems')")
ERROR_FLASH = (".flash-error", ".js-flash-alert", "[role=alert]")
LOGIN_SUBMIT = "input[type=submit][name=commit], button[type=submit]"
CODE_SUBMIT = "button[type=submit]"


class Deadline(object):
    def __init__(self, seconds, clock=time.monotonic):
        self.clock = clock
        self.end = clock() + seconds

    def left(self):
        return self.end - self.clock()

    def expired(self):
        return self.left() <= 0


def github_origin(url):
    """True only for the exact origin https://github.com.

    No other scheme, no userinfo, no port other than 443, and no lookalike
    host (a trailing dot or any other name is refused).
    """
    if not isinstance(url, str) or not url:
        return False
    try:
        p = urlsplit(url)
        port = p.port
    except ValueError:
        return False
    return (p.scheme == "https" and p.hostname == "github.com" and p.username is None and p.password is None
            and "@" not in p.netloc and port in (None, 443) and p.netloc in ("github.com", "github.com:443"))


def _host_of(url):
    try:
        return urlsplit(url).hostname or url[:40]
    except ValueError:
        return "an unreadable address"


def stop(code, message, next_line=None):
    return SigninStopped(code, message, next=next_line or "check the live view; the helper stopped without storing anything")


# ---------------------------------------------------------------- driver

class PlaywrightDriver(object):
    """Small surface over a Playwright sync page, so tests can fake it."""

    def __init__(self, page, context):
        self.page = page
        self.context = context

    def goto(self, url, timeout):
        self.page.goto(url, wait_until="commit", timeout=int(timeout * 1000))

    def wait_slice(self, seconds):
        try:
            self.page.wait_for_load_state("load", timeout=int(min(seconds, SLICE) * 1000))
            return True
        except Exception:
            return False

    def url(self):
        return self.page.url or ""

    def has(self, selector):
        try:
            return self.page.locator(selector).count() > 0
        except Exception:
            return False

    def visible(self, selector):
        try:
            loc = self.page.locator(selector)
            return loc.count() > 0 and loc.first.is_visible()
        except Exception:
            return False

    def text(self):
        try:
            return self.page.inner_text("body", timeout=int(SLICE * 1000))
        except Exception:
            return ""

    def fill(self, selector, secret):
        # Reveal site: the credential fill.
        self.page.locator(selector).first.fill(secret.reveal(), timeout=int(SLICE * 1000))

    def click(self, selector):
        self.page.locator(selector).first.click(timeout=int(SLICE * 1000))

    def press(self, selector, key):
        self.page.locator(selector).first.press(key, timeout=int(SLICE * 1000))

    def href(self, selector):
        try:
            return self.page.locator(selector).first.get_attribute("href", timeout=int(SLICE * 1000))
        except Exception:
            return None

    def option_texts(self):
        try:
            return self.page.evaluate(_OPTIONS_JS)
        except Exception:
            return []

    def form_action(self, selector):
        """Absolute URL the element's form submits to, or None without a form.

        Raises when the element cannot be inspected, so callers fail closed.
        """
        return self.page.locator(selector).first.evaluate("e => e.form ? e.form.action : null",
                                                          timeout=int(SLICE * 1000))

    def filled_inputs(self):
        return self.page.evaluate(_SENSITIVE_JS, SENSITIVE_SELECTOR)

    def clear_input(self, index):
        self.page.locator(SENSITIVE_SELECTOR).nth(index).fill("", timeout=1000)

    def has_cookie(self, name):
        return any(c.get("name") == name for c in self.context.cookies("https://github.com"))

    def cookie(self, name):
        for c in self.context.cookies("https://github.com"):
            if c.get("name") == name:
                return Secret(c.get("value") or "")
        return None


# ------------------------------------------------------------ frame guard

class FrameGuard(object):
    """Wraps the live-view frame function with the fail-closed rules."""

    def __init__(self, driver, raw_frame, sleep=time.sleep, mono=time.monotonic):
        self.driver = driver
        self.raw_frame = raw_frame
        self.sleep = sleep
        self.mono = mono
        self.suppressed = 0
        self.taken = 0
        self.skipped = 0

    @contextmanager
    def no_frames(self):
        self.suppressed += 1
        try:
            yield
        finally:
            self.suppressed -= 1

    def safe_frame(self, force=False):
        if self.suppressed:
            return False
        try:
            filled = self.driver.filled_inputs()
            for idx in filled:
                self.driver.clear_input(idx)
            if filled and self.driver.filled_inputs():
                self.skipped += 1
                return False
        except Exception:
            self.skipped += 1
            return False
        try:
            self.raw_frame(force) if force else self.raw_frame()
            self.taken += 1
            return True
        except Exception:
            self.skipped += 1
            return False

    def wait(self, seconds, until=None, deadline=None):
        """Sliced wait. until: callable returning True to stop early."""
        end = self.mono() + seconds
        while True:
            self.safe_frame()
            if until is not None and until():
                return True
            left = end - self.mono()
            if deadline is not None:
                left = min(left, deadline.left())
            if left <= 0:
                return until() if until is not None else True
            piece = min(SLICE, left)
            if not self.driver.wait_slice(piece):
                # wait_slice returned early without waiting; sleep the slice out
                pass
            self.sleep(0 if piece <= 0 else min(piece, 0.25))
            self.safe_frame()

    def wait_for_timeout_ms(self, ms):
        """Guarded replacement for page.wait_for_timeout."""
        end = self.mono() + ms / 1000.0
        while True:
            left = end - self.mono()
            if left <= 0:
                break
            self.sleep(min(SLICE, left))
            self.safe_frame()
        self.safe_frame()


# ------------------------------------------------------------------ flow

class Observations(object):
    def __init__(self):
        self.pages = []
        self.push_indication = "unknown"
        self.authenticator_direct = None
        self.authenticator_link_used = False
        self.totp_attempts = 0
        self.code_attempts = 0
        self.page_after_login = None
        self.two_factor_options = None

    def see(self, kind, path):
        entry = "%s:%s" % (kind, path)
        if not self.pages or self.pages[-1] != entry:
            self.pages.append(entry)

    def to_dict(self, guard):
        return {"pages": self.pages, "push_indication": self.push_indication,
                "authenticator_direct": self.authenticator_direct,
                "authenticator_link_used": self.authenticator_link_used,
                "totp_attempts": self.totp_attempts, "code_attempts": self.code_attempts,
                "page_after_login": self.page_after_login, "two_factor_options": self.two_factor_options,
                "phone_notification": "unknown (a browser cannot observe the phone)",
                "frames_taken": guard.taken if guard else 0, "frames_skipped": guard.skipped if guard else 0}


def classify(drv):
    if drv.has_cookie("user_session"):
        return "signed_in"
    for sel in CAPTCHA_SELECTORS:
        if drv.has(sel):
            return "captcha"
    path = urlsplit(drv.url()).path.rstrip("/")
    if drv.has("#login_field") and drv.has("#password"):
        return "login"
    if path.startswith("/sessions/two-factor/app") or drv.has("#app_totp"):
        return "totp"
    if path.startswith("/sessions/two-factor/mobile"):
        return "mobile"
    if path.startswith("/sessions/two-factor/webauthn"):
        return "webauthn"
    if path.startswith("/sessions/two-factor"):
        return "two_factor"
    if path.startswith("/sessions/verified-device") or drv.has("#otp"):
        return "device"
    if path in ("", "/login", "/session") and not drv.has("#login_field"):
        return "loading"
    return "unknown"


def _flash_error(drv):
    return any(drv.visible(s) for s in ERROR_FLASH)


def _first(drv, selectors):
    for s in selectors:
        if drv.has(s):
            return s
    return None


class SigninFlow(object):
    def __init__(self, drv, guard, creds, start_time, now=time.time, total=TOTAL_TIMEOUT, mono=None):
        """creds: object with username(), password(), totp(), code(since, timeout) -> Secret or None."""
        self.drv = drv
        self.guard = guard
        self.creds = creds
        self.start_time = start_time
        self.now = now
        self.mono = mono or guard.mono
        self.total = Deadline(total, clock=self.mono)
        self.obs = Observations()

    def _require_github(self, what, selectors=()):
        """Fail closed unless the page and every relevant form are on github.com.

        Called before a credential or code is fetched, before it is typed and
        before it is submitted. The flow stops with signin_page_changed and
        nothing is fetched, typed or submitted on a foreign origin.
        """
        url = self.drv.url()
        if not github_origin(url):
            raise stop("signin_page_changed",
                       "the sign-in page is not on https://github.com (it is on %s); refusing to %s" % (_host_of(url), what),
                       "check the live view: the browser left github.com and nothing was typed or submitted there")
        for sel in selectors:
            try:
                action = self.drv.form_action(sel)
            except Exception:
                raise stop("signin_page_changed", "could not confirm where the sign-in form submits; refusing to %s" % what,
                           "check the live view; nothing was typed or submitted")
            if action is not None and not github_origin(action):
                raise stop("signin_page_changed",
                           "the sign-in form submits to %s, not https://github.com; refusing to %s" % (_host_of(action), what),
                           "check the live view; nothing was typed or submitted")

    def _settle(self, seconds=PAGE_TIMEOUT, until=None):
        return self.guard.wait(min(seconds, max(0.0, self.total.left())), until=until, deadline=self.total)

    def run(self):
        drv = self.drv
        self.guard.safe_frame()
        drv.goto(LOGIN_URL, timeout=min(15.0, self.total.left()))
        self._settle(PAGE_TIMEOUT, until=lambda: classify(drv) not in ("loading",))
        password_sent = False
        last_code = None
        code_sent = False
        page_since = self.mono()
        last_kind = None
        while True:
            if self.total.expired():
                raise stop("signin_timeout", "the sign-in ran out of its 5-minute budget on the %s page" % (last_kind or "first"))
            kind = classify(drv)
            url = drv.url()
            path = urlsplit(url).path
            self.obs.see(kind, path)
            # Rechecked on every pass, so after every navigation.
            if url not in ("", "about:blank") and not github_origin(url):
                raise stop("signin_page_changed",
                           "the sign-in left https://github.com (now on %s); stopping" % _host_of(url),
                           "check the live view: the browser was sent off github.com and nothing more was typed")
            if kind != last_kind:
                page_since = self.mono()
                last_kind = kind
                self.guard.safe_frame(force=True)
            else:
                self.guard.safe_frame()
            if kind == "signed_in":
                self.obs.page_after_login = path
                return drv.cookie("user_session")
            if kind == "captcha":
                raise stop("captcha_required", "GitHub showed a captcha or another challenge; the helper never solves one",
                           "complete the sign-in outside the helper, or try again later")
            if kind == "login":
                if password_sent:
                    if _flash_error(drv):
                        raise stop("wrong_password", "GitHub rejected the username or password",
                                   "check the configured username and password commands; the helper does not retry")
                else:
                    login_sel = ("#login_field", "#password", LOGIN_SUBMIT)
                    self._require_github("fetch the username and password", login_sel)
                    user, pw = self.creds.username(), self.creds.password()
                    with self.guard.no_frames():
                        self._require_github("type the username and password", login_sel)
                        drv.fill("#login_field", user)
                        drv.fill("#password", pw)
                        self._require_github("submit the username and password", login_sel)
                        drv.click(LOGIN_SUBMIT)
                    password_sent = True
                    self._settle(PAGE_TIMEOUT, until=lambda: classify(drv) != "login" or _flash_error(drv))
                    continue
            elif kind in ("mobile", "webauthn", "two_factor"):
                if self.obs.authenticator_direct is None:
                    self.obs.authenticator_direct = False
                if kind == "mobile":
                    self.obs.push_indication = "yes"
                elif self.obs.push_indication == "unknown":
                    t = drv.text().lower()
                    if "github mobile" in t and ("notification" in t or "sent" in t):
                        self.obs.push_indication = "yes"
                    else:
                        self.obs.push_indication = "no"
                if self.obs.two_factor_options is None:
                    self.obs.two_factor_options = drv.option_texts()
                link = _first(drv, AUTHENTICATOR_LINKS)
                if link is None or not drv.visible(link):
                    for more in MORE_OPTIONS:
                        if drv.visible(more):
                            try:
                                drv.click(more)
                            except Exception:
                                pass
                            self._settle(5.0, until=lambda: _first(drv, AUTHENTICATOR_LINKS) is not None)
                            break
                    link = _first(drv, AUTHENTICATOR_LINKS)
                if link is None:
                    if kind == "webauthn" and not drv.has("a[href*='/sessions/two-factor']"):
                        raise stop("passkey_only", "only a passkey is offered for two-factor sign-in",
                                   "add an authenticator app to the account, or sign in another way")
                    raise stop("totp_unavailable", "the two-factor page offers no authenticator-app option",
                               "enable an authenticator app on the account")
                self.obs.authenticator_link_used = True
                followed = False
                if drv.visible(link):
                    try:
                        drv.click(link)
                        followed = True
                    except Exception:
                        followed = False
                if not followed:
                    href = drv.href(link) or ""
                    if href.startswith("/sessions/two-factor/app") or href.startswith("https://github.com/sessions/two-factor/app"):
                        target = href if href.startswith("https://") else "https://github.com" + href
                        drv.goto(target, timeout=min(15.0, max(1.0, self.total.left())))
                        followed = True
                if not followed:
                    raise stop("signin_page_changed", "the authenticator-app link could not be followed")
                self._settle(PAGE_TIMEOUT, until=lambda: classify(drv) not in ("mobile", "webauthn", "two_factor"))
                continue
            elif kind == "totp":
                if self.obs.authenticator_direct is None:
                    self.obs.authenticator_direct = True
                    if self.obs.push_indication == "unknown":
                        self.obs.push_indication = "no"
                if self.obs.totp_attempts >= 2:
                    if _flash_error(drv):
                        raise stop("totp_rejected", "GitHub rejected two authenticator codes",
                                   "check the configured one-time-code command and the clock")
                    raise stop("signin_timeout", "timed out on the authenticator-code page after two codes")
                if self.obs.totp_attempts == 1:
                    # The second code always comes from a fresh 30-second window.
                    self._wait_next_window()
                totp_fields = ("#app_totp", "input[autocomplete=one-time-code]", "input[name=app_otp]")
                self._settle(PAGE_TIMEOUT, until=lambda: _first(drv, totp_fields) is not None)
                field = _first(drv, totp_fields)
                if field is None:
                    raise stop("signin_page_changed", "the authenticator-code field did not appear")
                code_sel = (field, CODE_SUBMIT)
                self._require_github("fetch an authenticator code", code_sel)
                code = self.creds.totp()
                if last_code is not None and code == last_code:
                    self._wait_next_window()
                    self._require_github("fetch an authenticator code", code_sel)
                    code = self.creds.totp()
                last_code = code
                with self.guard.no_frames():
                    self._require_github("type the authenticator code", code_sel)
                    drv.fill(field, code)
                    self._require_github("submit the authenticator code", code_sel)
                    try:
                        drv.click(CODE_SUBMIT)
                    except Exception:
                        pass
                self.obs.totp_attempts += 1
                self._settle(PAGE_TIMEOUT, until=lambda: classify(drv) != "totp" or _flash_error(drv))
                continue
            elif kind == "device":
                if code_sent:
                    if _flash_error(drv):
                        raise stop("verification_code_rejected", "GitHub rejected the emailed verification code",
                                   "check the configured verification-code command")
                else:
                    self._require_github("fetch the emailed verification code", ("#otp", CODE_SUBMIT))
                    code = self.creds.code(self.start_time, min(MAIL_TIMEOUT, self.total.left()))
                    if code is None:
                        raise stop("device_verification_required",
                                   "GitHub asked for device verification and no verification-code command is configured",
                                   "configure auth.verification_code_command, or verify the device another way")
                    self._settle(PAGE_TIMEOUT, until=lambda: drv.has("#otp"))
                    if not drv.has("#otp"):
                        raise stop("signin_page_changed", "the verification-code field did not appear")
                    with self.guard.no_frames():
                        self._require_github("type the emailed verification code", ("#otp", CODE_SUBMIT))
                        drv.fill("#otp", code)
                        self._require_github("submit the emailed verification code", ("#otp", CODE_SUBMIT))
                        try:
                            drv.click(CODE_SUBMIT)
                        except Exception:
                            pass
                    code_sent = True
                    self.obs.code_attempts += 1
                    self._settle(PAGE_TIMEOUT, until=lambda: classify(drv) != "device" or _flash_error(drv))
                    continue
            if self.mono() - page_since > PAGE_TIMEOUT:
                if kind in ("unknown", "loading"):
                    raise stop("signin_page_changed", "the sign-in reached a page the helper does not recognise (%s)" % path,
                               "the GitHub sign-in pages may have changed; check the live view")
                raise stop("signin_timeout", "timed out waiting on the %s page" % kind)
            self._settle(SLICE, until=lambda: classify(drv) != kind)

    def _wait_next_window(self):
        now = self.now()
        wait = 30.0 - (now % 30.0) + 1.0
        self.guard.wait(min(wait, max(0.0, self.total.left())), deadline=self.total)
