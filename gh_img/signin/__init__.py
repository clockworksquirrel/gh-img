"""Optional Playwright sign-in helper.

Nothing here imports Playwright at module import time. The helper runs only
as the child process of ``gh-img auth refresh`` under the configured
interpreter (see ``child.py``). ``seed_context`` is also used by tests that
need a signed-in off-the-record browser context.
"""

SESSION_COOKIES = ("user_session", "__Host-user_session_same_site")


def seed_context(context, secret):
    """Reveal site: add the session cookies to an off-the-record context.

    The cookies are host-only for https://github.com and live only in the
    context's memory.
    """
    value = secret.reveal()
    context.add_cookies([
        {"name": "user_session", "value": value, "url": "https://github.com",
         "secure": True, "httpOnly": True, "sameSite": "Lax"},
        {"name": "__Host-user_session_same_site", "value": value, "url": "https://github.com",
         "secure": True, "httpOnly": True, "sameSite": "Strict"},
    ])
