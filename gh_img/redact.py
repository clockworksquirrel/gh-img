"""Secret wrapper, the Redactor, header allowlist and URL query scrubbing.

Every secret value lives in a ``Secret``. Its string forms are ``REDACTED``
and its raw value is reachable only through ``reveal()``. Creating a Secret
registers the value with the process-wide Redactor, so any text that passes
through ``REDACTOR.redact`` has it replaced before it is shown anywhere.

Residual risk, stated plainly: Python strings cannot be zeroed, so a value
stays in process memory until the interpreter frees it. gh-img disables core
dumps for itself and its children to keep that memory off disk.
"""

import json
import re
import threading
from urllib.parse import quote, quote_plus, urlsplit, urlunsplit

PLACEHOLDER = "REDACTED"

# Headers --debug-http may print. Everything else is dropped.
HEADER_ALLOWLIST = (
    "content-type", "content-length", "x-requested-with", "location",
    "retry-after", "x-ratelimit-remaining",
)

# Any key=value or "key": "value" whose key matches this is scrubbed.
SENSITIVE_KEY = r"(?:[A-Za-z0-9_.-]*(?:jwt|token|sig|signature|credential|password|secret|session|cookie)[A-Za-z0-9_.-]*|x-amz-[A-Za-z0-9_.-]*)"

_KV_PATTERNS = [
    # key=value in queries, forms and prose
    re.compile(r"(?i)(\b" + SENSITIVE_KEY + r"=)([^&\s\"';,]+)"),
    # "key": "value" in JSON-ish text
    re.compile(r"(?i)(\"" + SENSITIVE_KEY + r"\"\s*:\s*\")([^\"]*)(\")"),
    # key: value in header-ish lines
    re.compile(r"(?im)^(\s*(?:cookie|set-cookie|authorization)\s*:\s*)(.+)$"),
]
_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}")
_URL = re.compile(r"(?i)\b(https?://[^\s\"'<>]+)")


class Redactor(object):
    """Holds registered secret values and scrubs them from text."""

    def __init__(self):
        self._lock = threading.Lock()
        self._values = set()

    def register(self, value, any_length=False):
        """Remember a value so every later output can be cleaned of it.

        Accepted secrets (every Secret) register at any length. Other
        possibly-secret text, such as a failing command's raw output,
        registers only forms of 4 characters or more, so that stray short
        noise does not blank ordinary words in every message.
        """
        if not value:
            return
        if isinstance(value, bytes):
            try:
                value = value.decode("utf-8")
            except UnicodeDecodeError:
                value = value.decode("latin-1")
        value = str(value)
        forms = {value, value.strip()}
        for v in list(forms):
            if v:
                forms.add(quote(v, safe=""))
                forms.add(quote_plus(v, safe=""))
                # The JSON-escaped spelling, in case a value with quote or
                # backslash characters reaches already-encoded text.
                forms.add(json.dumps(v)[1:-1])
        with self._lock:
            for f in forms:
                if f and (any_length or len(f) >= 4):
                    self._values.add(f)

    def redact_values(self, text):
        """Exact replacement of registered values only; no pattern scrubbing.

        Used on body-like output fields, so a rendered body stays equal to
        the body that was posted unless it actually contains a secret.
        """
        if text is None:
            return text
        if isinstance(text, bytes):
            text = text.decode("utf-8", "replace")
        text = str(text)
        with self._lock:
            values = sorted(self._values, key=len, reverse=True)
        for v in values:
            if v in text:
                text = text.replace(v, PLACEHOLDER)
        return text

    def redact(self, text):
        if text is None:
            return text
        text = self.redact_values(text)
        text = _URL.sub(lambda m: scrub_url(m.group(1)), text)
        for pat in _KV_PATTERNS:
            if pat.groups == 3:
                text = pat.sub(lambda m: m.group(1) + "<redacted>" + m.group(3), text)
            else:
                text = pat.sub(lambda m: m.group(1) + "<redacted>", text)
        text = _JWT.sub("<redacted>", text)
        return text

    def clear(self):
        """Forget every registered value (used by tests only)."""
        with self._lock:
            self._values.clear()


REDACTOR = Redactor()


class Secret(object):
    """A secret value. str() and repr() never show it."""

    __slots__ = ("_value",)

    def __init__(self, value):
        if isinstance(value, Secret):
            value = value._value
        if isinstance(value, bytes):
            value = value.decode("utf-8")
        object.__setattr__(self, "_value", value)
        REDACTOR.register(value, any_length=True)

    def reveal(self):
        """Return the raw value. Called only at the named reveal sites."""
        return self._value

    def __str__(self):
        return PLACEHOLDER

    __repr__ = __str__

    def __format__(self, spec):
        return PLACEHOLDER

    def __bool__(self):
        return bool(self._value)

    def __len__(self):
        raise TypeError("the length of a secret is not exposed")

    def __eq__(self, other):
        if isinstance(other, Secret):
            return self._value == other._value
        return NotImplemented

    def __hash__(self):
        return hash(("Secret", id(self)))

    def __reduce__(self):
        raise TypeError("secrets cannot be pickled")

    def __setattr__(self, name, value):
        raise AttributeError("Secret is immutable")


def scrub_url(url):
    """Replace the query with ?<redacted> and drop any userinfo."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return "<unparseable url>"
    netloc = parts.netloc
    if "@" in netloc:
        netloc = "<redacted>@" + netloc.rsplit("@", 1)[1]
    out = urlunsplit((parts.scheme, netloc, parts.path, "", ""))
    if parts.query:
        out += "?<redacted>"
    elif "?" in url:
        out += "?"
    if parts.fragment:
        # Plain anchors such as #issuecomment-123 stay; key=value fragments can carry tokens.
        out += "#<redacted>" if ("=" in parts.fragment or "&" in parts.fragment) else "#" + parts.fragment
    return out


def allowed_headers(headers):
    """Filter (name, value) pairs to the debug allowlist, scrubbing URLs."""
    out = []
    for name, value in headers:
        low = name.lower()
        if low not in HEADER_ALLOWLIST:
            continue
        if low == "location":
            value = scrub_url(value)
        out.append((low, REDACTOR.redact(value)))
    return out


def filter_values(obj):
    """Apply redact_values to every string inside a JSON-like structure."""
    if isinstance(obj, str):
        return REDACTOR.redact_values(obj)
    if isinstance(obj, list):
        return [filter_values(x) for x in obj]
    if isinstance(obj, dict):
        return dict((k, filter_values(v)) for k, v in obj.items())
    return obj
