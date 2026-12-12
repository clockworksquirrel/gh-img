"""Exception hierarchy, the stable code table and exit codes.

Every refusal gh-img makes is a GhImgError subclass carrying a stable
``code`` string, a plain ``message``, a ``next`` line telling the operator
what to do, and optionally the file it concerns and the URLs of uploads
that already completed.
"""

from typing import Dict, List, Optional, Tuple


class GhImgError(Exception):
    """Base class. Subclasses fix the set of codes they may carry."""

    codes = ()  # type: Tuple[str, ...]

    def __init__(self, code, message, next=None, file=None, urls=None):
        if code not in self.codes:
            raise ValueError("code %r does not belong to %s" % (code, type(self).__name__))
        # Error text is cleaned of every registered secret when it is made and
        # again when it is rendered (a value may be registered in between).
        from .redact import REDACTOR
        message = REDACTOR.redact(message)
        next = REDACTOR.redact(next) if next else next
        Exception.__init__(self, message)
        self.code = code
        self.message = message
        self.next = next
        self.file = file
        self.urls = list(urls or [])  # type: List[str]
        # The partial result (files uploaded so far, intended body and so on)
        # is attached by the command that raised, so a failure envelope can
        # report what already happened.
        self.result = None

    @property
    def exit_code(self):
        return exit_for(self.code)

    def __str__(self):
        return self.message


class ValidationError(GhImgError):
    codes = (
        "usage", "missing_repo", "missing_file", "unsupported_type",
        "extension_mismatch", "too_large", "compress_failed", "mention_refused",
        "mixed_line_endings", "section_not_found", "section_ambiguous",
        "section_unsafe", "kind_mismatch", "assets_repo_missing",
        "public_assets_not_allowed", "public_confirmation_missing",
        "assets_repo_unusable",
    )


class ConflictError(GhImgError):
    codes = ("base_changed",)


class SessionExpired(GhImgError):
    codes = ("session_expired", "repo_not_visible")


class SessionAccountMismatch(GhImgError):
    codes = ("session_account_mismatch",)


class RouteUnavailable(GhImgError):
    codes = ("secret_source_missing", "secret_source_failed", "prompt_needs_tty",
             "refresh_not_configured")


class DependencyMissing(GhImgError):
    codes = ("dependency_missing",)


class UploadFailed(GhImgError):
    # lookup_failed intentionally stays here: a failed lookup means nothing
    # was posted, like an upload failure, and its urls list is empty.
    codes = ("upload_failed", "unsafe_server_url", "lookup_failed", "web_flow_changed")


class PostFailed(GhImgError):
    codes = ("post_not_landed",)

    def __init__(self, code, message, next=None, file=None, urls=None, write="not_landed"):
        GhImgError.__init__(self, code, message, next=next, file=file, urls=urls)
        self.write = write


class WriteUnknown(GhImgError):
    codes = ("write_unknown",)


class StoreFailed(GhImgError):
    codes = ("store_failed",)


class SigninStopped(GhImgError):
    codes = ("browser_unreachable", "wrong_password", "totp_unavailable",
             "totp_rejected", "verification_code_rejected",
             "device_verification_required", "captcha_required", "passkey_only",
             "signin_page_changed", "signin_timeout")


class InternalError(GhImgError):
    codes = ("internal",)


ERROR_CLASSES = (
    ValidationError, ConflictError, SessionExpired, SessionAccountMismatch,
    RouteUnavailable, DependencyMissing, UploadFailed, PostFailed, WriteUnknown,
    StoreFailed, SigninStopped, InternalError,
)

_CLASS_EXIT = {
    ValidationError: 2,
    ConflictError: 5,
    SessionExpired: 3,
    SessionAccountMismatch: 3,
    RouteUnavailable: 3,
    DependencyMissing: 7,
    UploadFailed: 4,
    PostFailed: 6,
    WriteUnknown: 8,
    StoreFailed: 3,
    SigninStopped: 3,
    InternalError: 1,
}

# browser_unreachable is the one SigninStopped code with its own exit.
_EXIT_OVERRIDES = {"browser_unreachable": 7}

CODE_TABLE = {}  # type: Dict[str, Tuple[type, int]]
for _cls in ERROR_CLASSES:
    for _code in _cls.codes:
        CODE_TABLE[_code] = (_cls, _EXIT_OVERRIDES.get(_code, _CLASS_EXIT[_cls]))
del _cls, _code


def exit_for(code):
    return CODE_TABLE[code][1]


def class_for(code):
    return CODE_TABLE[code][0]


def make(code, message, next=None, file=None, urls=None):
    """Build the right exception class for a code."""
    cls = class_for(code)
    return cls(code, message, next=next, file=file, urls=urls)


EXIT_MEANINGS = {
    0: "success, including a clean dry run and a write read back as landed",
    1: "internal error, or the byte-exactness assertion refused",
    2: "usage or validation problem; nothing was sent",
    3: "auth or session problem",
    4: "upload or lookup failed; nothing was posted",
    5: "the body changed or --base-sha256 did not match; nothing was written",
    6: "the write failed and the readback says it did not land",
    7: "an optional dependency is missing or the configured browser does not answer",
    8: "the write outcome is unknown; check the issue before retrying",
}
