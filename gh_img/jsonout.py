"""Result objects and the JSON envelope.

The envelope always has the same 14 top-level fields, on success and on
failure. ``post`` always has 6 fields and every ``files`` entry has 8.
"""

import json

from .redact import REDACTOR, filter_values

ENVELOPE_FIELDS = (
    "ok", "command", "dry_run", "route", "repo", "number", "files", "post",
    "diff", "removed", "inserted", "intended_body", "base_sha256", "error",
)
POST_FIELDS = ("kind", "number", "url", "changed_bytes", "write", "updated_at")
FILE_FIELDS = ("file", "size", "kind", "content_type", "sha256", "route", "url", "markdown")
ERROR_FIELDS = ("code", "message", "next", "file")


class FileResult(object):
    """One file: what was validated and, after upload, where it went."""

    __slots__ = FILE_FIELDS + ("alt", "placeholder", "info")

    def __init__(self, file, size, kind, content_type, sha256, route=None, url=None,
                 markdown=None, alt=None, placeholder=None, info=None):
        self.file = file
        self.size = size
        self.kind = kind
        self.content_type = content_type
        self.sha256 = sha256
        self.route = route
        self.url = url
        self.markdown = markdown
        self.alt = alt
        self.placeholder = placeholder
        self.info = info

    def to_dict(self):
        return dict((f, getattr(self, f)) for f in FILE_FIELDS)


def empty_post():
    return dict((f, None) for f in POST_FIELDS)


class Result(object):
    """Everything a command learned. Becomes the envelope."""

    def __init__(self, command, dry_run=False, route=None, repo=None, number=None):
        self.command = command
        self.dry_run = bool(dry_run)
        self.route = route
        self.repo = repo
        self.number = number
        self.files = []  # list of FileResult
        self.post = empty_post()
        self.diff = None
        self.removed = None
        self.inserted = None
        self.intended_body = None
        self.base_sha256 = None
        self.error = None
        # Extra non-envelope details for plain output and the Python API.
        self.summary = None
        self.lines = []
        self.notes = []
        self.login = None
        self.state = None
        self.title = None
        self.posting = False  # set just before the one post write is sent

    @property
    def ok(self):
        return self.error is None

    @property
    def urls(self):
        return [f.url for f in self.files if f.url]

    def set_error(self, err):
        self.error = {
            "code": err.code,
            "message": REDACTOR.redact(err.message),
            "next": REDACTOR.redact(err.next) if err.next else err.next,
            "file": err.file,
        }

    def envelope(self):
        env = {
            "ok": self.ok,
            "command": self.command,
            "dry_run": self.dry_run,
            "route": self.route,
            "repo": self.repo,
            "number": self.number,
            "files": [f.to_dict() for f in self.files],
            "post": dict((k, self.post.get(k)) for k in POST_FIELDS),
            "diff": self.diff,
            "removed": self.removed,
            "inserted": self.inserted,
            "intended_body": self.intended_body,
            "base_sha256": self.base_sha256,
            "error": self.error,
        }
        # Every string field is cleaned of registered secret values before
        # JSON encoding (so escaped spellings cannot slip past). Body fields
        # get exact-value replacement only, never pattern scrubbing.
        return filter_values(env)


class UploadResult(Result):
    pass


class PostResult(Result):
    pass


class EditResult(Result):
    pass


class SessionStatus(Result):
    pass


def dumps(envelope):
    """One line of JSON, keys in the fixed order."""
    ordered = dict((k, envelope[k]) for k in ENVELOPE_FIELDS)
    return json.dumps(ordered, ensure_ascii=False, separators=(",", ":"))


def error_envelope(command, err, dry_run=False):
    r = Result(command, dry_run=dry_run)
    r.set_error(err)
    return r.envelope()
