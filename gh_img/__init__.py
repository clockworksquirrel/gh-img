"""gh-img: upload images and videos to GitHub and post them.

Python API, six functions::

    gh_img.upload(paths, *, repo=None, options=None, dry_run=False) -> UploadResult
    gh_img.comment(repo, number, paths, *, body=None, caption=None, options=None, dry_run=False) -> PostResult
    gh_img.edit(repo, number, paths, *, kind='issue', section=None, caption=None, body=None,
                base_sha256=None, options=None, dry_run=False) -> EditResult
    gh_img.create_issue(repo, title, paths, *, body=None, caption=None, options=None, dry_run=False) -> PostResult
    gh_img.validate_file(path, *, assume_plan='free') -> FileInfo
    gh_img.auth_status(repo=None) -> SessionStatus

Importing this package needs only the standard library, installs no hooks
and has no side effects.
"""

__version__ = "0.1.0"

from .errors import (ConflictError, DependencyMissing, GhImgError, InternalError, PostFailed,
                     RouteUnavailable, SessionAccountMismatch, SessionExpired, SigninStopped,
                     StoreFailed, UploadFailed, ValidationError, WriteUnknown)
from .jsonout import EditResult, PostResult, SessionStatus, UploadResult
from .upload import UploadOptions
from .upload import upload as _upload, comment as _comment, edit as _edit, create_issue as _create
from .validate import FileInfo


def upload(paths, *, repo=None, options=None, dry_run=False):
    return _upload(paths, repo=repo, options=options, dry_run=dry_run)


def comment(repo, number, paths, *, body=None, caption=None, options=None, dry_run=False):
    return _comment(repo, number, paths, body=body, caption=caption, options=options, dry_run=dry_run)


def edit(repo, number, paths, *, kind="issue", section=None, caption=None, body=None, base_sha256=None,
         options=None, dry_run=False):
    return _edit(repo, number, paths, kind=kind, section=section, caption=caption, body=body,
                   base_sha256=base_sha256, options=options, dry_run=dry_run)


def create_issue(repo, title, paths, *, body=None, caption=None, options=None, dry_run=False):
    return _create(repo, title, paths, body=body, caption=caption, options=options, dry_run=dry_run)


def validate_file(path, *, assume_plan="free"):
    from .validate import validate_file as _v
    return _v(path, assume_plan=assume_plan)


def auth_status(repo=None):
    from .auth import status as _status
    from .upload import _runtime
    return _status(_runtime(), repo)


__all__ = [
    "upload", "comment", "edit", "create_issue", "validate_file", "auth_status", "UploadOptions",
    "FileInfo", "UploadResult", "PostResult", "EditResult", "SessionStatus", "GhImgError",
    "ValidationError", "SessionExpired", "SessionAccountMismatch", "RouteUnavailable", "DependencyMissing",
    "ConflictError", "UploadFailed", "PostFailed", "WriteUnknown", "StoreFailed", "SigninStopped",
    "InternalError", "__version__",
]
