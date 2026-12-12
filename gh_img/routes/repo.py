"""Repo-commit route: opt-in only, never chosen automatically.

Files committed this way become PUBLIC in the assets repository. Three
gates, each with its own code, guard it: an assets repo must be named,
config must say ``allow_public_assets: true``, and off a terminal the
caller must pass ``--yes-public`` (on a terminal it asks).
"""

import base64
import datetime
import hashlib
import os
import re
import sys

from ..errors import PostFailed, UploadFailed, ValidationError, WriteUnknown
from ..config import valid_repo
from ..gh import enc


def _ask_on_stderr(prompt):
    """Ask on stderr and read stdin, so stdout stays for results and JSON."""
    sys.stderr.write(prompt)
    sys.stderr.flush()
    return sys.stdin.readline()


def check_gates(assets_repo, allow_public, yes_public, dry_run, ask=None, notice=None):
    if not assets_repo:
        raise ValidationError("assets_repo_missing", "--route repo needs an assets repository",
                              next="pass --assets-repo owner/name or set assets_repo in the config")
    if not valid_repo(assets_repo):
        raise ValidationError("usage", "the assets repository must look like owner/name, got %r" % (assets_repo,),
                              next="pass --assets-repo owner/name")
    if not allow_public:
        raise ValidationError("public_assets_not_allowed",
                              "--route repo makes files public, and the config does not allow that",
                              next="set allow_public_assets to true in the config if you accept public files")
    tty = sys.stdin.isatty() and sys.stderr.isatty()
    if yes_public:
        return True
    if not tty:
        raise ValidationError("public_confirmation_missing",
                              "--route repo off a terminal needs --yes-public to confirm the files become public",
                              next="add --yes-public")
    if dry_run:
        if notice is not None:
            notice("note: a real run would ask you to confirm that the files become public")
        return True
    answer = (ask or _ask_on_stderr)("Files uploaded with --route repo become public in %s. Type yes to continue: " % assets_repo)
    if answer.strip().lower() != "yes":
        raise ValidationError("public_confirmation_missing", "public upload not confirmed", next="type yes, or pass --yes-public")
    return True


def check_assets_repo(runner, assets_repo):
    owner, name = assets_repo.split("/", 1)
    data = runner.repo(owner, name)
    perms = data.get("permissions") or {}
    if data.get("private") or data.get("visibility") not in (None, "public") or not perms.get("push"):
        raise ValidationError("assets_repo_unusable",
                              "%s must be public and pushable for --route repo" % assets_repo,
                              next="use a public repository you can push to")
    return data


def safe_name(filename):
    stem, ext = os.path.splitext(os.path.basename(filename))
    stem = re.sub(r"[^A-Za-z0-9._-]+", "-", stem).strip("-.") or "file"
    ext = re.sub(r"[^A-Za-z0-9.]+", "", ext.lower())
    return (stem[:80] + ext)[:100]


def asset_path(sha256, filename, when):
    return "%04d/%02d/%s-%s" % (when.year, when.month, sha256[:12], safe_name(filename))


def pinned_url(assets_repo, commit, path):
    return "https://github.com/%s/raw/%s/%s" % (assets_repo, commit, path)


def _commit_for(runner, owner, name, path):
    r = runner.path_commit(owner, name, path)
    data = r.json() if r.ok else None
    if isinstance(data, list) and data and isinstance(data[0], dict) and data[0].get("sha"):
        return data[0]["sha"]
    return None


def _existing(runner, owner, name, path, sha256):
    """'absent', ('same', commit), or raises/returns 'differs'/'uncertain'."""
    r = runner.get_contents(owner, name, path)
    if r.status == 404:
        return "absent", None
    if not r.ok:
        return "uncertain", None
    raw = runner.get_raw(owner, name, path)
    if not raw.ok:
        return "uncertain", None
    if hashlib.sha256(raw.body).hexdigest() != sha256:
        return "differs", None
    commit = _commit_for(runner, owner, name, path)
    if not commit:
        return "uncertain", None
    return "same", commit


def upload(runner, path, name, sha256, assets_repo, when, notice):
    """Commit one file to the public assets repository.

    notice(line) is called as things happen: the PUBLIC warning goes out
    immediately before the first new public write, so a failing PUT cannot
    swallow it.
    """
    owner, repo = assets_repo.split("/", 1)
    rel = asset_path(sha256, name, when)
    state, commit = _existing(runner, owner, repo, rel, sha256)
    if state == "same":
        notice("note: %s already exists in %s with identical bytes; reusing it without a new commit" % (rel, assets_repo))
        return pinned_url(assets_repo, commit, rel)
    if state in ("differs", "uncertain"):
        raise UploadFailed("upload_failed",
                           "%s in %s %s; refusing to overwrite" % (
                               rel, assets_repo, "holds different content" if state == "differs" else "could not be checked"),
                           next="nothing was written; check the assets repository", file=path)
    notice("note: writing %s to the PUBLIC repository %s" % (rel, assets_repo))
    with open(path, "rb") as fh:
        content = base64.b64encode(fh.read()).decode("ascii")
    payload = {"message": "Add %s via gh-img" % safe_name(name), "content": content}
    resp = runner.put_contents(owner, repo, rel, payload)
    if resp.status in (200, 201):
        data = resp.json() or {}
        sha = ((data.get("commit") or {}).get("sha")) if isinstance(data, dict) else None
        if sha:
            return pinned_url(assets_repo, sha, rel)
    clean = resp.status is not None and 400 <= resp.status < 500 and resp.status != 408 and not resp.timed_out
    if clean:
        raise PostFailed("post_not_landed", "the assets repository refused the commit of %s (HTTP %d)" % (rel, resp.status),
                         next="nothing was committed; check the assets repository", file=path)
    # Uncertain: read back path, content and commit.
    state, commit = _existing(runner, owner, repo, rel, sha256)
    if state == "same":
        notice("note: the commit of %s timed out but the readback shows it landed" % rel)
        return pinned_url(assets_repo, commit, rel)
    if state == "absent":
        raise PostFailed("post_not_landed", "the commit of %s did not land" % rel,
                         next="nothing was committed; try again", file=path)
    raise WriteUnknown("write_unknown", "the commit of %s may or may not have landed" % rel,
                       next="check the issue before retrying, and check the assets repository", file=path)


def utc_now(clock=None):
    if clock is not None and clock.first_date is not None:
        return clock.first_date.astimezone(datetime.timezone.utc)
    return datetime.datetime.now(datetime.timezone.utc)
