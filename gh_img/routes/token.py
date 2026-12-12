"""Token route: one gh api POST to uploads.github.com per file.

gh attaches its own token; gh-img never holds it. The file goes as
``--input <absolute path>`` so gh sends Content-Length. Status and headers
come from gh's --include output.
"""

import email.utils
import hashlib
import os
import time

from ..errors import UploadFailed
from .web import valid_href


class TokenRefused(Exception):
    """401, 404 or a 403 that is not rate limiting: eligible for fallback."""

    def __init__(self, status):
        Exception.__init__(self, "token route refused with HTTP %d" % status)
        self.status = status


def is_rate_limited(resp):
    if resp.status == 429:
        return True
    if resp.status != 403:
        return False
    if resp.header("retry-after") is not None:
        return True
    if (resp.header("x-ratelimit-remaining") or "").strip() == "0":
        return True
    data = resp.json()
    msg = data.get("message", "") if isinstance(data, dict) else ""
    return "rate limit" in str(msg).lower()


def rate_delay(resp, default=5.0):
    ra = resp.header("retry-after")
    if ra is not None:
        ra = ra.strip()
        if ra.isdigit():
            return float(ra)
        try:
            when = email.utils.parsedate_to_datetime(ra)
            date = email.utils.parsedate_to_datetime(resp.header("date") or "")
            return max(0.0, (when - date).total_seconds())
        except (TypeError, ValueError, IndexError):
            return default
    reset = resp.header("x-ratelimit-reset")
    if reset and reset.strip().isdigit():
        try:
            now = email.utils.parsedate_to_datetime(resp.header("date") or "").timestamp()
        except (TypeError, ValueError, IndexError):
            now = time.time()
        return max(0.0, float(reset) - now)
    return default


def _unchanged(path, expect):
    """True when the file still has the validated size and SHA-256."""
    size, digest = expect
    try:
        if os.path.getsize(path) != size:
            return False
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest() == digest
    except OSError:
        return False


def upload(runner, path, name, content_type, repository_id, budget, sleep=time.sleep, monotonic=time.monotonic,
           expect=None):
    """Upload one file. Returns the attachment URL.

    expect=(size, sha256): the file is re-checked just before each gh call,
    like the web route does, so a file swapped after validation is refused.
    """
    start = monotonic()
    for attempt in (1, 2):
        remaining = budget - (monotonic() - start)
        if remaining <= 0:
            raise UploadFailed("upload_failed", "the token-route upload of %s ran out of its time budget" % name,
                               next="try again later", file=path)
        if expect is not None and not _unchanged(path, expect):
            raise UploadFailed("upload_failed", "%s changed after it was checked; nothing was uploaded" % name,
                               next="run the command again", file=path)
        resp = runner.token_upload(path, name, content_type, repository_id, timeout=remaining)
        if resp.status is None:
            why = "timed out" if resp.timed_out else "got no response from gh"
            raise UploadFailed("upload_failed", "the token-route upload of %s %s" % (name, why),
                               next="check the network and gh auth status, then try again", file=path)
        if resp.status == 201:
            data = resp.json()
            url = data.get("url") if isinstance(data, dict) else None
            if not isinstance(url, str) or not valid_href(url):
                raise UploadFailed("unsafe_server_url","the upload response for %s carried an unexpected URL" % name,
                         next="nothing was posted; report this, the endpoint may have changed", file=path)
            return url
        if is_rate_limited(resp):
            delay = rate_delay(resp)
            remaining = budget - (monotonic() - start)
            if attempt == 2 or delay >= remaining:
                raise UploadFailed("upload_failed", "rate limited while uploading %s (retry after %d s)" % (name, int(delay)),
                                   next="wait and try again", file=path)
            sleep(delay)
            continue
        if resp.status in (401, 404) or resp.status == 403:
            raise TokenRefused(resp.status)
        raise UploadFailed("upload_failed", "the token-route upload of %s failed with HTTP %d" % (name, resp.status),
                           next="nothing was posted; try again later", file=path)
    raise UploadFailed("upload_failed", "the token-route upload of %s failed" % name, next="try again later", file=path)
