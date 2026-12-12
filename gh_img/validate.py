"""File checks: content sniffing, extensions, size limits, alt text, compress.

The type comes from the file's bytes, never from its name. Limits are
decimal bytes. The tool never reads the account's plan: the 100,000,000
byte video limit applies only when the operator says --assume-plan paid.
"""

import hashlib
import json
import os
import re
import shutil
import tempfile

from . import transport
from .errors import DependencyMissing, ValidationError

IMAGE_LIMIT = 10000000
VIDEO_LIMIT_FREE = 10000000
VIDEO_LIMIT_PAID = 100000000
PLANS = ("free", "paid")

MP4_BRANDS = {b"isom", b"iso2", b"iso4", b"iso5", b"iso6", b"mp41", b"mp42", b"mp71",
              b"dash", b"avc1", b"M4V "}
MOV_BRANDS = {b"qt  "}

EXTENSIONS = {
    "image/png": (".png",),
    "image/jpeg": (".jpg", ".jpeg", ".jpe"),
    "image/gif": (".gif",),
    "image/webp": (".webp",),
    "video/mp4": (".mp4", ".m4v"),
    "video/quicktime": (".mov", ".qt"),
    "video/webm": (".webm",),
}
NAMES = {
    "image/png": "PNG", "image/jpeg": "JPEG", "image/gif": "GIF", "image/webp": "WebP",
    "video/mp4": "MP4", "video/quicktime": "MOV", "video/webm": "WebM",
}
FFMPEG_TIMEOUT = 300.0
FFPROBE_TIMEOUT = 30.0


class FileInfo(object):
    __slots__ = ("file", "size", "kind", "content_type", "sha256", "route", "path", "needs_compress")

    def __init__(self, file, size, kind, content_type, sha256, route=None, path=None):
        self.file = file
        self.size = size
        self.kind = kind
        self.content_type = content_type
        self.sha256 = sha256
        self.route = route
        self.path = path or os.path.abspath(file)
        self.needs_compress = False

    def __repr__(self):
        return "FileInfo(file=%r, size=%r, kind=%r, content_type=%r, sha256=%r, route=%r)" % (
            self.file, self.size, self.kind, self.content_type, self.sha256, self.route)


def sniff(head):
    """Return the MIME type for the first bytes, 'svg' for SVG, or None."""
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if head.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if head.startswith(b"GIF87a") or head.startswith(b"GIF89a"):
        return "image/gif"
    if len(head) >= 12 and head[0:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image/webp"
    if head.startswith(b"\x1a\x45\xdf\xa3") and b"webm" in head[:64]:
        return "video/webm"
    if len(head) >= 12 and head[4:8] == b"ftyp":
        brand = head[8:12]
        if brand in MP4_BRANDS:
            return "video/mp4"
        if brand in MOV_BRANDS:
            return "video/quicktime"
        return None
    stripped = head.lstrip(b"\xef\xbb\xbf \t\r\n").lower()
    if stripped.startswith(b"<svg") or (stripped.startswith(b"<?xml") and b"<svg" in head.lower()):
        return "svg"
    return None


def limit_for(kind, assume_plan="free"):
    if kind == "video" and assume_plan == "paid":
        return VIDEO_LIMIT_PAID
    return IMAGE_LIMIT if kind == "image" else VIDEO_LIMIT_FREE


def mb(n):
    return "%.1f MB" % (n / 1000000.0)


def too_large_message(name, size, kind, assume_plan, compress):
    limit = limit_for(kind, assume_plan)
    if kind == "image":
        msg = "%s is %s; the limit for images and GIFs is %s." % (name, mb(size), mb(limit))
        if compress:
            msg += " --compress is video-only and cannot shrink an image."
        nxt = "use a smaller image"
        return msg, nxt
    msg = "%s is %s; the limit is %s." % (name, mb(size), mb(limit))
    if assume_plan != "paid":
        msg += " The %s limit applies unless --assume-plan paid is given." % mb(limit)
    msg += " Use --compress to make a smaller copy."
    return msg, "add --compress, or upload a smaller file"


def validate_file(path, *, assume_plan="free"):
    """Public API: check one file and return its FileInfo."""
    return check_file(path, assume_plan=assume_plan)


def check_file(path, assume_plan="free", compress=False):
    """Check one file. Raises ValidationError; returns FileInfo.

    With compress, a video over the limit is not refused here; the caller
    compresses it against the target size before any upload.
    """
    if assume_plan not in PLANS:
        raise ValidationError("usage", "assume_plan must be 'free' or 'paid'", next="use --assume-plan free or paid")
    name = os.path.basename(path)
    if not os.path.isfile(path):
        raise ValidationError("missing_file", "%s does not exist or is not a file" % path,
                              next="check the file path", file=path)
    try:
        with open(path, "rb") as fh:
            head = fh.read(64)
    except OSError:
        raise ValidationError("missing_file", "%s cannot be read" % path, next="check the file permissions", file=path)
    ext = os.path.splitext(name)[1].lower()
    mime = sniff(head)
    if mime == "svg" or ext == ".svg":
        raise ValidationError("unsupported_type", "%s is SVG, which gh-img refuses" % name,
                              next="convert it to PNG first", file=path)
    if mime is None:
        raise ValidationError("unsupported_type",
                              "%s is not a PNG, JPEG, GIF, WebP, MP4, MOV or WebM file" % name,
                              next="use one of the supported image or video types", file=path)
    if ext not in EXTENSIONS[mime]:
        stem = os.path.splitext(name)[0] or name
        raise ValidationError("extension_mismatch",
                              "%s is really a %s; rename it to %s%s" % (name, NAMES[mime], stem, EXTENSIONS[mime][0]),
                              next="rename the file so its extension matches its content", file=path)
    kind = "video" if mime.startswith("video/") else "image"
    size = os.path.getsize(path)
    limit = limit_for(kind, assume_plan)
    needs = False
    if size > limit:
        if kind == "video" and compress:
            needs = True
        else:
            msg, nxt = too_large_message(name, size, kind, assume_plan, compress)
            raise ValidationError("too_large", msg, next=nxt, file=path)
    elif compress and kind == "image":
        raise ValidationError("too_large", "%s is an image; --compress is video-only" % name,
                              next="drop --compress for images", file=path)
    info = FileInfo(path, size, kind, mime, sha256_file(path))
    info.needs_compress = needs
    return info


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


_ALT_DROP = re.compile(r"[\[\]<>\\\x00-\x1f\x7f-\x9f]")


def alt_text(path):
    stem = os.path.splitext(os.path.basename(path))[0]
    alt = _ALT_DROP.sub("", stem).strip()
    return alt or "attachment"


def assign_alts(paths):
    """Alt text per path; duplicates get -2, -3 in command order."""
    seen = {}
    out = []
    for p in paths:
        base = alt_text(p)
        n = seen.get(base, 0) + 1
        seen[base] = n
        out.append(base if n == 1 else "%s-%d" % (base, n))
    return out


def parse_size(text):
    m = re.match(r"^\s*(\d+(?:\.\d+)?)\s*([kKmMgG]?)[bB]?\s*$", str(text))
    if not m:
        raise ValidationError("usage", "--target-size must be a size like 9500000, 9.5M or 9500k",
                              next="give --target-size a positive size")
    mult = {"": 1, "k": 1000, "m": 1000000, "g": 1000000000}[m.group(2).lower()]
    value = int(float(m.group(1)) * mult)
    if value <= 0:
        raise ValidationError("usage", "--target-size must be positive", next="give --target-size a positive size")
    return value


def check_target(target, kind, assume_plan):
    limit = limit_for(kind, assume_plan)
    if target is None:
        return int(limit * 0.95)
    if target <= 0 or target > limit:
        raise ValidationError("usage", "--target-size %d is not between 1 and the %d byte limit in force" % (target, limit),
                              next="choose a --target-size at or below the limit")
    return target


# ------------------------------------------------------------- compress

def find_tool(name):
    found = shutil.which(name)
    if not found:
        return None
    return os.path.abspath(found)


def _need_ffmpeg():
    ffmpeg, ffprobe = find_tool("ffmpeg"), find_tool("ffprobe")
    if not ffmpeg or not ffprobe:
        raise DependencyMissing("dependency_missing",
                                "--compress needs ffmpeg; install it with brew install ffmpeg, or upload a smaller file",
                                next="install ffmpeg, or upload a smaller file")
    return ffmpeg, ffprobe


def probe(ffprobe, path):
    res = transport.child([ffprobe, "-v", "error", "-print_format", "json", "-show_format",
                           "-show_streams", os.path.abspath(path)], timeout=FFPROBE_TIMEOUT)
    if res.returncode != 0 or res.timed_out:
        raise ValidationError("compress_failed", "ffprobe could not read %s" % os.path.basename(path),
                              next="check that the file is a valid video", file=path)
    try:
        data = json.loads(res.stdout.decode("utf-8"))
        duration = float(data.get("format", {}).get("duration") or 0)
    except (ValueError, TypeError):
        raise ValidationError("compress_failed", "ffprobe output was not understood", next="check the video", file=path)
    streams = data.get("streams") or []
    has_audio = any(s.get("codec_type") == "audio" for s in streams)
    return duration, has_audio


def _encode_args(ffmpeg, src, dst, video_kbps, has_audio):
    vf = ("scale='min(1920,iw)':'min(1080,ih)':force_original_aspect_ratio=decrease,"
          "scale=trunc(iw/2)*2:trunc(ih/2)*2")
    args = [ffmpeg, "-nostdin", "-hide_banner", "-loglevel", "error", "-y",
            "-i", os.path.abspath(src), "-map", "0:v:0",
            "-c:v", "libx264", "-profile:v", "high", "-pix_fmt", "yuv420p", "-vf", vf,
            "-b:v", "%dk" % video_kbps, "-maxrate", "%dk" % int(video_kbps * 1.2),
            "-bufsize", "%dk" % int(video_kbps * 2)]
    if has_audio:
        args += ["-map", "0:a:0", "-c:a", "aac", "-b:a", "128k"]
    else:
        args += ["-an"]
    args += ["-movflags", "+faststart", "-f", "mp4", dst]
    return args


def final_name(src):
    d = os.path.dirname(os.path.abspath(src))
    stem = os.path.splitext(os.path.basename(src))[0]
    yield os.path.join(d, stem + ".gh-img.mp4")
    i = 1
    while True:
        yield os.path.join(d, "%s.gh-img-%d.mp4" % (stem, i))
        i += 1


def publish_no_replace(temp, src):
    """Give the finished temp file its final name without ever replacing a file.

    A hard link is atomic and fails if the name exists, so the final name
    never shows a half-written file. Where the folder cannot hard-link, the
    copy is refused rather than published by a non-atomic copy; the caller
    removes the temp file either way.
    """
    for candidate in final_name(src):
        try:
            os.link(temp, candidate)
            return candidate
        except FileExistsError:
            continue
        except OSError as e:
            raise ValidationError("compress_failed",
                                  "the folder holding %s cannot publish the compressed copy atomically (%s); "
                                  "the copy was not kept" % (os.path.basename(src), type(e).__name__),
                                  next="move the video to a folder on a local disk, or compress it yourself",
                                  file=src)


class CompressOutcome(object):
    def __init__(self, path, size, sha256, sizes, final):
        self.path = path
        self.size = size
        self.sha256 = sha256
        self.sizes = sizes
        self.final = final


def compress(info, target, dry_run=False, notes=None):
    """Encode info.path to an H.264/AAC MP4 under target bytes.

    Returns a CompressOutcome. On a dry run the encode still runs so the
    real size is known, then the temp file is deleted and no final file is
    created.
    """
    ffmpeg, ffprobe = _need_ffmpeg()
    src = info.path
    duration, has_audio = probe(ffprobe, src)
    if duration <= 0:
        raise ValidationError("compress_failed", "could not read the duration of %s" % os.path.basename(src),
                              next="check that the file is a valid video", file=src)
    d = os.path.dirname(os.path.abspath(src))
    stem = os.path.splitext(os.path.basename(src))[0]
    audio_kbps = 128 if has_audio else 0
    total_kbps = target * 8.0 / 1000.0 / duration
    video_kbps = max(100, int(total_kbps * 0.90) - audio_kbps)
    sizes = []
    temps = []
    try:
        for attempt in (1, 2):
            fd, temp = tempfile.mkstemp(prefix="." + stem + ".gh-img-", suffix=".mp4", dir=d)
            os.close(fd)
            temps.append(temp)
            res = transport.child(_encode_args(ffmpeg, src, temp, video_kbps, has_audio), timeout=FFMPEG_TIMEOUT)
            if res.returncode != 0 or res.timed_out:
                raise ValidationError("compress_failed", "ffmpeg failed to encode %s%s" % (
                    os.path.basename(src), " (timed out)" if res.timed_out else ""),
                    next="check the video, or compress it yourself", file=src)
            size = os.path.getsize(temp)
            sizes.append(size)
            with open(temp, "rb") as fh:
                head = fh.read(64)
            if sniff(head) != "video/mp4":
                raise ValidationError("compress_failed", "ffmpeg output is not an MP4", next="check ffmpeg", file=src)
            if size <= target:
                digest = sha256_file(temp)
                if dry_run:
                    return CompressOutcome(None, size, digest, sizes, None)
                final = publish_no_replace(temp, src)
                return CompressOutcome(final, size, digest, sizes, final)
            video_kbps = max(80, int(video_kbps * 0.7))
        raise ValidationError("compress_failed",
                              "%s is still too large after two passes: %s, then %s; the target was %s" % (
                                  os.path.basename(src), mb(sizes[0]), mb(sizes[-1]), mb(target)),
                              next="use a shorter clip or a lower resolution", file=src)
    finally:
        for t in temps:
            try:
                os.unlink(t)
            except OSError:
                pass
