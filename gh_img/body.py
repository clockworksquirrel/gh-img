"""Body parsing, section replacement, block layout, diff and readback rules.

The body is one string split on LF only (never ``splitlines()``, which also
splits on CR, \\v and U+2028). Untouched text is never normalized:
the new body is the old prefix, the new region and the old suffix, and a
byte-exactness assertion checks that before anything is sent.
"""

import difflib
import hashlib
import re

from .errors import InternalError, ValidationError

HEADING_RE = re.compile(r"^ {0,3}(#{1,6})(?:[ \t]+(.*?))?(?:[ \t]+#+)?[ \t]*$")
SETEXT_RE = re.compile(r"^ {0,3}(=+|-+)[ \t]*$")
FENCE_OPEN_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
COMMENT_OPEN_RE = re.compile(r"^ {0,3}<!--")
RAW_OPENER_RE = re.compile(r"^ {0,3}<(?:pre|script|style|textarea)", re.IGNORECASE)
ORDERED_RE = re.compile(r"^(\d+)([.)])([ \t])")
PLACEHOLDER_FMT = "<gh-img-upload-%d>"

UNSAFE_MSG = "the section contains a line that may be a heading; refusing to guess"


def sha256_text(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class Line(object):
    __slots__ = ("start", "text", "has_lf", "cmp", "code")

    def __init__(self, start, text, has_lf):
        self.start = start
        self.text = text
        self.has_lf = has_lf
        self.cmp = text[:-1] if text.endswith("\r") else text
        self.code = False

    @property
    def end(self):
        """Offset just after this line, including its LF."""
        return self.start + len(self.text) + (1 if self.has_lf else 0)


def split_lines(body):
    pieces = body.split("\n")
    lines = []
    pos = 0
    for i, piece in enumerate(pieces):
        last = i == len(pieces) - 1
        if last and piece == "":
            break
        lines.append(Line(pos, piece, not last))
        pos += len(piece) + (0 if last else 1)
    return lines


def detect_eol(lines):
    terminated = [l for l in lines if l.has_lf]
    if terminated and all(l.text.endswith("\r") for l in terminated):
        return "\r\n"
    return "\n"


class Scan(object):
    """Fence/comment tracking over the whole body."""

    def __init__(self, body):
        self.body = body
        self.lines = split_lines(body)
        self.eol = detect_eol(self.lines)
        self.headings = []  # (index, level, text)
        self.raw_openers = []
        self.unclosed = None  # (kind, index)
        state = None
        open_idx = None
        for i, line in enumerate(self.lines):
            t = line.cmp
            if state is not None and state[0] == "fence":
                line.code = True
                m = re.match(r"^ {0,3}(" + re.escape(state[1]) + "{" + str(state[2]) + r",})[ \t]*$", t)
                if m:
                    state = None
                continue
            if state is not None and state[0] == "comment":
                line.code = True
                if "-->" in t:
                    state = None
                continue
            m = FENCE_OPEN_RE.match(t)
            if m and not (m.group(1)[0] == "`" and "`" in m.group(2)):
                line.code = True
                state = ("fence", m.group(1)[0], len(m.group(1)))
                open_idx = i
                continue
            cm = COMMENT_OPEN_RE.match(t)
            if cm:
                line.code = True
                if "-->" not in t[cm.end():]:
                    state = ("comment",)
                    open_idx = i
                continue
            if RAW_OPENER_RE.match(t):
                self.raw_openers.append(i)
            hm = HEADING_RE.match(t)
            if hm:
                self.headings.append((i, len(hm.group(1)), hm.group(2) or ""))
        if state is not None:
            self.unclosed = (state[0], open_idx)


def normalize_section_arg(section):
    if section is None:
        return None
    text = re.sub(r"^#+[ \t]*", "", section)
    if text == "":
        raise ValidationError("usage", "--section is empty", next="name the heading, for example --section 'Screenshots'")
    return text


def _eol_units_lead(s, eol):
    n = 0
    while s.startswith(eol * (n + 1)):
        n += 1
    return n


def _eol_units_trail(s, eol):
    n = 0
    while len(s) >= len(eol) * (n + 1) and s.endswith(eol * (n + 1)):
        n += 1
    return n


class Edit(object):
    """The planned change to one body."""

    def __init__(self, old, new, prefix_len, suffix_len, removed, inserted, section=None,
                 lines_dropped=0, subheadings_dropped=0, mode="append"):
        self.old = old
        self.new = new
        self.prefix_len = prefix_len
        self.suffix_len = suffix_len
        self.removed = removed
        self.inserted = inserted
        self.section = section
        self.lines_dropped = lines_dropped
        self.subheadings_dropped = subheadings_dropped
        self.mode = mode

    def assert_exact(self):
        old, new, p, s = self.old, self.new, self.prefix_len, self.suffix_len
        ok = (p >= 0 and s >= 0 and p + s <= len(old) and p + s <= len(new)
              and old[:p] == new[:p]
              and old[len(old) - s:] == new[len(new) - s:]
              and old[p:len(old) - s] == self.removed
              and new[p:len(new) - s] == self.inserted)
        if not ok:
            raise InternalError("internal", "byte-exactness check failed; nothing was posted",
                                next="this is a bug in gh-img; report it with the dry-run output")
        return True


def _refuse_unsafe(message=UNSAFE_MSG):
    return ValidationError("section_unsafe", message,
                           next="edit this issue by hand, or use append mode without --section")


def _raw_block_refusal(scan):
    """C40: name the first raw HTML block opener and its line."""
    idx = scan.raw_openers[0]
    m = re.match(r"^ {0,3}<([A-Za-z]+)", scan.lines[idx].cmp)
    tag = m.group(1).lower() if m else "html"
    return _refuse_unsafe("the body has a raw HTML block (<%s>) on line %d, so gh-img cannot tell where sections "
                          "start; refusing to guess" % (tag, idx + 1))


def plan_section_edit(body, section, block):
    """Replace the content under the named heading with block (EOL already applied)."""
    wanted = normalize_section_arg(section)
    scan = Scan(body)
    # C40: whole-body preflight before any heading is accepted.
    if scan.raw_openers:
        raise _raw_block_refusal(scan)
    matches = [h for h in scan.headings if h[2] == wanted]
    existing = ", ".join("'%s'" % h[2] for h in scan.headings) or "none"
    if not matches:
        raise ValidationError("section_not_found", "no heading named '%s' in the body; headings that exist: %s" % (wanted, existing),
                              next="check the --section text; it must match the heading exactly")
    if len(matches) > 1:
        raise ValidationError("section_ambiguous", "the heading '%s' appears %d times; headings that exist: %s" % (
            wanted, len(matches), existing), next="edit this body by hand; gh-img never guesses between headings")
    h_idx, level, _ = matches[0]
    lines = scan.lines
    end_idx = len(lines)
    for idx, lvl, _t in scan.headings:
        if idx > h_idx and lvl <= level:
            end_idx = idx
            break
    region = lines[h_idx + 1:end_idx]
    # unclosed fence or comment opened inside the region
    if scan.unclosed is not None and h_idx < scan.unclosed[1] < end_idx:
        raise _refuse_unsafe("a code fence or HTML comment that opens on line %d in the section never closes, so "
                             "everything after it would be removed; refusing to guess" % (scan.unclosed[1] + 1))
    endings = set(l.text.endswith("\r") for l in region if l.has_lf)
    if len(endings) > 1:
        raise ValidationError("mixed_line_endings", "the section mixes CRLF and LF line endings",
                              next="fix the line endings by hand, or use append mode")
    # The heading and its region must use the body's own ending; a CRLF
    # section inside an LF body would otherwise split a CR LF pair.
    body_cr = scan.eol == "\r\n"
    touched = ([lines[h_idx]] if lines[h_idx].has_lf else []) + [l for l in region if l.has_lf]
    if any(l.text.endswith("\r") != body_cr for l in touched):
        raise ValidationError("mixed_line_endings",
                              "the section uses %s line endings but the rest of the body uses %s" % (
                                  "LF" if body_cr else "CRLF", "CRLF" if body_cr else "LF"),
                              next="fix the line endings by hand, or use append mode")
    # Raw HTML openers anywhere in the body were refused above (C40).
    for j in range(h_idx + 1, end_idx):
        line = lines[j]
        if line.code:
            continue
        if SETEXT_RE.match(line.cmp) and j - 1 > h_idx:
            prev = lines[j - 1]
            if not prev.code and prev.cmp.strip() != "":
                raise _refuse_unsafe()
    subheadings = sum(1 for idx, lvl, _t in scan.headings if h_idx < idx < end_idx and lvl > level)
    eol = scan.eol
    heading = lines[h_idx]
    follows = end_idx < len(lines)
    region_start = heading.end if heading.has_lf else len(body)
    region_end = lines[end_idx].start if follows else len(body)
    old_region = body[region_start:region_end]
    if not heading.has_lf:
        new_region = eol + eol + block
    elif follows:
        new_region = eol + block + eol + eol
    else:
        trail = _eol_units_trail(old_region, eol)
        new_region = eol + block + eol * trail
    new_body = body[:region_start] + new_region + body[region_end:]
    cp_units = min(_eol_units_lead(old_region, eol), _eol_units_lead(new_region, eol))
    cp = cp_units * len(eol)
    cs_units = min(_eol_units_trail(old_region[cp:], eol), _eol_units_trail(new_region[cp:], eol))
    cs = cs_units * len(eol)
    removed = old_region[cp:len(old_region) - cs]
    inserted = new_region[cp:len(new_region) - cs]
    dropped = sum(1 for piece in removed.split("\n") if piece.strip("\r").strip() != "")
    e = Edit(body, new_body, region_start + cp, (len(body) - region_end) + cs, removed, inserted,
             section=wanted, lines_dropped=dropped, subheadings_dropped=subheadings, mode="section")
    e.assert_exact()
    return e


def plan_append(body, block):
    eol = detect_eol(split_lines(body))
    if body == "":
        sep = ""
    else:
        trail = _eol_units_trail(body, eol)
        sep = {0: eol + eol, 1: eol}.get(trail, "")
    new = body + sep + block
    e = Edit(body, new, len(body), 0, "", sep + block, mode="append")
    e.assert_exact()
    return e


def body_eol(body):
    return detect_eol(split_lines(body))


# ------------------------------------------------------------ composition

_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def prepare_caption(caption, allow_mentions=False):
    if caption is None:
        return None
    if "\n" in caption or "\r" in caption:
        raise ValidationError("usage", "a caption cannot contain a newline", next="give a one-line --caption")
    c = _CTRL.sub("", caption.replace("\t", " ")).strip()
    if not c:
        return None
    if "@" in c and not allow_mentions:
        raise ValidationError("mention_refused", "the caption contains @, which would mention someone",
                              next="remove the @, or pass --allow-mentions")
    m = ORDERED_RE.match(c)
    if m:
        c = m.group(1) + "\\" + c[len(m.group(1)):]
    elif c[0] in "#>-+*":
        c = "\\" + c
    if c.endswith("\\"):
        c = c + "\\"
    return c


def normalize_text(text, eol):
    if text is None:
        return None
    t = text.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n")
    if not t.strip():
        return None
    return t.replace("\n", eol)


def media_markdown(kind, alt, url, link=False):
    if kind == "video":
        return "[%s](%s)" % (alt, url) if link else url
    return "![%s](%s)" % (alt, url)


def compose_block(items, body_text=None, caption=None, eol="\n"):
    """items: list of (kind, markdown). Returns the inserted block."""
    paragraphs = []
    text = normalize_text(body_text, eol)
    if text:
        paragraphs.append(text)
    images = []
    for kind, md in items:
        if kind == "image":
            images.append(md)
        else:
            if images:
                paragraphs.append(eol.join(images))
                images = []
            paragraphs.append(md)
    if images:
        paragraphs.append(eol.join(images))
    if caption:
        paragraphs.append(caption)
    return (eol + eol).join(paragraphs)


def describe(items, caption, body_text=None):
    n_img = sum(1 for k, _ in items if k == "image")
    n_vid = sum(1 for k, _ in items if k == "video")
    parts = []
    if body_text:
        parts.append("text")
    if n_img:
        parts.append("%d image%s" % (n_img, "" if n_img == 1 else "s"))
    if n_vid:
        parts.append("%d video%s" % (n_vid, "" if n_vid == 1 else "s"))
    if caption:
        parts.append("a caption")
    if not parts:
        return "nothing"
    if len(parts) == 1:
        return parts[0]
    return ", ".join(parts[:-1]) + " and " + parts[-1]


def edit_summary(edit, items, caption, body_text=None):
    what = describe(items, caption, body_text)
    if edit.mode == "section":
        return ("dry run, nothing sent: would replace section '%s' with %s; drops %d line%s and %d subheading%s; "
                "0 bytes outside the section change" % (
                    edit.section, what, edit.lines_dropped, "" if edit.lines_dropped == 1 else "s",
                    edit.subheadings_dropped, "" if edit.subheadings_dropped == 1 else "s"))
    return "dry run, nothing sent: would append %s to the body; 0 bytes of the existing body change" % what


def unified_diff(old, new):
    def keep(s):
        out = [p + "\n" for p in s.split("\n")]
        if out:
            last = out[-1][:-1]
            out = out[:-1]
            if last:
                out.append(last + "\n\\ No newline at end of body\n")
        return out
    return "".join(difflib.unified_diff(keep(old), keep(new), "current", "proposed", n=3))


def substitute(text, mapping):
    for placeholder, url in mapping.items():
        text = text.replace(placeholder, url)
    return text


# ---------------------------------------------------------------- readback

def edit_readback(readback_body, intended, base_sha):
    """landed / not_landed / unknown for a body edit."""
    if readback_body is None:
        return "unknown"
    if readback_body == intended:
        return "landed"
    if sha256_text(readback_body) == base_sha:
        return "not_landed"
    return "unknown"


def listing_outcome(items, login, lower_bound, intended, title=None, exclude_prs=False):
    """The public outcome of a comment or issue-create readback.

    C43: absence from an eventually consistent listing never means the write
    did not land, so a raw empty page maps to ``unknown`` too.
    """
    outcome, item = listing_decision(items, login, lower_bound, intended, title, exclude_prs)
    return "landed" if outcome == "landed" else "unknown"


def listing_decision(items, login, lower_bound, intended, title=None, exclude_prs=False):
    """(state, matching item or None) for a comment or issue-create readback.

    States: ``landed`` (one eligible candidate whose body is exactly the
    intended text), ``absent`` (no eligible candidate yet, which C43 treats
    as retryable inside the write budget and otherwise unknown), and
    ``unknown`` (a full page of 100, a failed or odd listing, more than one
    candidate, or one whose body differs).

    items: the decoded JSON list (unfiltered). A full page of 100 is unknown.
    lower_bound: ISO time string (server start minus two seconds).
    """
    if not isinstance(items, list):
        return "unknown", None
    if len(items) >= 100:
        return "unknown", None
    cands = []
    for it in items:
        if not isinstance(it, dict):
            return "unknown", None
        if exclude_prs and it.get("pull_request") is not None:
            continue
        user = (it.get("user") or {}).get("login")
        if user != login:
            continue
        created = it.get("created_at") or ""
        if created < lower_bound:
            continue
        if title is not None and it.get("title") != title:
            continue
        cands.append(it)
    if not cands:
        return "absent", None
    if len(cands) == 1 and (cands[0].get("body") or "") == intended:
        return "landed", cands[0]
    return "unknown", None
