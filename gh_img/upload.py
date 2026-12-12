"""Orchestration: validate all, resolve route, check, upload all, post once.

Order for every posting command: validate every file, resolve the repo and
route, fetch and check the target (kind, body, section, lock), compare
--base-sha256, run the step 0 sign-in check on the web route, upload the
files one at a time, then write once. A write error other than a clean 4xx
is read back and reported as landed (exit 0), not landed (exit 6) or
unknown (exit 8).
"""

import datetime
import os
import time

from . import body as B
from . import config as config_mod
from . import secret_sources
from .errors import (ConflictError, GhImgError, InternalError, PostFailed, UploadFailed,
                     ValidationError, WriteUnknown)
from .gh import GhRunner
from .jsonout import EditResult, FileResult, PostResult, UploadResult
from .redact import REDACTOR
from .transport import Terminated
from .routes import repo as repo_route
from .routes import token as token_route
from .routes.web import WebSession
from .transport import Clock, Transport
from .validate import check_file, check_target, compress, assign_alts

ROUTES = ("auto", "token", "web", "repo")
FALLBACK_NOTICE = "token route refused (no push access); using the web session route"


class UploadOptions(object):
    __slots__ = ("route", "compress", "target_size", "assume_plan", "allow_mentions", "assets_repo", "yes_public")
    FIELDS = ("route", "compress", "target_size", "assume_plan", "allow_mentions", "assets_repo", "yes_public")

    def __init__(self, route="auto", compress=False, target_size=None, assume_plan="free",
                 allow_mentions=False, assets_repo=None, yes_public=False):
        self.route = route
        self.compress = compress
        self.target_size = target_size
        self.assume_plan = assume_plan
        self.allow_mentions = allow_mentions
        self.assets_repo = assets_repo
        self.yes_public = yes_public

    def __repr__(self):
        return "UploadOptions(%s)" % ", ".join("%s=%r" % (f, getattr(self, f)) for f in self.FIELDS)


class Runtime(object):
    """Everything a command needs from the outside world. Tests inject fakes."""

    def __init__(self, config=None, runner=None, transport=None, clock=None, err=None,
                 debug_http=False, sleep=time.sleep, monotonic=time.monotonic, isatty=None):
        self.config = config if config is not None else config_mod.load()
        self.clock = clock or Clock()
        self.err = err  # callable(line) for stderr notices; None collects only
        self.notes = []
        dbg = self.notice if debug_http else None
        self.runner = runner or GhRunner(clock=self.clock, debug=dbg)
        if runner is not None and getattr(runner, "clock", None) is None:
            runner.clock = self.clock
        if runner is not None and debug_http and getattr(runner, "debug", None) is None:
            runner.debug = dbg
        self.transport = transport or Transport(debug=dbg, clock=self.clock)
        if transport is not None:
            if getattr(transport, "clock", None) is None:
                transport.clock = self.clock
            if debug_http and getattr(transport, "debug", None) is None:
                transport.debug = dbg
        self.sleep = sleep
        self.monotonic = monotonic
        self.debug_http = debug_http
        self._login = None

    def notice(self, line):
        self.notes.append(line)
        if self.err is not None:
            self.err(line)

    def login(self):
        if self._login is None:
            self._login = self.runner.login()
        return self._login

    def source(self):
        return secret_sources.source_from_config(self.config)


_OVERRIDE = []


def _runtime():
    if _OVERRIDE:
        return _OVERRIDE[-1]
    return Runtime()


def use_runtime(rt):
    """Context manager used by the CLI and tests to supply a Runtime."""
    class _Ctx(object):
        def __enter__(self_inner):
            _OVERRIDE.append(rt)
            return rt

        def __exit__(self_inner, *exc):
            _OVERRIDE.pop()
            return False
    return _Ctx()


# ---------------------------------------------------------------- helpers

def _check_options(options):
    options = options or UploadOptions()
    if options.route not in ROUTES:
        raise ValidationError("usage", "--route must be one of auto, token, web, repo", next="pick a valid --route")
    if options.assume_plan not in ("free", "paid"):
        raise ValidationError("usage", "--assume-plan must be free or paid", next="use --assume-plan free or paid")
    if options.target_size is not None and not options.compress:
        raise ValidationError("usage", "--target-size needs --compress", next="add --compress, or drop --target-size")
    return options


def _split_repo(repo):
    if not config_mod.valid_repo(repo or ""):
        raise ValidationError("usage", "repository must look like owner/name, got %r" % (repo,),
                              next="pass --repo owner/name")
    return repo.split("/", 1)


def _require_repo(repo, command):
    if not repo:
        raise ValidationError("missing_repo", "%s needs a repository" % command,
                              next="add --repo owner/name (or -R owner/name)")
    return _split_repo(repo)


def _check_number(number):
    try:
        n = int(number)
    except (TypeError, ValueError):
        n = 0
    if n <= 0 or str(number).strip() != str(n):
        raise ValidationError("usage", "the issue or PR number must be a positive whole number", next="give a number like 42")
    return n


def prepare_files(rt, paths, options):
    if not paths:
        raise ValidationError("usage", "name at least one file", next="add an image or video file")
    infos = []
    seen = set()
    for p in paths:
        real = os.path.realpath(p)
        if real in seen:
            rt.notice("note: %s was given more than once; uploading it once" % p)
            continue
        seen.add(real)
        info = check_file(p, assume_plan=options.assume_plan, compress=options.compress)
        if options.compress and info.kind == "video":
            target = check_target(options.target_size, info.kind, options.assume_plan)
            info.needs_compress = info.size > target
        infos.append(info)
    return infos


class RouteCtx(object):
    def __init__(self, requested, route, repo_id=None, push=None, owner=None, name=None, repo_data=None):
        self.requested = requested
        self.route = route
        self.repo_id = repo_id
        self.push = push
        self.owner = owner
        self.name = name
        self.repo_data = repo_data
        self.web = None


def resolve_route(rt, owner, name, options, dry_run):
    req = options.route
    if req == "repo":
        assets = options.assets_repo or rt.config.assets_repo
        repo_route.check_gates(assets, rt.config.allow_public_assets, options.yes_public, dry_run, notice=rt.notice)
        repo_route.check_assets_repo(rt.runner, assets)
        ctx = RouteCtx(req, "repo", owner=owner, name=name)
        ctx.assets_repo = assets
        if owner:
            ctx.repo_data = rt.runner.repo(owner, name)
        return ctx
    data = rt.runner.repo(owner, name)
    push = bool((data.get("permissions") or {}).get("push"))
    if req == "auto":
        route = "token" if push else "web"
    else:
        route = req
    return RouteCtx(req, route, repo_id=data["id"], push=push, owner=owner, name=name, repo_data=data)


def open_web(rt, ctx):
    """Fetch the session, learn the gh login and run step 0."""
    secret = rt.source().fetch("session")
    ws = WebSession(rt.transport, secret, rt.login(), sleep=rt.sleep, monotonic=rt.monotonic)
    ws.check(ctx.owner, ctx.name)
    ctx.web = ws
    return ws


def _file_results(infos, alts):
    out = []
    for i, (info, alt) in enumerate(zip(infos, alts)):
        fr = FileResult(info.file, info.size, info.kind, info.content_type, info.sha256,
                        alt=alt, placeholder=B.PLACEHOLDER_FMT % (i + 1), info=info)
        out.append(fr)
    return out


def _md(fr, url, route):
    return B.media_markdown(fr.kind, fr.alt, url, link=(route == "repo"))


def run_compress(rt, results, options, dry_run):
    for fr in results:
        info = fr.info
        if not getattr(info, "needs_compress", False):
            continue
        target = check_target(options.target_size, info.kind, options.assume_plan)
        outcome = compress(info, target, dry_run=dry_run)
        if dry_run:
            rt.notice("note: dry run compressed %s to a temporary file of %d bytes and deleted it; "
                      "a real run would write a new .gh-img.mp4 copy" % (info.file, outcome.size))
            fr.size = outcome.size
            fr.sha256 = outcome.sha256
            fr.content_type = "video/mp4"
        else:
            new = check_file(outcome.path, assume_plan=options.assume_plan)
            rt.notice("note: compressed %s to %s (%d bytes); the original is unchanged" % (info.file, outcome.path, new.size))
            fr.info = new
            fr.file = new.file
            fr.size = new.size
            fr.sha256 = new.sha256
            fr.content_type = new.content_type


def run_uploads(rt, ctx, results, options, dry_run):
    if dry_run:
        for fr in results:
            fr.route = None
            fr.url = None
            fr.markdown = _md(fr, fr.placeholder, ctx.route)
        return
    current = ctx.route
    fell_back = False
    when = repo_route.utc_now(rt.clock)
    for fr in results:
        info = fr.info
        name = os.path.basename(info.path)
        try:
            if current == "token":
                try:
                    url = token_route.upload(rt.runner, info.path, name, info.content_type, ctx.repo_id,
                                             budget=600.0, sleep=rt.sleep, monotonic=rt.monotonic,
                                             expect=(info.size, info.sha256))
                    route = "token"
                except token_route.TokenRefused as e:
                    if ctx.requested != "auto" or fell_back:
                        raise UploadFailed("upload_failed",
                                           "the token route was refused with HTTP %d for %s" % (e.status, name),
                                           next="use --route web (or --route auto) for a repository you cannot push to",
                                           file=info.path)
                    fell_back = True
                    rt.notice(FALLBACK_NOTICE)
                    if ctx.web is None:
                        open_web(rt, ctx)
                    current = "web"
                    url = ctx.web.upload(info.path, name, info.content_type, info.size, info.sha256, ctx.repo_id,
                                         ctx.owner, ctx.name)
                    route = "web"
            elif current == "web":
                url = ctx.web.upload(info.path, name, info.content_type, info.size, info.sha256, ctx.repo_id,
                                     ctx.owner, ctx.name)
                route = "web"
            else:
                # Notices (including the PUBLIC warning) go out through the
                # callback as they happen, so the warning precedes the PUT.
                url = repo_route.upload(rt.runner, info.path, name, info.sha256, ctx.assets_repo, when, rt.notice)
                route = "repo"
        except GhImgError as err:
            err.urls = [r.url for r in results if r.url]
            raise
        fr.route = route
        fr.url = url
        fr.markdown = _md(fr, url, route)


def _items(results, use_placeholders):
    out = []
    for fr in results:
        out.append((fr.kind, fr.markdown))
    return out


def _server_message(resp):
    """GitHub's refusal text, cleaned of secrets before it is shortened."""
    data = resp.json()
    msg = data.get("message") if isinstance(data, dict) else None
    if not msg:
        return "no message"
    return REDACTOR.redact(str(msg))[:200]


def _lower_bound(rt):
    start = rt.clock.first_date
    if start is None:
        return None
    lb = start.astimezone(datetime.timezone.utc) - datetime.timedelta(seconds=2)
    return lb.strftime("%Y-%m-%dT%H:%M:%SZ")


def _clean_refusal(resp):
    return resp.status is not None and 400 <= resp.status < 500 and resp.status != 408 and not resp.timed_out


# C43: bounded, read-only re-listing inside the 120-second write budget. It can
# only add positive evidence, never restart the budget and never replay a POST.
READBACK_WAITS = (0.0, 2.0, 5.0, 10.0)


def _positive_readback(rt, label, fetch, decide):
    """Re-list on a finite schedule until a unique exact match proves landing.

    Returns ``landed`` only on that positive evidence; a failed listing, a
    full page, duplicates or a differing body stop the schedule as
    ``unknown``; an all-empty window is also ``unknown`` (C43).
    """
    for attempt, wait in enumerate(READBACK_WAITS):
        if wait:
            rt.sleep(wait)
        resp = fetch()
        if not resp.ok:
            return "unknown", None
        state, item = decide(resp.json())
        if state == "landed":
            rt.notice("note: the readback of the %s found the exact intended body; it landed" % label)
            return "landed", item
        if state == "unknown":
            return "unknown", None
    return "unknown", None


def _decide_write(rt, resp, what, readback, urls):
    """Return 'landed' after a clean success or a landed readback; raise otherwise."""
    if resp.ok:
        return "landed"
    if _clean_refusal(resp):
        raise PostFailed("post_not_landed", "GitHub refused the %s (HTTP %d: %s)" % (what, resp.status, _server_message(resp)),
                         next="fix the cause, then run a fresh dry run before trying again", urls=urls)
    outcome = readback()
    if outcome == "landed":
        rt.notice("note: the %s reported an error, but the readback shows it landed" % what)
        return "readback_landed"
    if outcome == "not_landed":
        raise PostFailed("post_not_landed", "the %s did not land (readback confirmed)" % what,
                         next="nothing was written; run a fresh dry run before trying again", urls=urls)
    raise WriteUnknown("write_unknown",
                       "the %s may or may not have landed; the listing cannot prove it did not" % what,
                       next="check the issue before retrying", urls=urls)


def _attach(err, result):
    if err.result is None:
        err.result = result
    if not err.urls:
        err.urls = result.urls
    # post.write records the outcome of an attempted post; it stays null for
    # dry runs and for failures before the post was sent.
    if getattr(result, "posting", False) and result.post.get("write") is None:
        if isinstance(err, PostFailed):
            result.post["write"] = "not_landed"
        elif isinstance(err, WriteUnknown):
            result.post["write"] = "unknown"
    return err


def _interrupted(rt, result):
    """An interrupt after a write child started: the outcome is unknown."""
    what = getattr(rt.runner, "write_started", None) or "write"
    err = WriteUnknown("write_unknown",
                       "gh-img was stopped while the %s was being sent; it may or may not have landed" % what,
                       next="check the issue before retrying", urls=result.urls)
    return _attach(err, result)


def _write_started(rt):
    return bool(getattr(rt.runner, "write_started", None))


def _print_failure_markdown(rt, result):
    if result.urls:
        rt.notice("uploaded URLs: " + " ".join(result.urls))
    if result.intended_body:
        rt.notice("intended Markdown follows:")
        rt.notice(result.intended_body)


# ---------------------------------------------------------------- commands

def upload(paths, *, repo=None, options=None, dry_run=False):
    rt = _runtime()
    options = _check_options(options)
    result = UploadResult("upload", dry_run=dry_run, route=options.route, repo=None)
    try:
        infos = prepare_files(rt, paths, options)
        repo = repo or rt.config.default_repo
        owner = name = None
        if options.route != "repo" or repo:
            owner, name = _require_repo(repo, "upload")
        result.repo = repo
        result.files = _file_results(infos, assign_alts([i.file for i in infos]))
        ctx = resolve_route(rt, owner, name, options, dry_run)
        if ctx.route == "web":
            open_web(rt, ctx)
        run_compress(rt, result.files, options, dry_run)
        run_uploads(rt, ctx, result.files, options, dry_run)
        result.lines = [fr.markdown for fr in result.files]
        if dry_run:
            result.summary = "dry run, nothing sent: would upload %s to %s by the %s route" % (
                B.describe(_items(result.files, True), None), repo or ctx.assets_repo, ctx.route)
        return result
    except GhImgError as err:
        raise _attach(err, result)
    except (KeyboardInterrupt, Terminated):
        if _write_started(rt):
            raise _interrupted(rt, result) from None
        raise


def comment(repo, number, paths, *, body=None, caption=None, options=None, dry_run=False):
    rt = _runtime()
    options = _check_options(options)
    result = PostResult("comment", dry_run=dry_run, route=options.route, repo=repo)
    try:
        owner, name = _require_repo(repo, "comment")
        n = _check_number(number)
        result.number = n
        cap = B.prepare_caption(caption, options.allow_mentions)
        infos = prepare_files(rt, paths, options)
        result.files = _file_results(infos, assign_alts([i.file for i in infos]))
        ctx = resolve_route(rt, owner, name, options, dry_run)
        issue = rt.runner.issue(owner, name, n)
        perms = (ctx.repo_data or {}).get("permissions") or {}
        if issue.get("locked"):
            if perms.get("push") is not True:
                raise UploadFailed("lookup_failed",
                                   "%s/%s#%d is locked and this account cannot comment on it" % (owner, name, n),
                                   next="nothing was uploaded; ask a maintainer to unlock it")
        login = rt.login()
        if ctx.route == "web":
            open_web(rt, ctx)
        run_compress(rt, result.files, options, dry_run)
        planned = []
        for fr in result.files:
            planned.append((fr.kind, _md(fr, fr.placeholder, ctx.route)))
        result.post.update({"kind": "comment", "number": n})
        if dry_run:
            run_uploads(rt, ctx, result.files, options, True)
            result.intended_body = B.compose_block(planned, body, cap, "\n")
            result.post["changed_bytes"] = len(result.intended_body.encode("utf-8"))
            result.summary = "dry run, nothing sent: would post one comment on %s/%s#%d with %s" % (
                owner, name, n, B.describe(planned, cap, body))
            result.lines = [result.intended_body]
            return result
        run_uploads(rt, ctx, result.files, options, False)
        text = B.compose_block(_items(result.files, False), body, cap, "\n")
        result.intended_body = text
        result.post["changed_bytes"] = len(text.encode("utf-8"))
        result.posting = True
        resp = rt.runner.post_comment(owner, name, n, text)

        found = []

        def readback():
            lb = _lower_bound(rt)
            if lb is None:
                return "unknown"
            outcome, item = _positive_readback(
                rt, "comment", lambda: rt.runner.list_comments(owner, name, n, lb),
                lambda items: B.listing_decision(items, login, lb, text))
            if item is not None:
                found.append(item)
            return outcome
        _decide_write(rt, resp, "comment", readback, result.urls)
        result.post["write"] = "landed"
        data = resp.json() if resp.ok else (found[0] if found else None)
        if isinstance(data, dict):
            result.post["url"] = data.get("html_url")
            result.post["updated_at"] = data.get("updated_at")
        result.lines = ["posted one comment on %s/%s#%d: %s" % (owner, name, n, result.post["url"] or "(no URL returned)")]
        return result
    except GhImgError as err:
        raise _attach(err, result)
    except (KeyboardInterrupt, Terminated):
        if _write_started(rt):
            raise _interrupted(rt, result) from None
        raise


def edit(repo, number, paths, *, kind="issue", section=None, caption=None, body=None, base_sha256=None,
         options=None, dry_run=False):
    rt = _runtime()
    options = _check_options(options)
    command = "pr-edit" if kind == "pr" else "issue-edit"
    result = EditResult(command, dry_run=dry_run, route=options.route, repo=repo)
    try:
        if kind not in ("issue", "pr"):
            raise ValidationError("usage", "kind must be issue or pr", next="use issue-edit or pr-edit")
        owner, name = _require_repo(repo, command)
        n = _check_number(number)
        result.number = n
        cap = B.prepare_caption(caption, options.allow_mentions)
        if section is not None:
            B.normalize_section_arg(section)
        infos = prepare_files(rt, paths, options)
        result.files = _file_results(infos, assign_alts([i.file for i in infos]))
        ctx = resolve_route(rt, owner, name, options, dry_run)
        issue = rt.runner.issue(owner, name, n)
        is_pr = issue.get("pull_request") is not None
        if kind == "issue" and is_pr:
            raise ValidationError("kind_mismatch", "%s/%s#%d is a pull request" % (owner, name, n),
                                  next="use gh-img pr-edit for pull requests")
        if kind == "pr" and not is_pr:
            raise ValidationError("kind_mismatch", "%s/%s#%d is an issue, not a pull request" % (owner, name, n),
                                  next="use gh-img issue-edit for issues")
        old = issue.get("body") or ""
        base_sha = B.sha256_text(old)
        result.base_sha256 = base_sha
        eol = B.body_eol(old)
        planned = [(fr.kind, _md(fr, fr.placeholder, ctx.route)) for fr in result.files]

        def plan(items):
            block = B.compose_block(items, body, cap, eol)
            if section is not None:
                return B.plan_section_edit(old, section, block)
            return B.plan_append(old, block)
        if base_sha256 is not None and base_sha256 != base_sha:
            # Compared before planning, so a renamed or removed section in a
            # changed body is reported as the change it is (exit 5).
            raise ConflictError("base_changed",
                                "The issue changed while gh-img was working. Nothing was written. Re-run to see the new text.",
                                next="run a fresh dry run to get the new base_sha256")
        planned_edit = plan(planned)
        if ctx.route == "web":
            open_web(rt, ctx)
        run_compress(rt, result.files, options, dry_run)
        result.post.update({"kind": "pr" if is_pr else "issue", "number": n, "url": issue.get("html_url"),
                            "updated_at": issue.get("updated_at")})
        if dry_run:
            run_uploads(rt, ctx, result.files, options, True)
            result.diff = B.unified_diff(old, planned_edit.new)
            result.removed = planned_edit.removed
            result.inserted = planned_edit.inserted
            result.intended_body = planned_edit.new
            result.post["changed_bytes"] = len(planned_edit.inserted.encode("utf-8"))
            result.summary = B.edit_summary(planned_edit, planned, cap, body)
            result.lines = [result.diff]
            return result
        run_uploads(rt, ctx, result.files, options, False)
        final_edit = plan(_items(result.files, False))
        result.removed = final_edit.removed
        result.inserted = final_edit.inserted
        result.intended_body = final_edit.new
        result.post["changed_bytes"] = len(final_edit.inserted.encode("utf-8"))
        fresh = rt.runner.issue(owner, name, n)
        fresh_body = fresh.get("body") or ""
        if B.sha256_text(fresh_body) != base_sha or (base_sha256 is not None and B.sha256_text(fresh_body) != base_sha256):
            raise ConflictError("base_changed",
                                "The issue changed while gh-img was working. Nothing was written. Re-run to see the new text.",
                                next="run a fresh dry run to get the new base_sha256", urls=result.urls)
        if fresh.get("updated_at") != issue.get("updated_at"):
            rt.notice("note: the issue's updated_at changed but its body did not; continuing")
        result.post["updated_at"] = fresh.get("updated_at")
        result.posting = True
        resp = rt.runner.patch_body(owner, name, n, final_edit.new)

        def readback():
            data = rt.runner.try_issue(owner, name, n)
            return B.edit_readback(None if data is None else (data.get("body") or ""), final_edit.new, base_sha)
        _decide_write(rt, resp, "body edit", readback, result.urls)
        result.post["write"] = "landed"
        data = resp.json() if resp.ok else None
        if isinstance(data, dict):
            result.post["updated_at"] = data.get("updated_at")
            result.post["url"] = data.get("html_url") or result.post["url"]
        what = ("replaced section '%s' in" % final_edit.section) if final_edit.mode == "section" else "appended to the body of"
        result.lines = ["%s %s/%s#%d: %s" % (what, owner, name, n, result.post["url"] or "(no URL returned)")]
        return result
    except GhImgError as err:
        raise _attach(err, result)
    except (KeyboardInterrupt, Terminated):
        if _write_started(rt):
            raise _interrupted(rt, result) from None
        raise


def create_issue(repo, title, paths, *, body=None, caption=None, options=None, dry_run=False):
    rt = _runtime()
    options = _check_options(options)
    result = PostResult("issue-create", dry_run=dry_run, route=options.route, repo=repo)
    try:
        owner, name = _require_repo(repo, "issue-create")
        if not isinstance(title, str) or not title.strip() or "\n" in title or "\r" in title:
            raise ValidationError("usage", "--title must be one non-empty line", next="give --title 'Some title'")
        result.title = title
        cap = B.prepare_caption(caption, options.allow_mentions)
        infos = prepare_files(rt, paths, options)
        result.files = _file_results(infos, assign_alts([i.file for i in infos]))
        ctx = resolve_route(rt, owner, name, options, dry_run)
        login = rt.login()
        if ctx.route == "web":
            open_web(rt, ctx)
        run_compress(rt, result.files, options, dry_run)
        planned = [(fr.kind, _md(fr, fr.placeholder, ctx.route)) for fr in result.files]
        result.post.update({"kind": "issue"})
        if dry_run:
            run_uploads(rt, ctx, result.files, options, True)
            result.intended_body = B.compose_block(planned, body, cap, "\n")
            result.post["changed_bytes"] = len(result.intended_body.encode("utf-8"))
            result.summary = "dry run, nothing sent: would create issue '%s' in %s/%s with %s" % (
                title, owner, name, B.describe(planned, cap, body))
            result.lines = ["title: " + title, "", result.intended_body]
            return result
        run_uploads(rt, ctx, result.files, options, False)
        text = B.compose_block(_items(result.files, False), body, cap, "\n")
        result.intended_body = text
        result.post["changed_bytes"] = len(text.encode("utf-8"))
        result.posting = True
        resp = rt.runner.create_issue(owner, name, title, text)

        found = []

        def readback():
            lb = _lower_bound(rt)
            if lb is None:
                return "unknown"
            outcome, item = _positive_readback(
                rt, "new issue", lambda: rt.runner.list_issues(owner, name, login, lb),
                lambda items: B.listing_decision(items, login, lb, text, title=title, exclude_prs=True))
            if item is not None:
                found.append(item)
            return outcome
        _decide_write(rt, resp, "new issue", readback, result.urls)
        result.post["write"] = "landed"
        data = resp.json() if resp.ok else (found[0] if found else None)
        if isinstance(data, dict):
            result.post["url"] = data.get("html_url")
            result.post["number"] = data.get("number")
            result.post["updated_at"] = data.get("updated_at")
            result.number = data.get("number")
        result.lines = ["created issue %s/%s#%s: %s" % (owner, name, result.post["number"] if result.post["number"] is not None else "?",
                                                         result.post["url"] or "(no URL returned)")]
        return result
    except GhImgError as err:
        raise _attach(err, result)
    except (KeyboardInterrupt, Terminated):
        if _write_started(rt):
            raise _interrupted(rt, result) from None
        raise
