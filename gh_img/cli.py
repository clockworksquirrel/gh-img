"""Command line: argparse, dispatch, exit codes, output streams, hooks.

Results go to stdout; notices, warnings and errors go to stderr. With
--json, stdout is exactly one line of JSON, including for parse and
validation failures. No colour, no cursor control, no spinners.
"""

import argparse
import os
import signal
import sys
import threading
import traceback

from . import __version__
from .errors import GhImgError, InternalError, ValidationError
from .jsonout import Result, dumps
from .redact import REDACTOR
from .transport import Terminated

COMMANDS = ("upload", "comment", "issue-edit", "pr-edit", "issue-create", "auth")


class _UsageError(Exception):
    pass


class Parser(argparse.ArgumentParser):
    def __init__(self, *a, **kw):
        kw.setdefault("allow_abbrev", False)
        argparse.ArgumentParser.__init__(self, *a, **kw)

    def error(self, message):
        raise _UsageError(message)


def _globals(p, suppress):
    d = argparse.SUPPRESS if suppress else None
    p.add_argument("--json", action="store_true", default=d if suppress else False, help="print one JSON envelope on stdout")
    p.add_argument("--dry-run", action="store_true", default=d if suppress else False,
                   help="send nothing that changes state; print what would be sent")
    p.add_argument("--debug", action="store_true", default=d if suppress else False,
                   help="show a filtered traceback on internal errors")
    p.add_argument("--debug-http", action="store_true", default=d if suppress else False,
                   help="print method, URL (query redacted), status and allowlisted headers on stderr")
    from .config import DEFAULT_PATH
    p.add_argument("--config", metavar="PATH", default=d,
                   help="read this config file instead of %s" % DEFAULT_PATH)


def _repo(p, help_text):
    p.add_argument("-R", "--repo", metavar="OWNER/REPO", default=argparse.SUPPRESS, help=help_text)


def _upload_flags(p):
    p.add_argument("--route", choices=("auto", "token", "web", "repo"), default="auto",
                   help="upload route (default auto: token with push access, else web)")
    p.add_argument("--assets-repo", metavar="OWNER/REPO", help="public assets repository for --route repo")
    p.add_argument("--yes-public", action="store_true", help="confirm off a terminal that --route repo files become public")
    p.add_argument("--compress", action="store_true", help="make a smaller H.264/AAC MP4 copy of an oversized video")
    p.add_argument("--target-size", metavar="SIZE", help="target size for --compress, for example 9.5M")
    p.add_argument("--assume-plan", choices=("free", "paid"), default="free",
                   help="video limit to assume: free 10 MB (default) or paid 100 MB")


def _post_flags(p):
    g = p.add_mutually_exclusive_group()
    g.add_argument("--body", metavar="TEXT", help="text placed above the media")
    g.add_argument("--body-file", metavar="PATH", help="read the text placed above the media from a file")
    p.add_argument("--caption", metavar="TEXT", help="one-line caption placed below the media")
    p.add_argument("--allow-mentions", action="store_true", help="allow @ in the caption")


def build_parser():
    parser = Parser(prog="gh-img", description="Upload images and videos to GitHub and post them into issues, "
                    "pull requests and comments.")
    parser.add_argument("--version", action="store_true", help="print the gh-img and gh versions")
    _globals(parser, suppress=False)
    parser.add_argument("-R", "--repo", metavar="OWNER/REPO", default=None, help=argparse.SUPPRESS)
    sub = parser.add_subparsers(dest="command", metavar="COMMAND", parser_class=Parser)

    p = sub.add_parser("upload", help="upload files and print one Markdown line per file")
    _globals(p, True)
    _repo(p, "repository the uploads belong to (default: default_repo from config)")
    _upload_flags(p)
    p.add_argument("files", nargs="+", metavar="FILE")

    p = sub.add_parser("comment", help="add one comment with the media")
    _globals(p, True)
    _repo(p, "repository (required)")
    _upload_flags(p)
    _post_flags(p)
    p.add_argument("number", metavar="NUMBER")
    p.add_argument("files", nargs="+", metavar="FILE")

    for name, what in (("issue-edit", "an issue"), ("pr-edit", "a pull request")):
        p = sub.add_parser(name, help="edit the body of %s: append the media or replace one section" % what)
        _globals(p, True)
        _repo(p, "repository (required)")
        _upload_flags(p)
        _post_flags(p)
        p.add_argument("--section", metavar="HEADING", help="replace the content under this heading")
        p.add_argument("--base-sha256", metavar="HASH", help="refuse unless the body still has this SHA-256")
        p.add_argument("number", metavar="NUMBER")
        p.add_argument("files", nargs="+", metavar="FILE")

    p = sub.add_parser("issue-create", help="create an issue with the media")
    _globals(p, True)
    _repo(p, "repository (required)")
    _upload_flags(p)
    _post_flags(p)
    p.add_argument("--title", required=True, metavar="TITLE", help="issue title")
    p.add_argument("files", nargs="+", metavar="FILE")

    p = sub.add_parser("auth", help="check or refresh the saved GitHub web session")
    asub = p.add_subparsers(dest="auth_command", metavar="ACTION", parser_class=Parser)
    a = asub.add_parser("status", help="check the saved web session on a repository (read-only)")
    _globals(a, True)
    _repo(a, "repository to check on (or default_repo)")
    a = asub.add_parser("refresh", help="get a fresh web session with the configured refresh entry and store it")
    _globals(a, True)
    _repo(a, "repository to validate on (optional)")
    return parser


def _command_name(ns):
    if ns is None:
        return None
    if getattr(ns, "command", None) == "auth":
        sub = getattr(ns, "auth_command", None)
        return "auth %s" % sub if sub else "auth"
    return getattr(ns, "command", None)


def _guess_command(argv):
    for i, a in enumerate(argv):
        if a in COMMANDS:
            if a == "auth" and i + 1 < len(argv) and argv[i + 1] in ("status", "refresh"):
                return "auth " + argv[i + 1]
            return a
    return None


class Output(object):
    def __init__(self, stdout, stderr):
        self.stdout = stdout
        self.stderr = stderr

    def out(self, text):
        # Results: registered secret values are replaced exactly; nothing else
        # is rewritten, so printed bodies and URLs stay as posted.
        text = REDACTOR.redact_values(text)
        self.stdout.write(text if text.endswith("\n") else text + "\n")
        self.stdout.flush()

    def err(self, text):
        self.stderr.write(REDACTOR.redact(text).rstrip("\n") + "\n")
        self.stderr.flush()

    def err_body(self, text):
        """A body or Markdown block on stderr: exact secret values only."""
        self.stderr.write(REDACTOR.redact_values(text).rstrip("\n") + "\n")
        self.stderr.flush()


def _install_sigterm():
    """Turn SIGTERM into an exception in the main thread (CLI only).

    run_child then stops and reaps the running child's group, and a command
    whose write child had started reports write_unknown with its envelope.
    """
    def on_term(signum, frame):
        raise Terminated()
    try:
        signal.signal(signal.SIGTERM, on_term)
    except ValueError:
        pass  # not the main thread


def _install_hooks(debug, out):
    def hook(exc_type, exc, tb):
        out.err("gh-img: internal error: %s" % type(exc).__name__)
        if debug:
            for frame in traceback.extract_tb(tb):
                out.err("  %s:%d in %s" % (os.path.basename(frame.filename), frame.lineno, frame.name))
    sys.excepthook = hook

    def thook(args):
        hook(args.exc_type, args.exc_value, args.exc_traceback)
    if hasattr(threading, "excepthook"):
        threading.excepthook = thook


def _options(ns):
    from .upload import UploadOptions
    from .validate import parse_size
    target = parse_size(ns.target_size) if getattr(ns, "target_size", None) else None
    return UploadOptions(route=ns.route, compress=ns.compress, target_size=target, assume_plan=ns.assume_plan,
                         allow_mentions=getattr(ns, "allow_mentions", False), assets_repo=ns.assets_repo,
                         yes_public=ns.yes_public)


def _body_text(ns):
    if getattr(ns, "body_file", None):
        try:
            with open(ns.body_file, "rb") as fh:
                return fh.read().decode("utf-8")
        except (OSError, UnicodeDecodeError):
            raise ValidationError("usage", "cannot read --body-file %s" % ns.body_file, next="check the path")
    return getattr(ns, "body", None)


def _version_text():
    from .gh import GhRunner
    try:
        ghv = GhRunner().version()
    except Exception:
        ghv = None
    return "gh-img %s\n%s" % (__version__, ghv or "gh: not found")


def dispatch(ns, rt):
    from . import auth
    from .upload import upload as do_upload, comment as do_comment, edit as do_edit, create_issue as do_create
    cmd = ns.command
    dry = bool(ns.dry_run)
    repo = getattr(ns, "repo", None)
    if cmd == "upload":
        return do_upload(ns.files, repo=repo, options=_options(ns), dry_run=dry)
    if cmd == "comment":
        return do_comment(repo, ns.number, ns.files, body=_body_text(ns), caption=ns.caption,
                          options=_options(ns), dry_run=dry)
    if cmd in ("issue-edit", "pr-edit"):
        return do_edit(repo, ns.number, ns.files, kind="pr" if cmd == "pr-edit" else "issue", section=ns.section,
                       caption=ns.caption, body=_body_text(ns), base_sha256=ns.base_sha256,
                       options=_options(ns), dry_run=dry)
    if cmd == "issue-create":
        return do_create(repo, ns.title, ns.files, body=_body_text(ns), caption=ns.caption,
                               options=_options(ns), dry_run=dry)
    if cmd == "auth":
        if ns.auth_command == "status":
            # --dry-run is accepted as a read-only alias; status never writes.
            res = auth.status(rt, repo)
            res.dry_run = dry
            return res
        if ns.auth_command == "refresh":
            return auth.refresh(rt, repo, dry_run=dry)
        raise ValidationError("usage", "auth needs an action: status or refresh", next="run gh-img auth status --repo owner/name")
    raise ValidationError("usage", "name a command: upload, comment, issue-edit, pr-edit, issue-create or auth",
                          next="run gh-img --help")


def _render_plain(out, result):
    if result.summary:
        out.out(result.summary)
    for line in result.lines:
        if line is None:
            continue
        out.out(line)


def _render_error_plain(out, err, result):
    out.err("gh-img: error (%s): %s" % (err.code, err.message))
    if err.next:
        out.err("next: %s" % err.next)
    if result is not None:
        urls = [f.url for f in result.files if f.url]
        if urls:
            out.err("uploaded URLs (harmless until referenced):")
            for f in result.files:
                if f.url:
                    out.err("  %s %s" % (f.file, f.url))
        if result.intended_body and err.exit_code in (4, 5, 6, 8):
            out.err("intended Markdown:")
            out.err_body(result.intended_body)


def main(argv=None, stdout=None, stderr=None, runtime=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    out = Output(stdout or sys.stdout, stderr or sys.stderr)
    json_mode = "--json" in argv
    debug = "--debug" in argv
    from .transport import disable_core_dumps
    import http.client
    http.client.HTTPConnection.debuglevel = 0
    if runtime is None:
        disable_core_dumps()
        _install_hooks(debug, out)
        _install_sigterm()
    parser = build_parser()
    ns = None
    command = _guess_command(argv)
    try:
        try:
            ns = parser.parse_args(argv)
        except _UsageError as e:
            raise ValidationError("usage", str(e), next="run gh-img --help")
        except SystemExit as e:
            # --help printed to stdout; argparse exits 0 for it.
            return int(e.code or 0)
        if ns.version:
            out.out(_version_text())
            return 0
        if not ns.command:
            if json_mode:
                raise ValidationError("usage", "name a command", next="run gh-img --help")
            parser.print_help(out.stdout)
            return 0
        command = _command_name(ns)
        json_mode = bool(ns.json)
        from .upload import Runtime, use_runtime
        from . import config as config_mod
        rt = runtime
        if rt is None:
            cfg = config_mod.load(ns.config)
            rt = Runtime(config=cfg, err=out.err, debug_http=bool(ns.debug_http))
        else:
            if rt.err is None:
                rt.err = out.err
            if getattr(ns, "config", None):
                rt.config = config_mod.load(ns.config)
        with use_runtime(rt):
            result = dispatch(ns, rt)
        if json_mode:
            out.out(dumps(result.envelope()))
        else:
            _render_plain(out, result)
        return 0
    except GhImgError as err:
        result = err.result if isinstance(err.result, Result) else Result(command or "gh-img",
                                                                          dry_run="--dry-run" in argv)
        result.set_error(err)
        if json_mode:
            out.out(dumps(result.envelope()))
        else:
            _render_error_plain(out, err, result)
        return err.exit_code
    except KeyboardInterrupt:
        # Reached only before any write child started; after that the
        # command reports write_unknown (exit 8) with its envelope.
        out.err("gh-img: interrupted")
        return 130
    except Terminated:
        # SIGTERM before any write child started: children are already
        # reaped; end the way an unhandled SIGTERM always ended.
        if runtime is None:
            signal.signal(signal.SIGTERM, signal.SIG_DFL)
            os.kill(os.getpid(), signal.SIGTERM)
        return 128 + signal.SIGTERM
    except Exception as exc:
        err = InternalError("internal", "internal error: %s" % type(exc).__name__,
                            next="run again with --debug and report the output")
        if debug:
            for frame in traceback.extract_tb(exc.__traceback__):
                out.err("  %s:%d in %s" % (os.path.basename(frame.filename), frame.lineno, frame.name))
        result = Result(command or "gh-img", dry_run="--dry-run" in argv)
        result.set_error(err)
        if json_mode:
            out.out(dumps(result.envelope()))
        else:
            out.err("gh-img: error (internal): %s" % err.message)
            out.err("next: %s" % err.next)
        return 1
