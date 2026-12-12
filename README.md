# gh-img

Upload images **and videos** to GitHub and put them straight into issues, pull requests and comments, from the command line. Works as a standalone command or as a `gh` extension.

It uses GitHub's own attachment uploads (the same `user-attachments` URLs you get when you drag a file into a comment), so nothing goes to a third-party image host.

## Install

Needs Python 3.9+ and the [GitHub CLI](https://cli.github.com) signed in (`gh auth login`). No other dependencies.

```sh
gh extension install clockworksquirrel/gh-img
gh img --help
```

Or clone the repo and run `./gh-img` directly.

## What it uploads

- Images: PNG, JPEG, GIF, WebP (up to 10 MB)
- Videos: MP4, MOV, WebM (10 MB on free plans, 100 MB with `--assume-plan paid`)
- `--compress` makes a smaller H.264/AAC MP4 copy of an oversized video (needs `ffmpeg` and `ffprobe`)

## Usage

```sh
# Upload and print one Markdown line per file
gh img upload -R owner/repo screenshot.png demo.mp4

# Add a comment with the media
gh img comment -R owner/repo 42 before.png after.png --caption "Before and after"

# Append to an issue or PR body, or replace one section of it
gh img issue-edit -R owner/repo 42 recording.mp4 --section "Recording or screenshots"
gh img pr-edit -R owner/repo 7 diagram.png

# Open a new issue with the media
gh img issue-create -R owner/repo --title "Scrolling bug" bug.webm
```

Global flags: `--dry-run` (send nothing that changes state, show what would be sent), `--json` (one JSON envelope on stdout), `--config PATH`.

## Upload routes

- **token** (default when you can push to the repo): uses your `gh` token. No browser session needed.
- **web** (used automatically when you can't push, for example on someone else's repo): uses a GitHub web session. `gh img auth status` checks it and `gh img auth refresh` gets a fresh one through a sign-in command you configure. The session is read at run time from a secret source you choose (a command, the system keychain, or a prompt), held in memory, and saved only through a store command you configure (for example your password manager's CLI).
- **repo** (opt-in only): commits files to a public assets repository you name with `--assets-repo`. Files there are public; you must confirm with `--yes-public`.

Configuration lives in `~/.config/gh-img/config.json` (or `--config PATH`). Every command in it is an argv list, never a shell string.

## Python API

```python
import gh_img
gh_img.upload(["shot.png"], repo="owner/repo")
gh_img.comment("owner/repo", 42, ["demo.mp4"], caption="Repro")
```

Also `edit`, `create_issue`, `validate_file` and `auth_status`. Standard library only.

## Tests

```sh
python3 -m unittest tests.test_contract tests.test_carry_ins
```

The offline suite uses fakes only. `tests/live/run.py` is a guarded live suite that only runs against a private repository you own and allowlist in its config.

## License

MIT
