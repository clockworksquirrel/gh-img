"""JSON configuration: lookup path, defaults and validation.

The tool reads ``~/.config/gh-img/config.json`` or a path given with
``--config PATH``. It never reads the current directory and never reads a
file inside the gh-img repository itself. Every command it runs from config
is an argv list, never a shell string.
"""

import json
import os
import re

from .errors import ValidationError

DEFAULT_PATH = "~/.config/gh-img/config.json"

REPO_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$")

KNOWN_KEYS = (
    "default_repo", "allow_public_assets", "assets_repo", "auth",
    "secret_source", "store", "repo", "allowlist", "live_status_repo", "live",
)
LIVE_ARGV_KEYS = ("store_lookup", "store_dry_run", "browser_start", "browser_stop")
SECRET_SOURCE_TYPES = ("command", "keychain", "prompt")
AUTH_COMMAND_KEYS = ("username_command", "password_command", "totp_command",
                     "verification_code_command")


def package_root():
    """The directory holding the gh_img package (the repository root)."""
    return os.path.dirname(os.path.dirname(os.path.realpath(__file__)))


def _usage(msg, next_line=None):
    return ValidationError("usage", msg, next=next_line or "fix the configuration file and run the command again")


def valid_repo(value):
    return isinstance(value, str) and bool(REPO_RE.match(value)) and ".." not in value


def _argv(value, where):
    if not isinstance(value, list) or not value or not all(isinstance(a, str) and a for a in value):
        raise _usage("%s must be a non-empty list of strings (an argv list, never a shell string)" % where)
    return list(value)


class Config(object):
    def __init__(self, data, path):
        self.data = data
        self.path = path

    def get(self, key, default=None):
        return self.data.get(key, default)

    @property
    def default_repo(self):
        return self.data.get("default_repo")

    @property
    def allow_public_assets(self):
        return self.data.get("allow_public_assets") is True

    @property
    def assets_repo(self):
        return self.data.get("assets_repo")

    @property
    def secret_source(self):
        return self.data.get("secret_source")

    @property
    def store(self):
        return self.data.get("store")

    @property
    def auth(self):
        return self.data.get("auth") or {}

    @property
    def refresh(self):
        return self.auth.get("refresh")


def _validate(data):
    if not isinstance(data, dict):
        raise _usage("the configuration file must hold a JSON object")
    for key in data:
        if key not in KNOWN_KEYS:
            raise _usage("unknown configuration key %r" % key)
    for key in ("default_repo", "assets_repo", "repo", "live_status_repo"):
        if key in data and data[key] is not None and not valid_repo(data[key]):
            raise _usage("configuration key %s must look like owner/name" % key)
    if "allow_public_assets" in data and not isinstance(data["allow_public_assets"], bool):
        raise _usage("configuration key allow_public_assets must be true or false")
    if "allowlist" in data:
        al = data["allowlist"]
        if not isinstance(al, list) or not all(valid_repo(x) for x in al):
            raise _usage("configuration key allowlist must be a list of owner/name strings")
    live = data.get("live")
    if live is not None:
        if not isinstance(live, dict):
            raise _usage("live must be a JSON object (live-test wiring only)")
        for k, v in live.items():
            if k in LIVE_ARGV_KEYS:
                _argv(v, "live.%s" % k)
            elif k == "frames_dir":
                if not isinstance(v, str) or not v:
                    raise _usage("live.frames_dir must be a path string")
            else:
                raise _usage("unknown live key %r" % k)
    src = data.get("secret_source")
    if src is not None:
        if not isinstance(src, dict) or src.get("type") not in SECRET_SOURCE_TYPES:
            raise _usage("secret_source.type must be one of: command, keychain, prompt",
                         "set secret_source to a command, keychain or prompt source")
        if src["type"] == "command":
            _argv(src.get("argv"), "secret_source.argv")
        elif src["type"] == "keychain":
            for k in ("service", "account"):
                if not isinstance(src.get(k), str) or not src.get(k):
                    raise _usage("secret_source.%s must be a non-empty string for a keychain source" % k)
    store = data.get("store")
    if store is not None:
        if not isinstance(store, dict) or store.get("type") != "command":
            raise _usage("store.type must be command; a keychain store would put the value in argv",
                         "configure a command store that reads the value on stdin")
        _argv(store.get("argv"), "store.argv")
    auth = data.get("auth")
    if auth is not None:
        if not isinstance(auth, dict):
            raise _usage("auth must be a JSON object")
        for k in auth:
            if k not in ("refresh",) + AUTH_COMMAND_KEYS:
                raise _usage("unknown auth key %r" % k)
        for k in AUTH_COMMAND_KEYS:
            if k in auth:
                _argv(auth[k], "auth.%s" % k)
        ref = auth.get("refresh")
        if ref is not None:
            if not isinstance(ref, dict) or ref.get("type") not in ("command", "signin"):
                raise _usage("auth.refresh.type must be command or signin")
            if ref["type"] == "command":
                _argv(ref.get("argv"), "auth.refresh.argv")
            else:
                for k in ("interpreter", "cdp_endpoint", "attach_script"):
                    if not isinstance(ref.get(k), str) or not ref.get(k):
                        raise _usage("auth.refresh.%s must be set for a signin entry" % k)
    return data


def _inside(path, root):
    path = os.path.realpath(path)
    root = os.path.realpath(root)
    return path == root or path.startswith(root + os.sep)


def load(path=None):
    """Load the config. A missing default file means an empty config."""
    explicit = path is not None
    if explicit:
        full = os.path.abspath(os.path.expanduser(path))
        if _inside(full, package_root()):
            raise ValidationError(
                "usage", "refusing to read a config file inside the gh-img repository",
                next="keep your config outside the repository, for example at %s" % DEFAULT_PATH)
        if not os.path.isfile(full):
            raise ValidationError("usage", "config file not found: %s" % full,
                                  next="check the --config path")
    else:
        full = os.path.expanduser(DEFAULT_PATH)
        if not os.path.isfile(full):
            return Config({}, None)
        if _inside(full, package_root()):
            raise ValidationError("usage", "refusing to read a config file inside the gh-img repository",
                                  next="move the config outside the repository")
    try:
        with open(full, "rb") as fh:
            raw = fh.read()
        data = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError) as e:
        raise ValidationError("usage", "cannot read config %s: %s" % (full, type(e).__name__),
                              next="fix the JSON in the config file")
    return Config(_validate(data), full)
