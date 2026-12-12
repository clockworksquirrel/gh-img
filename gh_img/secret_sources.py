"""Pluggable secret sources and stores.

Sources: ``command`` (an argv whose stdout is the value), ``keychain``
(macOS ``security find-generic-password -w``, fetch only) and ``prompt``
(getpass, TTY only). There is no default source. Environment variables,
files, cookie stores and command-line flags are never accepted.

Store: ``command`` only. The value goes to the child's stdin and nowhere
else; the child's stdout is read and discarded and its stderr is redacted
before any part of it is used.
"""

import getpass
import os
import sys

from . import transport
from .errors import RouteUnavailable, StoreFailed
from .redact import PLACEHOLDER, REDACTOR, Secret

SECRET_TIMEOUT = 30.0
MAX_VALUE_BYTES = 4096


class SecretSource(object):
    def fetch(self, key):
        raise NotImplementedError


class SecretStore(object):
    def store(self, key, value):
        raise NotImplementedError


def parse_value(raw, what):
    """One non-empty value, at most one trailing newline, at most 4096 bytes."""
    if raw:
        REDACTOR.register(raw)
        for piece in raw.split(b"\n"):
            REDACTOR.register(piece.strip(b"\r"))
    if len(raw) > MAX_VALUE_BYTES + 1 or (len(raw) > MAX_VALUE_BYTES and not raw.endswith(b"\n")):
        raise RouteUnavailable("secret_source_failed",
                               "%s printed more than %d bytes; refusing to truncate it" % (what, MAX_VALUE_BYTES),
                               next="make the configured command print only the value")
    value = raw[:-1] if raw.endswith(b"\n") else raw
    if value.endswith(b"\r"):
        value = value[:-1]
    if not value:
        raise RouteUnavailable("secret_source_failed", "%s printed nothing" % what,
                               next="check the configured command and the item it reads")
    if b"\n" in value or b"\r" in value:
        raise RouteUnavailable("secret_source_failed", "%s printed more than one line" % what,
                               next="make the configured command print only the value, on one line")
    if len(value) > MAX_VALUE_BYTES:
        raise RouteUnavailable("secret_source_failed",
                               "%s printed more than %d bytes; refusing to truncate it" % (what, MAX_VALUE_BYTES),
                               next="make the configured command print only the value")
    try:
        text = value.decode("utf-8")
    except UnicodeDecodeError:
        raise RouteUnavailable("secret_source_failed", "%s printed bytes that are not text" % what,
                               next="check the configured command")
    return Secret(text)


class CommandSource(SecretSource):
    def __init__(self, argv, what="the configured secret command", timeout=SECRET_TIMEOUT):
        self.argv = list(argv)
        self.what = what
        self.timeout = timeout

    def fetch(self, key=None):
        res = transport.child(self.argv, timeout=self.timeout)
        out = res.stdout
        if out:
            REDACTOR.register(out)
        if res.timed_out:
            raise RouteUnavailable("secret_source_failed", "%s timed out after %d seconds" % (self.what, self.timeout),
                                   next="check the configured command")
        if res.returncode != 0:
            raise RouteUnavailable("secret_source_failed", "%s exited with status %s" % (self.what, res.returncode),
                                   next="check the configured command and the item it reads")
        return parse_value(out, self.what)


class KeychainSource(SecretSource):
    def __init__(self, service, account):
        self.service = service
        self.account = account

    def fetch(self, key=None):
        argv = ["/usr/bin/security", "find-generic-password", "-s", self.service, "-a", self.account, "-w"]
        return CommandSource(argv, what="the keychain lookup").fetch(key)


class PromptSource(SecretSource):
    def __init__(self, label="web session cookie"):
        self.label = label

    def fetch(self, key=None):
        if not (sys.stdin.isatty() and sys.stderr.isatty()):
            raise RouteUnavailable("prompt_needs_tty", "the prompt source needs a terminal",
                                   next="configure a command or keychain source for non-interactive use")
        value = getpass.getpass("%s: " % self.label)
        if not value:
            raise RouteUnavailable("secret_source_failed", "nothing was entered", next="enter the value")
        return Secret(value)


class CommandStore(SecretStore):
    def __init__(self, argv, timeout=SECRET_TIMEOUT):
        self.argv = list(argv)
        self.timeout = timeout

    def store(self, key, value):
        # Reveal site: the store pipe. The value goes to stdin only.
        res = transport.child(self.argv, input=value.reveal().encode("utf-8"), timeout=self.timeout)
        # stdout is read and discarded. stderr loses the exact value first
        # (at any length), then everything the Redactor knows.
        err = res.stderr.decode("utf-8", "replace")
        if value.reveal():
            err = err.replace(value.reveal(), PLACEHOLDER)
        err = REDACTOR.redact(err).strip()
        if res.timed_out:
            raise StoreFailed("store_failed",
                              "the store command did not confirm within %d seconds; it was stopped, but it may "
                              "already have saved the new session" % int(self.timeout),
                              next="run gh-img auth status to see which session is saved before refreshing again")
        if res.returncode != 0:
            detail = err.splitlines()[-1] if err else "no diagnostics"
            raise StoreFailed("store_failed", "the store command reported a failure (exit %s): %s" % (
                res.returncode, detail[:300]),
                next="check the configured store command, then run gh-img auth status to see which session is saved")
        return True


def source_from_config(cfg):
    src = cfg.secret_source
    if not src:
        raise RouteUnavailable("secret_source_missing", "no secret source is configured",
                               next="set secret_source in the config file to a command, keychain or prompt source")
    t = src.get("type")
    if t == "command":
        return CommandSource(src["argv"])
    if t == "keychain":
        return KeychainSource(src["service"], src["account"])
    if t == "prompt":
        return PromptSource()
    raise RouteUnavailable("secret_source_missing", "unsupported secret source type", next="fix secret_source in config")


def store_from_config(cfg):
    st = cfg.store
    if not st:
        raise StoreFailed("store_failed", "no store is configured, so a refreshed session cannot be saved",
                          next="set store in the config file to a command that reads the value on stdin")
    return CommandStore(st["argv"])
