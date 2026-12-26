# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya
"""Read a local Kanhe node and check its backups. Linux, Python standard library only."""

from contextlib import contextmanager
from datetime import datetime, timezone
import http.client
import ipaddress
import json
import math
import os
import re
import ssl
import stat
import subprocess
import time
from urllib.parse import urlsplit


class ProbeError(Exception):
    """Safe to report. Never include a URL, token, child output or API body."""


class NodeUnusable(ProbeError):
    """The local health endpoint explicitly reported an unusable node."""


def require(condition, message):
    if not condition:
        raise ProbeError(message)


def uint(value, minimum=0):
    return type(value) is int and minimum <= value < 2**64


def digest(value):
    # The supported ledger hashes, SHA-256 and SM3, both use 32 bytes.
    return isinstance(value, str) and re.fullmatch("[a-f0-9]{64}", value) is not None


def decode_json(raw):
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), "duplicate JSON field")
        return obj

    def invalid(_):
        raise ProbeError("invalid JSON number")

    try:
        return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)
    except (ValueError, TypeError, RecursionError):
        raise ProbeError("invalid JSON") from None


def _credential_copy(fd, path, info):
    # systemd can use a per-user ACL on its read-only credential copy. The
    # ACL mask then appears as a group read bit in stat(2). Never accept
    # that mode on the operator's source file, other units or backups.
    return (os.fspath(path) == "/run/credentials/kanhe-monitor-node.service/token"
            and info.st_uid == info.st_gid == 0 and stat.S_IMODE(info.st_mode) == 0o440
            and bool(os.fstatvfs(fd).f_flag & os.ST_RDONLY))


@contextmanager
def _private_file(path, *, token=False):
    """Check the descriptor that will be read, including for CLI verification."""
    try:
        require(os.path.isabs(path), "expected an absolute file path")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            private = (info.st_uid in (0, os.geteuid())
                       and stat.S_IMODE(info.st_mode) in (0o400, 0o600))
            require(stat.S_ISREG(info.st_mode)
                    and (private or (token and _credential_copy(fd, path, info))),
                    "expected a private regular file owned by root or the service user")
            yield fd
        finally:
            os.close(fd)
    except (OSError, TypeError, ValueError):
        raise ProbeError("cannot read private file") from None


def _token(path):
    with _private_file(path, token=True) as fd:
        data = os.read(fd, 64)
    require(re.fullmatch(rb"kht_[A-Za-z0-9_-]{43}\n?", data), "invalid token file")
    return data.rstrip(b"\n").decode("ascii")


class Node:
    """Use a direct connection per request. No environment proxies or redirects."""

    def __init__(self, url, token_file, ca_file=None, timeout=5):
        try:
            require(isinstance(url, str) and url.isascii() and url.isprintable()
                    and not any(c in url for c in " @?#%\\"),
                    "invalid node URL")
            parsed = urlsplit(url)
            require(parsed.scheme in ("http", "https") and parsed.hostname
                    and parsed.path in ("", "/") and not parsed.netloc.endswith(":")
                    and parsed.port != 0, "expected an HTTP(S) origin")
            # Supplying the default port explicitly keeps HTTPConnection from
            # interpreting the last component of an IPv6 literal as the port.
            self.host = parsed.hostname
            self.port = parsed.port or (80 if parsed.scheme == "http" else 443)
            self.context = None
            if parsed.scheme == "http":
                require(ipaddress.ip_address(self.host).is_loopback and ca_file is None,
                        "plain HTTP requires a numeric loopback address and no CA file")
            else:
                # PROTOCOL_TLS_CLIENT checks the chain and hostname by default.
                self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                if ca_file is None:
                    self.context.load_default_certs()
                else:
                    self.context.load_verify_locations(cafile=ca_file)
            require(type(timeout) in (int, float) and math.isfinite(timeout) and timeout > 0,
                    "invalid node timeout")
            self.timeout = timeout
            self.token_file = token_file
        except (ValueError, TypeError, OSError, OverflowError):
            raise ProbeError("invalid node URL or TLS configuration") from None

    def get(self, path):
        require(path in ("/healthz", "/v1/status", "/metrics"), "unsupported node endpoint")
        headers = {}
        if path != "/healthz":
            headers["Authorization"] = "Bearer " + _token(self.token_file)
        try:
            if self.context is None:
                conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
            else:
                conn = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout,
                                                   context=self.context)
            try:
                # Keep TLS hostname checks and SNI, then inspect the connected
                # socket. A preliminary DNS lookup could resolve differently.
                conn.connect()
                conn.auto_open = False
                peer = conn.sock.getpeername()
                local = conn.sock.getsockname()
                require(ipaddress.ip_address(peer[0]).is_loopback
                        or (peer[0] == local[0] and peer[3:] == local[3:]),
                        "node endpoint must be on this host")
                conn.request("GET", path, headers=headers)
                with conn.getresponse() as response:
                    # A failed node refuses even authenticated status and metrics.
                    # Distinguish its explicit signal from an arbitrary 503 page.
                    if path == "/healthz" and response.status == 503:
                        if response.read(10) == b"unusable: ":
                            raise NodeUnusable("the node reports it is unusable")
                    require(response.status == 200, "node request did not return HTTP 200")
                    limit = 1024 * 1024
                    data = response.read(limit + 1)
                    require(len(data) <= limit and not response.length,
                            "incomplete or oversized node response")
                    return data
            finally:
                conn.close()
        except (OSError, ValueError, OverflowError, http.client.HTTPException):
            raise ProbeError("node request failed") from None

    def health(self):
        require(self.get("/healthz") == b"ok\n", "node health check failed")

    def status(self):
        body = decode_json(self.get("/v1/status"))
        require(isinstance(body, dict), "invalid node status")
        return body


def created_seconds(value):
    """Kanhe CLI timestamps are UTC and truncated to whole seconds."""
    try:
        fmt = "%Y-%m-%d %H:%M:%S UTC"
        dt = datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
        require(dt.strftime(fmt) == value, "invalid backup timestamp")
        return int(dt.timestamp())
    except (TypeError, ValueError, OverflowError, OSError):
        raise ProbeError("invalid backup timestamp") from None


def verify_backup(kanhe, path, ledger_id, max_age=None):
    """Replay a complete signed backup with the trusted CLI. No on-disk restore."""
    require(digest(ledger_id), "invalid expected ledger ID")
    require(max_age is None or uint(max_age, 1), "invalid maximum backup age")
    with _private_file(path) as fd:
        require(os.path.isabs(kanhe), "expected an absolute Kanhe CLI path")
        try:
            result = subprocess.run(
                [kanhe, "backup", "verify", f"/proc/self/fd/{fd}", "--json"],
                pass_fds=(fd,), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, check=True, timeout=120,
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        except (OSError, ValueError, subprocess.SubprocessError):
            raise ProbeError("backup verification failed") from None

    body = decode_json(result.stdout)
    require(isinstance(body, dict) and body.get("ok") is True and body.get("signed") is True,
            "expected a verified signed backup")
    require(body.get("ledger_id") == ledger_id, "backup belongs to another ledger")
    for field in ("skipped_entries", "skipped_files", "unknown_files"):
        require(uint(body.get(field)) and body[field] == 0, "incomplete or unknown backup content")
    head = body.get("head")
    require(isinstance(head, dict) and uint(head.get("size"), 1)
            and uint(body.get("entries")) and body["entries"] == head["size"]
            and digest(head.get("root"))
            and "checkpoint" in head, "invalid backup head")
    checkpoint = head["checkpoint"]
    if checkpoint is not None:
        require(isinstance(checkpoint, dict) and uint(checkpoint.get("size"), 1)
                and checkpoint["size"] <= head["size"] and digest(checkpoint.get("root"))
                and (checkpoint["size"] != head["size"] or checkpoint["root"] == head["root"]),
                "invalid backup checkpoint")
        created_seconds(checkpoint.get("timestamp"))
    age = int(time.time()) - created_seconds(body.get("created"))
    require(age >= 0 and (max_age is None or age <= max_age),
            "backup creation time outside the allowed window")
    return body
