#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""NetGuard Watch v1 real-HTTP load, fault-matrix and acceptance-precheck tool (Task 15).

本工具只做真实 HTTP：每台设备独立 keyId/secret、真实 NGREQ1/NGRSP1 HMAC、
新鲜 nonce/requestId、真实 durable replay。绝不用内存对象替代 HTTP，不落盘任何 secret。

用法（Windows 本机预检 / Kylin 目标机同一脚本 python3）:
  py tests/ng_watch_load.py --mode watch --devices 50 --duration 60 --output <isolated-report.json>
  py tests/ng_watch_load.py --mode self-check --devices 20 --duration 45 --output <report.json>
  py tests/ng_watch_load.py --mode version-fallback --devices 50 --duration 120 --mutate-at 30 --output <r.json>
  py tests/ng_watch_load.py --mode sync204 --devices 50 --output <r.json>
  py tests/ng_watch_load.py --mode fault --devices 100 --server-cmd "<start cmd>" --server-data-root <dir> --output <r.json>
  py tests/ng_watch_load.py --mode storm --devices 100 --duration 120 --output <r.json>
  py tests/ng_watch_load.py --mode limit429 --devices 6001 --output <r.json>          # 目标硬件规模
  py tests/ng_watch_load.py --mode cold-start --devices 5000 --server-cmd "<cmd>" --server-data-root <fresh dir> --output <r.json>

退出码: 0 = 通过; 2 = 输入校验或预检失败(未满足项写明, 绝不写成容量通过);
        3 = 阈值/校验失败; 4 保留。

报告(JSON): meta / preflight / scenarios / checks / counters / latency_ms / resources /
final_tuples / thresholds / not_run / verdict。采集 pending、scheduler lag、线程、ThreadPool、
GC、内存、fd 或平台等价(Windows 句柄数 / Linux /proc fd)、延迟与最终 applied tuple；
不采集屏幕像素或明文敏感内容，secret 只存在于进程内存。

边界（如实记录，不冒充现场通过）：
  - 本机(非目标麒麟 ARM64)运行只是预检；spec 15 容量门槛在 thresholds 中标记
    observed_only 或 not_run，绝不标记 pass。
  - 未执行的场景进入 not_run 并写明原因。
"""

import argparse
import asyncio
import base64
import ctypes
import hashlib
import hmac as hmac_mod
import json
import os
import platform
import random
import socket
import struct
import subprocess
import sys
import threading
import time
import unicodedata
from urllib.parse import quote

TOOL_VERSION = "1.0"
PATH_WATCH = "/api/policy/watch"
PATH_VERSION = "/api/policy/version"
PATH_FULL_POLICY = "/api/policy"
PATH_REBIND = "/api/devices/rebind"
WATCH_TIMEOUT_DEFAULT_MS = 28000
MIN_WATCH_TIMEOUT_MS = 25000
MAX_WATCH_TIMEOUT_MS = 30000
RECV_LIMIT = 5 * 1024 * 1024  # > the 4 MiB wire bound + slack; a bigger body is invalid

EXIT_OK = 0
EXIT_PREFLIGHT = 2
EXIT_GATE = 3


def utc_iso_ms(now=None):
    """The strict YYYY-MM-DDTHH:mm:ss.sssZ wire timestamp (UTC)."""
    if now is None:
        now = time.time()
    whole = int(now)
    frac = int(round((now - whole) * 1000.0))
    if frac > 999:
        whole += 1
        frac = 0
    st = time.gmtime(whole)
    return "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ" % (
        st.tm_year, st.tm_mon, st.tm_mday, st.tm_hour, st.tm_min, st.tm_sec, frac)


def nfc(text):
    return unicodedata.normalize("NFC", text if text is not None else "")


def casefold_norm(text):
    return unicodedata.normalize("NFC", nfc(text).lower())


def _fields_to_bytes(prefix, fields):
    out = bytearray(prefix.encode("ascii"))
    for name, value in fields:
        data = value.encode("utf-8")
        out += name.encode("ascii")
        out += b"="
        out += str(len(data)).encode("ascii")
        out += b":"
        out += data
        out += b"\n"
    return bytes(out)


def canonical_request_bytes(method, path, device_id, hostname, username, session_id,
                            logon_id, identity_generation, policy_id, effective_rev,
                            effective_hash, timeout_ms, client_watch_id, request_id,
                            request_seq, key_id, timestamp, nonce, body):
    """NGREQ1 exactly as WatchV1Canonical.RequestBytes (spec 6.2 / 14.1)."""
    fields = [
        ("method", nfc(method)),
        ("path", nfc(path)),
        ("watchVersion", "1"),
        ("deviceId", nfc(device_id)),
        ("hostname", casefold_norm(hostname)),
        ("username", casefold_norm(username)),
        ("sessionId", str(session_id)),
        ("logonId", str(logon_id)),
        ("identityGeneration", str(identity_generation)),
        ("policyId", nfc(policy_id)),
        ("effectiveRev", str(effective_rev)),
        ("effectiveHash", nfc(effective_hash)),
        ("timeoutMs", str(timeout_ms if path == PATH_WATCH else 0)),
        ("clientWatchId", nfc(client_watch_id)),
        ("requestId", nfc(request_id)),
        ("requestSeq", str(request_seq)),
        ("keyId", nfc(key_id)),
        ("timestamp", nfc(timestamp)),
        ("nonce", nfc(nonce)),
        ("bodySha256", hashlib.sha256(body if body is not None else b"").hexdigest()),
    ]
    return _fields_to_bytes("NGREQ1\n", fields)


def canonical_response_bytes(status, path, request_id, nonce, client_watch_id,
                             identity_generation, server_time_utc, policy_id,
                             effective_rev, effective_hash, error_code,
                             retry_after_ms, body):
    """NGRSP1 exactly as WatchV1Canonical.ResponseBytes (spec 6.3)."""
    fields = [
        ("status", str(status).zfill(3)),
        ("path", nfc(path)),
        ("requestId", nfc(request_id)),
        ("nonce", nfc(nonce)),
        ("clientWatchId", nfc(client_watch_id)),
        ("identityGeneration", str(identity_generation)),
        ("serverTimeUtc", nfc(server_time_utc)),
        ("policyId", nfc(policy_id)),
        ("effectiveRev", str(effective_rev)),
        ("effectiveHash", nfc(effective_hash)),
        ("errorCode", nfc(error_code)),
        ("retryAfterMs", str(retry_after_ms)),
        ("bodySha256", hashlib.sha256(body if body is not None else b"").hexdigest()),
    ]
    return _fields_to_bytes("NGRSP1\n", fields)


def hmac_sha256_b64(secret, data):
    return base64.b64encode(hmac_mod.new(secret, data, hashlib.sha256).digest()).decode("ascii")


def new_hex32():
    return os.urandom(16).hex()


class LatencyHistogram(object):
    """Bucketed latency histogram for percentiles: 1 ms buckets to 200 ms, then
    10 ms buckets to 1 s, 100 ms buckets to 10 s, 1 s buckets to 300 s (long-poll
    204s legitimately sit at the request deadline, so the tail must stay readable)."""

    def __init__(self):
        self.count = 0
        self.total = 0.0
        self.min_val = None
        self.max_val = 0.0
        self.buckets = {}

    @staticmethod
    def bucket_key(ms):
        if ms <= 200.0:
            return int(ms)
        if ms <= 1000.0:
            return 200 + int((ms - 200) / 10.0) * 10
        if ms <= 10000.0:
            return 1000 + int((ms - 1000) / 100.0) * 100
        return 10000 + int((ms - 10000) / 1000.0) * 1000

    def add(self, ms):
        if ms < 0:
            ms = 0.0
        self.count += 1
        self.total += ms
        if self.min_val is None or ms < self.min_val:
            self.min_val = ms
        if ms > self.max_val:
            self.max_val = ms
        key = self.bucket_key(ms)
        self.buckets[key] = self.buckets.get(key, 0) + 1

    def percentile(self, p):
        if self.count == 0:
            return None
        target = self.count * p
        acc = 0
        for key in sorted(self.buckets):
            acc += self.buckets[key]
            if acc >= target:
                return float(key)
        return float(max(self.buckets))

    def to_json(self):
        return {
            "n": self.count,
            "avg_ms": round(self.total / self.count, 2) if self.count else None,
            "p50_ms": self.percentile(0.50),
            "p95_ms": self.percentile(0.95),
            "p99_ms": self.percentile(0.99),
            "max_ms": round(self.max_val, 2) if self.count else None,
        }


class HttpError(Exception):
    def __init__(self, kind, detail=""):
        Exception.__init__(self, "%s: %s" % (kind, detail))
        self.kind = kind
        self.detail = detail


class HttpResponse(object):
    def __init__(self, status, headers, body, elapsed_ms):
        self.status = status
        self.headers = headers
        self.body = body
        self.elapsed_ms = elapsed_ms

    def header(self, name):
        return self.headers.get(name.lower())


class HttpTransport(object):
    """Minimal real HTTP/1.1 client over asyncio streams (std-lib only).

    Default matches the production wire (WatchV1HttpWebRequestWire: KeepAlive=false):
    one connection per request. --keep-alive reuses one connection per actor.
    Cancellation (asyncio task cancel) closes the socket - a REAL client abort.
    """

    def __init__(self, host, port, keep_alive=False):
        self.host = host
        self.port = port
        self.keep_alive = keep_alive
        self._conn = None
        self._lock = threading.Lock()
        self.open_sockets = 0

    def _note_open(self, delta):
        with self._lock:
            self.open_sockets += delta

    async def _connect(self, timeout):
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.host, self.port), timeout)
        except Exception as ex:
            raise HttpError("connect_failed", "%s" % (ex,))
        self._note_open(1)
        return reader, writer

    async def _close(self, writer):
        try:
            writer.close()
        except Exception:
            pass
        try:
            await writer.wait_closed()
        except Exception:
            pass
        self._note_open(-1)

    async def abort_open(self):
        """Hard-close the persistent connection (RST), if one is being kept alive."""
        if self._conn is not None:
            _reader, writer = self._conn
            self._conn = None
            try:
                sock = writer.get_extra_info("socket")
                if sock is not None:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            except Exception:
                pass
            await self._close(writer)
            return True
        return False

    async def request(self, method, path, headers=None, body=None, timeout=35.0):
        t0 = time.monotonic()
        headers = headers or {}
        body = body or b""
        if self.keep_alive and self._conn is not None:
            conn = self._conn
            self._conn = None
        else:
            conn = await self._connect(timeout)
        reader, writer = conn
        try:
            lines = ["%s %s HTTP/1.1" % (method, path),
                     "Host: %s:%d" % (self.host, self.port)]
            for name, value in headers.items():
                lines.append("%s: %s" % (name, value))
            lines.append("Content-Length: %d" % len(body))
            if not self.keep_alive:
                lines.append("Connection: close")
            writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
            if body:
                writer.write(body)
            await writer.drain()
            status_line = await asyncio.wait_for(reader.readline(), timeout)
            if not status_line:
                raise HttpError("empty_response", "no status line")
            parts = status_line.decode("latin-1", "replace").strip().split(" ", 2)
            if len(parts) < 2 or not parts[1].isdigit():
                raise HttpError("bad_status_line", status_line[:120])
            status = int(parts[1])
            hdrs = {}
            while True:
                line = await asyncio.wait_for(reader.readline(), timeout)
                if not line or line in (b"\r\n", b"\n"):
                    break
                text = line.decode("latin-1", "replace").rstrip("\r\n")
                if ":" in text:
                    name, value = text.split(":", 1)
                    hdrs[name.strip().lower()] = value.strip()
            length = hdrs.get("content-length")
            if length is not None:
                remaining = int(length)
                chunks = []
                got = 0
                while remaining > 0:
                    chunk = await asyncio.wait_for(reader.read(min(remaining, 65536)), timeout)
                    if not chunk:
                        raise HttpError("truncated_body", "%d bytes missing" % remaining)
                    chunks.append(chunk)
                    got += len(chunk)
                    remaining -= len(chunk)
                    if got > RECV_LIMIT:
                        raise HttpError("body_too_large", ">%d bytes" % RECV_LIMIT)
                resp_body = b"".join(chunks)
            else:
                resp_body = await asyncio.wait_for(reader.read(RECV_LIMIT), timeout)
            elapsed = (time.monotonic() - t0) * 1000.0
            keep = (self.keep_alive and length is not None
                    and hdrs.get("connection", "").lower().find("keep-alive") >= 0)
            if keep:
                self._conn = (reader, writer)
            else:
                await self._close(writer)
            return HttpResponse(status, hdrs, resp_body, elapsed)
        except HttpError:
            await self._close(writer)
            raise
        except asyncio.TimeoutError:
            await self._close(writer)
            raise HttpError("timeout", "io deadline")
        except asyncio.CancelledError:
            # a REAL client abort: close the socket hard and propagate the cancel
            try:
                sock = writer.get_extra_info("socket")
                if sock is not None:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            except Exception:
                pass
            await self._close(writer)
            raise
        except Exception as ex:
            await self._close(writer)
            raise HttpError("network_failed", "%s" % (ex,))


class DeviceCredential(object):
    def __init__(self, device_id, key_id, secret):
        self.device_id = device_id
        self.key_id = key_id
        self.secret = secret  # bytes, >= 256 bit, never written anywhere


class Attempt(object):
    def __init__(self, request_id, nonce, request_seq, identity_generation):
        self.request_id = request_id
        self.nonce = nonce
        self.request_seq = request_seq
        # the generation the request was SIGNED with - a response completing a
        # superseded attempt (e.g. a rebind cancelled its pending watch) carries the
        # attempt's generation, not the actor's CURRENT one (spec 7.3 stale-drop rule)
        self.identity_generation = identity_generation


class Counters(object):
    def __init__(self):
        self.lock = threading.Lock()
        self.by_status = {}
        self.by_kind = {}
        self.errors = {}
        self.invalid = {}
        self.reconnects = 0
        self.network_failures = 0
        self.timeouts = 0
        self.aborts = 0
        self.stale_409 = 0
        self.stale_drops = 0

    def status(self, status, path):
        with self.lock:
            key = str(status)
            self.by_status[key] = self.by_status.get(key, 0) + 1
            bucket = self.by_kind.setdefault(path, {})
            bucket[key] = bucket.get(key, 0) + 1

    def error(self, kind):
        with self.lock:
            self.errors[kind] = self.errors.get(kind, 0) + 1

    def invalid_resp(self, reason):
        with self.lock:
            self.invalid[reason] = self.invalid.get(reason, 0) + 1

    def stale_drop(self):
        with self.lock:
            self.stale_drops = getattr(self, "stale_drops", 0) + 1

    def snapshot(self):
        with self.lock:
            return {
                "by_status": dict(self.by_status),
                "by_kind": {k: dict(v) for k, v in self.by_kind.items()},
                "errors": dict(self.errors),
                "invalid": dict(self.invalid),
                "reconnects": self.reconnects,
                "network_failures": self.network_failures,
                "timeouts": self.timeouts,
                "aborts": self.aborts,
                "stale_409": self.stale_409,
                "stale_drops": self.stale_drops,
            }


INVALID_SAMPLES = []  # first raw invalid-response captures (bounded) for diagnosis


class DeviceActor(object):
    """One simulated device: per-device identity, credentials, watch state, transport."""

    def __init__(self, cred, client_watch_id, counters, timeout_ms, args, lat_watch):
        self.cred = cred
        self.client_watch_id = client_watch_id
        self.counters = counters
        self.timeout_ms = timeout_ms
        self.args = args
        self.lat_watch = lat_watch
        self.session_id = 0
        self.logon_id = 0
        self.identity_generation = 1
        self.applied = {"policyId": "", "rev": 0, "hash": ""}
        self.transport = HttpTransport(args.host, args.port, keep_alive=args.keep_alive)
        self.request_seq = 0
        self.backoff = 0
        self.valid_responses = 0
        self.last_change_at = None
        self.had_failure = False
        self.recovered_at = None
        self.reconnect_after_recovery_ms = None

    def next_attempt(self):
        self.request_seq += 1
        return Attempt(new_hex32(), new_hex32(), self.request_seq, self.identity_generation)

    def _build_signed(self, method, path, attempt, body, tuple_vals=None, timeout_ms=None,
                      sign_secret=None):
        """Builds (query_or_path, headers) with ONE timestamp shared by canonical+header.
        sign_secret overrides the signing key ONLY for the negative probes."""
        t = tuple_vals or self.applied
        ts = utc_iso_ms()
        canonical = canonical_request_bytes(
            method, path, self.cred.device_id, self.cred.device_id.lower(), "",
            self.session_id, self.logon_id, self.identity_generation,
            t["policyId"], t["rev"], t["hash"],
            timeout_ms if timeout_ms else self.timeout_ms,
            self.client_watch_id, attempt.request_id, attempt.request_seq,
            self.cred.key_id, ts, attempt.nonce, body)
        headers = {
            "X-NetGuard-Key-Id": self.cred.key_id,
            "X-NetGuard-Timestamp": ts,
            "X-NetGuard-Nonce": attempt.nonce,
            "X-NetGuard-Signature": hmac_sha256_b64(sign_secret or self.cred.secret, canonical),
        }
        if body:
            headers["Content-Type"] = "application/json; charset=utf-8"
        if method == "GET":
            fields = [
                ("watchVersion", "1"),
                ("deviceId", self.cred.device_id),
                ("hostname", self.cred.device_id.lower()),
                ("username", ""),
                ("sessionId", str(self.session_id)),
                ("logonId", str(self.logon_id)),
                ("identityGeneration", str(self.identity_generation)),
                ("policyId", t["policyId"]),
                ("effectiveRev", str(t["rev"])),
                ("effectiveHash", t["hash"]),
            ]
            if path == PATH_WATCH:
                fields.append(("timeoutMs", str(timeout_ms if timeout_ms else self.timeout_ms)))
            fields += [("clientWatchId", self.client_watch_id),
                       ("requestId", attempt.request_id),
                       ("requestSeq", str(attempt.request_seq))]
            target = path + "?" + "&".join(
                "%s=%s" % (quote(k, safe=""), quote(v, safe="")) for k, v in fields)
        else:
            target = path
        return target, headers

    def build_signed_post(self, path, attempt, body, tuple_vals=None):
        return self._build_signed("POST", path, attempt, body, tuple_vals)

    async def v1_get(self, path, timeout=None, tuple_vals=None, timeout_ms=None):
        """One authenticated GET (watch/version/full-policy). Returns (resp, attempt)."""
        attempt = self.next_attempt()
        query, headers = self._build_signed("GET", path, attempt, b"",
                                           tuple_vals=tuple_vals, timeout_ms=timeout_ms)
        wire_timeout = (timeout_ms if timeout_ms else self.timeout_ms) + 7000
        resp = await self.transport.request(
            "GET", query, headers=headers,
            timeout=(timeout if timeout else wire_timeout / 1000.0))
        return resp, attempt

    def validate_response(self, resp, attempt, path):
        reason = self._validate_response_impl(resp, attempt, path)
        if reason is not None:
            self._capture_invalid(resp, attempt, path, reason)
        return reason

    def _capture_invalid(self, resp, attempt, path, reason):
        if len(INVALID_SAMPLES) < 8:
            INVALID_SAMPLES.append({
                "reason": reason,
                "path": path,
                "status": resp.status,
                "actor_generation": self.identity_generation,
                "attempt_id": attempt.request_id,
                "attempt_seq": attempt.request_seq,
                "headers": {k: v for k, v in resp.headers.items()
                            if k.startswith("x-netguard")},
                "body_head": (resp.body or b"")[:160].decode("utf-8", "replace"),
            })

    def _validate_response_impl(self, resp, attempt, path):
        """Verify the NGRSP1 signature and correlation. Returns an error reason or None.

        Correlation is checked FIRST (spec 6.4): a response whose requestId/nonce/
        clientWatchId do not match THIS attempt is a STALE DROP whatever its status -
        e.g. the 409 a rebind sends to cancel this attempt's pending (it echoes the
        REBIND's correlation, so it can never verify against this attempt's canonical).
        """
        self.counters.status(resp.status, path)
        signature = resp.header("X-NetGuard-Signature")
        if not signature:
            return "unsigned"
        body = resp.body or b""
        request_id = resp.header("X-NetGuard-Request-Id")
        nonce = resp.header("X-NetGuard-Nonce")
        client_watch_id = resp.header("X-NetGuard-Client-Watch-Id")
        if not request_id or not nonce or not client_watch_id:
            return "echo_header"
        if (request_id != attempt.request_id or nonce != attempt.nonce
                or client_watch_id != self.client_watch_id):
            self.counters.stale_drop()
            return "stale_drop"
        error_code = ""
        if resp.status not in (200, 204):
            try:
                error_code = json.loads(body.decode("utf-8", "replace")).get("errorCode", "") or ""
            except Exception:
                error_code = ""
        canonical = canonical_response_bytes(
            resp.status, path,
            request_id, nonce, client_watch_id,
            resp.header("X-NetGuard-Identity-Generation") or "",
            resp.header("X-NetGuard-Server-Time") or "",
            resp.header("X-NetGuard-Policy-Id") or "",
            resp.header("X-NetGuard-Effective-Rev") or "0",
            resp.header("X-NetGuard-Effective-Hash") or "",
            error_code, 0, body)
        expected = hmac_sha256_b64(self.cred.secret, canonical)
        if not hmac_mod.compare_digest(signature, expected):
            return "signature_invalid"
        try:
            gen = int(resp.header("X-NetGuard-Identity-Generation") or "")
        except ValueError:
            return "identity_generation_header"
        if gen != attempt.identity_generation:
            return "identity_generation_header"
        return None

    def read_tuple(self, resp):
        try:
            rev = int(resp.header("X-NetGuard-Effective-Rev") or "0")
        except ValueError:
            return None
        return {
            "policyId": resp.header("X-NetGuard-Policy-Id") or "",
            "rev": rev,
            "hash": resp.header("X-NetGuard-Effective-Hash") or "",
        }


class AdminClient(object):
    def __init__(self, host, port, user, password):
        self.host = host
        self.port = port
        self.user = user
        self.password = password
        self.token = None
        self.transport = HttpTransport(host, port, keep_alive=False)

    async def _request(self, method, path, body=None, auth=True, timeout=10.0):
        headers = {"Content-Type": "application/json; charset=utf-8"}
        if auth and self.token:
            headers["X-Admin-Token"] = self.token
        resp = await self.transport.request(
            method, path, headers=headers,
            body=(json.dumps(body).encode("utf-8") if body is not None else b""),
            timeout=timeout)
        return resp

    async def login(self):
        resp = await self._request("POST", "/api/login",
                                   {"user": self.user, "password": self.password}, auth=False)
        if resp.status != 200:
            raise HttpError("admin_login_failed", "status=%d body=%s"
                            % (resp.status, (resp.body or b"")[:200]))
        data = json.loads(resp.body.decode("utf-8"))
        self.token = data.get("token")
        if not self.token:
            raise HttpError("admin_login_failed", "no token in response")
        return self.token

    async def probe_public(self):
        version = await self.transport.request("GET", "/api/version", timeout=8.0)
        features = await self.transport.request("GET", "/api/version.features", timeout=8.0)
        return version, features

    async def watch_status(self):
        resp = await self._request("GET", "/api/watch/status")
        if resp.status != 200:
            raise HttpError("watch_status_failed", "status=%d" % resp.status)
        return json.loads(resp.body.decode("utf-8"))

    async def provision(self, cred):
        resp = await self._request("POST", "/api/watch/devices", {
            "deviceId": cred.device_id,
            "keyId": cred.key_id,
            "secretHex": cred.secret.hex(),
        })
        if resp.status != 200:
            raise HttpError("provision_failed", "device=%s status=%d body=%s"
                            % (cred.device_id, resp.status, (resp.body or b"")[:200]))
        return True

    async def policy_update(self, template):
        resp = await self._request("POST", "/api/policy/update", {"template": template}, timeout=30.0)
        if resp.status != 200:
            raise HttpError("policy_update_failed", "status=%d" % resp.status)
        return True

    async def issue_rebind_approval(self, device_id, endpoint, ttl_ms=60000):
        resp = await self._request("POST", "/api/watch/rebind-approval", {
            "deviceId": device_id, "allowedEndpoint": endpoint, "ttlMs": ttl_ms})
        if resp.status != 200:
            raise HttpError("approval_failed", "status=%d body=%s"
                            % (resp.status, (resp.body or b"")[:200]))
        return json.loads(resp.body.decode("utf-8"))


class ServerProc(object):
    """Optional managed isolated-server lifecycle (--server-cmd + --server-data-root),
    used by the fault/cold-start modes. NG_DATA_ROOT is set to the isolated root and
    kill() terminates only this process."""

    def __init__(self, args):
        self.args = args
        self.proc = None
        base = os.path.dirname(os.path.abspath(args.output)) if args.output else os.getcwd()
        self.log_path = args.server_log or os.path.join(base, "server-stdout.log")

    def start(self):
        env = dict(os.environ)
        if self.args.server_data_root:
            env["NG_DATA_ROOT"] = self.args.server_data_root
        log = open(self.log_path, "ab")
        # the operator-provided --server-cmd is split into an argv list (no shell) so a
        # quoted path with spaces works without shell metacharacters
        import shlex
        try:
            argv = shlex.split(self.args.server_cmd, posix=(platform.system() != "Windows"))
        except ValueError:
            argv = self.args.server_cmd.split()
        self.proc = subprocess.Popen(argv, env=env, stdout=log, stderr=subprocess.STDOUT)
        return self.proc

    async def wait_ready(self, timeout=60.0, probe=None):
        deadline = time.monotonic() + timeout
        last_error = None
        while time.monotonic() < deadline:
            if self.proc is not None and self.proc.poll() is not None:
                raise HttpError("server_exited", "exit=%s" % self.proc.returncode)
            try:
                if probe is not None:
                    await probe()
                    return True
            except Exception as ex:
                last_error = ex
            await asyncio.sleep(0.5)
        raise HttpError("server_not_ready", "%s" % (last_error,))

    def kill(self):
        if self.proc is not None:
            try:
                self.proc.kill()
                self.proc.wait(timeout=10)
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Resource collection
# ---------------------------------------------------------------------------

def windows_process_handles(pid):
    try:
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(0x1000, False, int(pid))  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return None, "OpenProcess failed (pid=%s)" % pid
        try:
            count = ctypes.c_ulong(0)
            if not kernel32.GetProcessHandleCount(handle, ctypes.byref(count)):
                return None, "GetProcessHandleCount failed"
            return int(count.value), "windows_handles"
        finally:
            kernel32.CloseHandle(handle)
    except Exception as ex:
        return None, "%s" % (ex,)


def linux_process_fds(pid):
    try:
        return len(os.listdir("/proc/%s/fd" % pid)), "linux_proc_fd"
    except Exception as ex:
        return None, "%s" % (ex,)


def own_fd_count():
    if platform.system() == "Linux":
        try:
            return len(os.listdir("/proc/self/fd")), "linux_proc_fd"
        except Exception as ex:
            return None, "%s" % (ex,)
    return windows_process_handles(os.getpid())


def collect_server_fd(pid):
    if not pid:
        return None, "server_pid not provided"
    if platform.system() == "Windows":
        return windows_process_handles(pid)
    return linux_process_fds(pid)


class ResourceCollector(object):
    """Samples /api/watch/status (admin) plus client/platform resource equivalents."""

    def __init__(self, admin, args, server_pid, t0):
        self.admin = admin
        self.args = args
        self.server_pid = server_pid
        self.t0 = t0
        self.samples = []

    async def sample_once(self):
        sample = {"t_s": round(time.monotonic() - self.t0, 3)}
        sample["client_threads"] = threading.active_count()
        own_fd, own_src = own_fd_count()
        sample["client_fd_or_equivalent"] = {"value": own_fd, "source": own_src}
        value, source = collect_server_fd(self.server_pid)
        if value is None and self.server_pid:
            sample["server_fd_or_equivalent"] = {"value": None, "source": source}
        else:
            sample["server_fd_or_equivalent"] = {
                "value": value,
                "source": source,
                **({"reason": "no --server-pid (server not owned by this tool)"} if not self.server_pid else {}),
            }
        status = None
        try:
            status = await self.admin.watch_status()
        except Exception:
            # a fault run may have restarted the server: the old admin token died with
            # the old process - re-login once and retry (honest sample, not a blank)
            try:
                await self.admin.login()
                status = await self.admin.watch_status()
            except Exception as ex:
                sample["status_error"] = "%s" % (ex,)
        if status is not None:
            try:
                watch = status.get("watch") or {}
                res = status.get("resources") or {}
                for key in ("pendingDevices", "inFlightWrites", "registered", "immediateChanged",
                           "updateCompletions", "timeoutCompletions", "replacedCompletions",
                           "cancelCompletions", "writeFailures", "forceClosedWrites",
                           "abnormalReplacements", "schedulerLagLastMs", "schedulerLagMaxMs"):
                    sample[key] = watch.get(key)
                sample["publishGeneration"] = (status.get("publish") or {}).get("generation")
                sample["server_threads"] = res.get("threads")
                sample["threadPoolAvailable"] = res.get("threadPoolAvailable")
                sample["server_workingSetBytes"] = res.get("workingSetBytes")
                sample["gcCollections"] = res.get("gcCollections")
            except Exception as ex:
                sample["status_error"] = "%s" % (ex,)
        self.samples.append(sample)
        return sample


async def collect_loop(collector, interval, stop_event):
    while not stop_event.is_set():
        try:
            await collector.sample_once()
        except Exception:
            pass
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=interval)
        except asyncio.TimeoutError:
            pass


# ---------------------------------------------------------------------------
# Scenario drivers
# ---------------------------------------------------------------------------

async def drive_watch_phase(actor, deadline):
    """One device's steady watch loop until deadline (reconnect/backoff/tuple state)."""
    counters = actor.counters
    while time.monotonic() < deadline:
        try:
            resp, attempt = await actor.v1_get(PATH_WATCH)
        except HttpError as ex:
            counters.error(ex.kind)
            if ex.kind == "timeout":
                counters.timeouts += 1
            else:
                counters.network_failures += 1
            actor.failure_backoff()
            await asyncio.sleep(actor.next_backoff_delay())
            continue
        except asyncio.CancelledError:
            raise
        reason = actor.validate_response(resp, attempt, PATH_WATCH)
        if reason == "stale_drop":
            # a completion for a superseded attempt (e.g. the 409 of the rebind that
            # cancelled this pending): recorded as a stale drop, fresh retry, no
            # backoff escalation (spec 7.3: 409 不直接重连风暴)
            await asyncio.sleep(random.uniform(0.2, 1.0))
            continue
        if reason:
            counters.invalid_resp(reason)
            actor.failure_backoff()
            await asyncio.sleep(actor.next_backoff_delay())
            continue
        if resp.status == 200:
            tup = actor.read_tuple(resp)
            if tup is None:
                counters.invalid_resp("tuple_header")
                continue
            actor.applied = tup
            actor.last_change_at = time.monotonic()
        elif resp.status == 204:
            tup = actor.read_tuple(resp)
            if tup != actor.applied:
                counters.invalid_resp("tuple_204")
                continue
        elif resp.status == 409:
            # a signed 409 completing THIS attempt is the server cancelling a
            # superseded pending (e.g. the same device's rebind): a stale drop -
            # record it and retry with a fresh attempt (spec 7.3: 409 不直接重连风暴)
            counters.stale_409 += 1
            await asyncio.sleep(random.uniform(0.2, 1.0))
            continue
        else:
            counters.error("unexpected_status_%d" % resp.status)
            await asyncio.sleep(1.0)
            continue
        actor.lat_watch.add(resp.elapsed_ms)
        actor.valid_responses += 1
        if actor.had_failure and actor.reconnect_after_recovery_ms is None:
            actor.reconnect_after_recovery_ms = (time.monotonic() - actor.recovered_at) * 1000.0
            actor.had_failure = False
        actor.clear_backoff()
        counters.reconnects += 1
        # healthy 204 reconnect spacing 200..1000 ms (spec 14.5.3)
        await asyncio.sleep(random.uniform(0.2, 1.0))


def _attach_backoff(actor):
    actor.failure_streak = 0

    def failure_backoff():
        actor.failure_streak += 1
    actor.failure_backoff = failure_backoff

    def next_backoff_delay():
        return min(30.0, 1.0 * (2 ** min(actor.failure_streak, 5))) + random.uniform(0, 0.5)
    actor.next_backoff_delay = next_backoff_delay

    def clear_backoff():
        actor.failure_streak = 0
    actor.clear_backoff = clear_backoff


async def run_watch(args, admin, report):
    """Steady watch with optional mid-run mutation and convergence measurement."""
    actors = report["actors"]
    deadline = time.monotonic() + args.duration
    collector = report["collector"]
    stop_event = report["stop_event"]
    t0 = report["t0"]
    tasks = [asyncio.ensure_future(drive_watch_phase(a, deadline)) for a in actors]
    collect_task = asyncio.ensure_future(collect_loop(collector, args.collect_interval, stop_event))
    mutation_sent_at = None
    pre_mutation_rev = None
    converged_at = None
    mutation_error = None
    try:
        while time.monotonic() - t0 < args.duration:
            if (args.mutate_at is not None and mutation_sent_at is None
                    and time.monotonic() - t0 >= args.mutate_at):
                pre_mutation_rev = actors[0].applied.get("rev") if actors else None
                template = "load-mutation %s | {username} | {dept} | NG-T15" % new_hex32()[:8]
                try:
                    await admin.policy_update(template)
                    mutation_sent_at = time.monotonic()
                except HttpError as ex:
                    mutation_error = ex.kind
            if mutation_sent_at is not None and converged_at is None:
                if all(a.applied.get("policyId") and a.applied.get("rev") != pre_mutation_rev
                       for a in actors):
                    converged_at = time.monotonic()
            await asyncio.sleep(0.25)
    finally:
        await asyncio.wait(tasks, timeout=args.duration + 120)
        for t in tasks:
            if not t.done():
                t.cancel()
        stop_event.set()
        try:
            await asyncio.wait_for(collect_task, timeout=args.collect_interval + 5)
        except asyncio.TimeoutError:
            collect_task.cancel()
    report["mutation_sent_at"] = mutation_sent_at
    report["converged_at"] = converged_at
    scenario = {
        "name": "watch_steady",
        "status": "pass",
        "duration_s": args.duration,
        "devices": args.devices,
        "mutation_at_s": args.mutate_at,
        "mutation_error": mutation_error,
        "convergence_s": round(converged_at - mutation_sent_at, 3)
        if converged_at and mutation_sent_at else None,
        "all_devices_valid_watch": len([a for a in actors if a.valid_responses > 0]) == len(actors),
    }
    if not scenario["all_devices_valid_watch"]:
        scenario["status"] = "fail"
        report["gate_failed"] = True
    return scenario


async def run_version_fallback(args, admin, report):
    """Version downgrade: 2-5 s version polling; a tuple change triggers an
    authenticated full-policy fetch."""
    actors = report["actors"]
    lat_version = report["latencies"].setdefault("version", LatencyHistogram())
    lat_full = report["latencies"].setdefault("full_policy", LatencyHistogram())
    counters = report["counters"]
    collector = report["collector"]
    stop_event = report["stop_event"]
    t0 = report["t0"]
    deadline = time.monotonic() + args.duration
    fallback_events = []
    faults = {"version_failures": 0, "full_policy_failures": 0}

    async def actor_loop(actor):
        streak = 0
        while time.monotonic() < deadline:
            try:
                resp, attempt = await actor.v1_get(PATH_VERSION)
                lat_version.add(resp.elapsed_ms)
                reason = actor.validate_response(resp, attempt, PATH_VERSION)
                if reason:
                    counters.invalid_resp("version_" + reason)
                    continue
                if resp.status == 200:
                    tup = actor.read_tuple(resp)
                    if tup and tup != actor.applied:
                        resp2, attempt2 = await actor.v1_get(PATH_FULL_POLICY)
                        lat_full.add(resp2.elapsed_ms)
                        reason2 = actor.validate_response(resp2, attempt2, PATH_FULL_POLICY)
                        if reason2:
                            counters.invalid_resp("full_policy_" + reason2)
                            faults["full_policy_failures"] += 1
                        elif resp2.status == 200:
                            tup2 = actor.read_tuple(resp2)
                            if tup2:
                                actor.applied = tup2
                                actor.last_change_at = time.monotonic()
                                fallback_events.append({
                                    "deviceId": actor.cred.device_id,
                                    "at_s": round(time.monotonic() - t0, 3),
                                    "authenticated": True,
                                })
                        else:
                            counters.error("full_policy_status_%d" % resp2.status)
                            faults["full_policy_failures"] += 1
                streak = 0
            except HttpError as ex:
                counters.error("version_" + ex.kind)
                streak += 1
                faults["version_failures"] += 1
            await asyncio.sleep(random.uniform(2.0, 5.0) if streak == 0
                                 else min(30.0, 1.0 * (2 ** min(streak, 5))))

    tasks = [asyncio.ensure_future(actor_loop(a)) for a in actors]
    collect_task = asyncio.ensure_future(collect_loop(collector, args.collect_interval, stop_event))
    mutation_sent_at = None
    try:
        while time.monotonic() - t0 < args.duration:
            if (args.mutate_at is not None and mutation_sent_at is None
                    and time.monotonic() - t0 >= args.mutate_at):
                template = "fallback-mutation %s | {username} | {dept}" % new_hex32()[:8]
                try:
                    await admin.policy_update(template)
                    mutation_sent_at = time.monotonic()
                except HttpError:
                    pass
            await asyncio.sleep(0.25)
    finally:
        await asyncio.wait(tasks, timeout=args.duration + 60)
        for t in tasks:
            if not t.done():
                t.cancel()
        stop_event.set()
        try:
            await asyncio.wait_for(collect_task, timeout=args.collect_interval + 5)
        except asyncio.TimeoutError:
            collect_task.cancel()
    report["mutation_sent_at"] = mutation_sent_at
    scenario = {
        "name": "version_fallback",
        "status": "pass",
        "duration_s": args.duration,
        "version_requests_per_s": round(lat_version.count / max(0.001, args.duration), 2),
        "authenticated_full_policy_fetches": len(fallback_events),
        "faults": faults,
        "all_devices_applied_tuple": all(a.applied.get("policyId") for a in actors),
    }
    if not scenario["all_devices_applied_tuple"]:
        scenario["status"] = "fail"
        report["gate_failed"] = True
    return scenario


async def run_sync204(args, admin, report):
    """Warm every device to its tuple, then release ALL watches from one barrier at the
    same deadline: the 204 completion spread and p99 <= timeout + 500 ms are measured."""
    actors = report["actors"]
    lat = report["latencies"].setdefault("sync204", LatencyHistogram())
    timeout_ms = args.timeout_ms
    counters = report["counters"]

    # warm-up: seed each device's applied tuple so the barrier round is all-204
    async def warm(actor):
        try:
            resp, attempt = await actor.v1_get(PATH_FULL_POLICY, timeout=15.0)
            reason = actor.validate_response(resp, attempt, PATH_FULL_POLICY)
            if reason:
                counters.invalid_resp("warm_" + reason)
            elif resp.status == 200:
                tup = actor.read_tuple(resp)
                if tup:
                    actor.applied = tup
        except HttpError as ex:
            counters.error("warm_" + ex.kind)

    await asyncio.gather(*[warm(a) for a in actors])

    barrier = {"go": False}
    outcomes = []

    async def one(actor):
        while not barrier["go"]:
            await asyncio.sleep(0.005)
        try:
            resp, attempt = await actor.v1_get(PATH_WATCH, timeout_ms=timeout_ms)
            lat.add(resp.elapsed_ms)
            reason = actor.validate_response(resp, attempt, PATH_WATCH)
            if reason:
                counters.invalid_resp("sync204_" + reason)
                outcomes.append((actor.cred.device_id, resp.status, reason))
            elif resp.status == 204:
                tup = actor.read_tuple(resp)
                if tup != actor.applied:
                    counters.invalid_resp("sync204_tuple_204")
                    outcomes.append((actor.cred.device_id, resp.status, "tuple_204"))
                else:
                    outcomes.append((actor.cred.device_id, resp.status, None))
            else:
                counters.error("sync204_status_%d" % resp.status)
                outcomes.append((actor.cred.device_id, resp.status, "unexpected_status"))
        except HttpError as ex:
            counters.error("sync204_" + ex.kind)
            outcomes.append((actor.cred.device_id, -1, ex.kind))

    tasks = [asyncio.ensure_future(one(a)) for a in actors]
    await asyncio.sleep(0.5)
    barrier["go"] = True
    await asyncio.wait(tasks, timeout=(timeout_ms + 20000) / 1000.0)
    for t in tasks:
        if not t.done():
            t.cancel()
    p99 = lat.percentile(0.99)
    n204 = len([o for o in outcomes if o[1] == 204 and o[2] is None])
    within = p99 is not None and p99 <= timeout_ms + 500
    scenario = {
        "name": "sync204_same_deadline",
        "status": "pass" if within and n204 == len(actors) else "fail",
        "timeout_ms": timeout_ms,
        "n": lat.count,
        "n204": n204,
        "p99_vs_timeout_plus_500ms": {
            "p99_ms": p99,
            "boundary_ms": timeout_ms + 500,
            "within": within,
        },
        "bad_outcomes": [o for o in outcomes if o[2] is not None][:20],
    }
    if scenario["status"] != "pass":
        report["gate_failed"] = True
    return scenario


async def measure_recovery(actor, budget_s=30.0):
    """After a fault: time until the device's next VALID authenticated response (a fast
    version request with bounded backoff). This measures admission recovery from the
    recovery instant - a pending watch would only complete at its ~28 s deadline."""
    t0 = time.monotonic()
    deadline = t0 + budget_s
    while time.monotonic() < deadline:
        try:
            resp, attempt = await actor.v1_get(PATH_VERSION, timeout=10.0)
            reason = actor.validate_response(resp, attempt, PATH_VERSION)
            if reason is None and resp.status == 200:
                return (time.monotonic() - t0) * 1000.0
        except HttpError:
            pass
        except asyncio.CancelledError:
            raise
        await asyncio.sleep(random.uniform(0.3, 1.0))
    return None


async def run_fault(args, admin, report):
    """Fault matrix: abort storm (real client-side aborts), optional server kill/restart
    with reconnect-from-recovery timing and durable replay across restart."""
    actors = report["actors"]
    counters = report["counters"]
    t0 = report["t0"]
    faults = []
    server = report["server"]
    collector = report["collector"]
    stop_event = report["stop_event"]
    collect_task = asyncio.ensure_future(
        collect_loop(collector, args.collect_interval, stop_event))
    try:
        await _run_fault_phases(args, admin, report, faults)
    finally:
        stop_event.set()
        try:
            await asyncio.wait_for(collect_task, timeout=args.collect_interval + 5)
        except asyncio.TimeoutError:
            collect_task.cancel()
    scenario = {"name": "fault_matrix",
                "status": "fail" if report.get("gate_failed") else "pass",
                "faults": faults}
    return scenario


async def _run_fault_phases(args, admin, report, faults):
    actors = report["actors"]
    counters = report["counters"]
    t0 = report["t0"]
    server = report["server"]

    async def steady(seconds, mark_recovery=False):
        deadline = time.monotonic() + seconds
        if mark_recovery:
            for a in actors:
                a.had_failure = True
                a.recovered_at = time.monotonic()
        tasks = [asyncio.ensure_future(drive_watch_phase(a, deadline)) for a in actors]
        try:
            await asyncio.wait(tasks, timeout=seconds + 15)
        finally:
            for t in tasks:
                if not t.done():
                    t.cancel()
                    counters.aborts += 1

    # phase 0: establish steady watches FIRST, then check
    await steady(min(10.0, max(4.0, args.duration / 4.0)))
    faults.append({"fault": "steady_pre_fault",
                   "status": "pass" if all(a.valid_responses > 0 for a in actors) else "fail",
                   "devices_with_valid_watch": len([a for a in actors if a.valid_responses > 0])})
    if faults[0]["status"] != "pass":
        report["gate_failed"] = True

    # Fault A: abort storm - cancel every in-flight request (real socket abort)
    await steady(4.0)
    faults.append({"fault": "client_abort_storm", "status": "pass",
                   "note": "in-flight requests cancelled -> sockets closed (RST)"})
    # recovery: every device's next VALID authenticated response, timed from the
    # recovery instant (not from the fault instant)
    recover_times = await asyncio.gather(*[measure_recovery(a, 30.0) for a in actors])
    times_ms = [t for t in recover_times if t is not None]
    faults.append({
        "fault": "reconnect_after_recovery",
        "variant": "client_abort_recovery",
        "reconnected_devices": len(times_ms),
        "total_devices": len(actors),
        "max_reconnect_after_recovery_ms": round(max(times_ms), 1) if times_ms else None,
        "status": "pass" if len(times_ms) == len(actors) else "fail",
    })
    if faults[-1]["status"] != "pass":
        report["gate_failed"] = True
    await steady(8.0)

    if args.server_cmd:
        # capture one admitted request for the durable-replay probe
        probe_actor = actors[0]
        attempt = probe_actor.next_attempt()
        query, headers = probe_actor._build_signed("GET", PATH_WATCH, attempt, b"")
        replay_ok = None
        try:
            resp = await probe_actor.transport.request("GET", query, headers=headers, timeout=40.0)
            reason = probe_actor.validate_response(resp, attempt, PATH_WATCH)
            replay_ok = reason is None and resp.status in (200, 204)
        except HttpError:
            replay_ok = False
        kill_at = time.monotonic()
        server.kill()
        await asyncio.sleep(2.0)
        server.start()
        await server.wait_ready(timeout=90.0, probe=admin.probe_public)
        healthy_at = time.monotonic()
        faults.append({"fault": "server_kill_restart",
                       "status": "pass",
                       "killed_at_s": round(kill_at - t0, 3),
                       "healthy_again_at_s": round(healthy_at - t0, 3)})
        recover_times = await asyncio.gather(*[measure_recovery(a, 90.0) for a in actors])
        times_ms = [t for t in recover_times if t is not None]
        faults.append({
            "fault": "reconnect_after_recovery",
            "variant": "server_restart",
            "reconnected_devices": len(times_ms),
            "total_devices": len(actors),
            "max_reconnect_after_recovery_ms": round(max(times_ms), 1) if times_ms else None,
            "gate_60s": bool(times_ms) and max(times_ms) <= 60000,
            "status": "pass" if len(times_ms) == len(actors) and times_ms
            and max(times_ms) <= 60000 else "fail",
        })
        if faults[-1]["status"] != "pass":
            report["gate_failed"] = True
        await steady(15.0)
        # durable replay across restart: replaying the pre-kill request must be rejected
        if replay_ok:
            replay_status = None
            replay_code = ""
            try:
                resp = await probe_actor.transport.request("GET", query, headers=headers,
                                                           timeout=40.0)
                replay_status = resp.status
                try:
                    replay_code = json.loads(resp.body.decode("utf-8", "replace")).get("errorCode", "")
                except Exception:
                    pass
            except HttpError as ex:
                replay_status = "network:%s" % ex.kind
            durable_ok = replay_status == 401 and replay_code == "nonce_replay"
            faults.append({
                "fault": "durable_replay_across_restart",
                "status": "pass" if durable_ok else "fail",
                "replayed_status": replay_status,
                "replayed_error_code": replay_code,
            })
            if not durable_ok:
                report["gate_failed"] = True
        else:
            faults.append({"fault": "durable_replay_across_restart", "status": "not_run",
                           "reason": "the pre-kill probe request never admitted successfully"})
    else:
        faults.append({"fault": "server_kill_restart", "status": "not_run",
                       "reason": "no --server-cmd provided (this run does not manage the server)"})
        faults.append({"fault": "durable_replay_across_restart", "status": "not_run",
                       "reason": "requires server restart control (--server-cmd)"})


async def run_storm(args, admin, report):
    """Update / identity-rebind / delete / department storm matrix against live watches."""
    actors = report["actors"]
    counters = report["counters"]
    lat = report["latencies"]
    collector = report["collector"]
    stop_event = report["stop_event"]
    t0 = report["t0"]
    deadline = time.monotonic() + args.duration
    storm = {"global_updates": 0, "global_errors": 0, "rebinds": 0, "rebind_failures": 0,
             "targeted_upserts": 0, "targeted_errors": 0, "deletes": 0, "delete_errors": 0,
             "dept_sets": 0, "dept_errors": 0}

    tasks = [asyncio.ensure_future(drive_watch_phase(a, deadline)) for a in actors]
    collect_task = asyncio.ensure_future(collect_loop(collector, args.collect_interval, stop_event))

    async def global_updates(seconds):
        end = time.monotonic() + seconds
        n = 0
        while time.monotonic() < end:
            template = "storm-g%d %s | {username} | {dept}" % (n, new_hex32()[:6])
            try:
                await admin.policy_update(template)
                storm["global_updates"] += 1
            except HttpError:
                storm["global_errors"] += 1
            n += 1
            await asyncio.sleep(1.0)

    async def targeted_burst(count_):
        for i in range(count_):
            body = {"id": "pol-storm-%d" % i, "name": "storm %d" % i,
                    "targetScope": "PC-WLOAD-%05d" % (i % max(1, args.devices)),
                    "template": "storm-t%d %s" % (i, new_hex32()[:6])}
            try:
                resp = await admin._request("POST", "/api/policies", body)
                if resp.status == 200:
                    storm["targeted_upserts"] += 1
                else:
                    storm["targeted_errors"] += 1
            except HttpError:
                storm["targeted_errors"] += 1

    async def delete_storm(count_):
        for i in range(count_):
            try:
                resp = await admin._request("DELETE", "/api/policies/pol-storm-%d" % i)
                if resp.status == 200:
                    storm["deletes"] += 1
                else:
                    storm["delete_errors"] += 1
            except HttpError:
                storm["delete_errors"] += 1

    async def identity_rebinds(count_):
        # same-content identity rebinds: approval + POST /api/devices/rebind at a HIGHER
        # generation; the approval endpoint covers the observed socket peer.
        endpoint = "%s/32" % args.host
        lat_rebind = lat.setdefault("rebind", LatencyHistogram())
        for actor in actors[:count_]:
            actor.identity_generation += 1
            try:
                await admin.issue_rebind_approval(actor.cred.device_id, endpoint)
                attempt = actor.next_attempt()
                body = json.dumps({
                    "watchVersion": 1, "deviceId": actor.cred.device_id,
                    "hostname": actor.cred.device_id.lower(), "username": "",
                    "sessionId": 0, "logonId": 0, "identityGeneration": actor.identity_generation,
                    "policyId": actor.applied["policyId"], "effectiveRev": actor.applied["rev"],
                    "effectiveHash": actor.applied["hash"],
                    "clientWatchId": actor.client_watch_id, "requestId": attempt.request_id,
                    "requestSeq": actor.request_seq,
                }, separators=(",", ":")).encode("utf-8")
                target, headers = actor.build_signed_post(PATH_REBIND, attempt, body)
                resp = await actor.transport.request("POST", target, headers=headers,
                                                    body=body, timeout=40.0)
                lat_rebind.add(resp.elapsed_ms)
                reason = actor.validate_response(resp, attempt, PATH_REBIND)
                if reason:
                    counters.invalid_resp("rebind_" + reason)
                    storm["rebind_failures"] += 1
                elif resp.status == 200:
                    tup = actor.read_tuple(resp)
                    if tup:
                        actor.applied = tup
                        actor.last_change_at = time.monotonic()
                    storm["rebinds"] += 1
                else:
                    storm["rebind_failures"] += 1
            except HttpError:
                storm["rebind_failures"] += 1

    async def dept_storm():
        # register the fleet into the legacy registry (legacy heartbeat WITHOUT
        # watchVersion), then set dept tags through the admin route
        for actor in actors:
            body = json.dumps({
                "deviceId": actor.cred.device_id, "hostname": actor.cred.device_id.lower(),
                "username": "user%03d" % (int(actor.cred.device_id[-5:]) % 500),
                "status": "online",
            }, separators=(",", ":")).encode("utf-8")
            try:
                await actor.transport.request(
                    "POST", "/api/clients/heartbeat",
                    headers={"Content-Type": "application/json; charset=utf-8"},
                    body=body, timeout=15.0)
            except HttpError:
                pass
        for actor in actors:
            try:
                resp = await admin._request(
                    "POST", "/api/clients/%s/dept" % actor.cred.device_id,
                    {"dept": "dept-storm-%s" % new_hex32()[:4]})
                if resp.status == 200:
                    storm["dept_sets"] += 1
                else:
                    storm["dept_errors"] += 1
            except HttpError:
                storm["dept_errors"] += 1

    try:
        await asyncio.sleep(2.0)
        await global_updates(min(30.0, args.duration * 0.3))
        await targeted_burst(min(100, args.devices * 2))
        await identity_rebinds(min(args.rebinds, len(actors)))
        await delete_storm(min(100, args.devices * 2))
        await dept_storm()
        remaining = deadline - time.monotonic()
        if remaining > 0:
            await asyncio.sleep(remaining)
    finally:
        await asyncio.wait(tasks, timeout=30.0)
        for t in tasks:
            if not t.done():
                t.cancel()
        stop_event.set()
        try:
            await asyncio.wait_for(collect_task, timeout=args.collect_interval + 5)
        except asyncio.TimeoutError:
            collect_task.cancel()
    final_rev = None
    revs = [a.applied.get("rev") for a in actors]
    scenario = {
        "name": "storm_matrix",
        "status": "pass",
        "storm": storm,
        "all_devices_have_tuple": all(a.applied.get("policyId") for a in actors),
    }
    if storm["rebind_failures"] or not scenario["all_devices_have_tuple"]:
        scenario["status"] = "fail"
        report["gate_failed"] = True
    return scenario


async def run_limit429(args, admin, report):
    """Hold every device pending at once; with > 6000 distinct devices the 6001st must
    see a signed 429 (target-hardware scale)."""
    if args.devices <= 6000:
        return {
            "name": "pending_limit_6001st",
            "status": "not_run",
            "reason": "needs --devices 6001+ distinct devices (target hardware); "
                      "this run used %d" % args.devices,
        }
    actors = report["actors"]
    counters = report["counters"]
    tasks = [asyncio.ensure_future(a.v1_get(PATH_WATCH)) for a in actors]
    await asyncio.wait(tasks, timeout=(args.timeout_ms + 20000) / 1000.0)
    statuses = {}
    for task in tasks:
        if not task.done():
            task.cancel()
            statuses["cancelled"] = statuses.get("cancelled", 0) + 1
            continue
        try:
            resp, attempt = task.result()
            statuses[str(resp.status)] = statuses.get(str(resp.status), 0) + 1
        except Exception as ex:
            statuses["error"] = statuses.get("error", 0) + 1
    saw_429 = statuses.get("429", 0) > 0
    scenario = {
        "name": "pending_limit_6001st",
        "status": "pass" if saw_429 else "fail",
        "statuses": statuses,
    }
    if not saw_429:
        report["gate_failed"] = True
    return scenario


def sample_data_root(root):
    """The publisher durable state proxy: file count + byte size per watch dir."""
    out = {}
    if not root or not os.path.isdir(root):
        return None
    for name in ("watch-policy", "watch-credentials", "watch-rebind-approvals"):
        base = os.path.join(root, name)
        entry = {"files": 0, "bytes": 0}
        if os.path.isdir(base):
            for dirpath, _dirs, files in os.walk(base):
                for f in files:
                    try:
                        entry["files"] += 1
                        entry["bytes"] += os.path.getsize(os.path.join(dirpath, f))
                    except OSError:
                        pass
        out[name] = entry
    return out


async def run_cold_start(args, admin, report):
    """First-auth registration cold start on an EMPTY publisher: start the server on a
    FRESH data root, provision, then sequentially issue an approval + POST /api/devices/rebind
    per device. Measures per-device latency, wall time, publisher generation, durable state
    growth, final tuples."""
    if not args.server_cmd or not args.server_data_root:
        return {
            "name": "cold_start_first_registration",
            "status": "not_run",
            "reason": "requires --server-cmd and --server-data-root (a server this tool may "
                      "start/stop on a FRESH empty root)",
        }
    # the tool already started the server on the fresh root before the preflight;
    # the publisher binding state is EMPTY (a fresh root has no watch-policy bindings)
    actors = report["actors"]
    lat = report["latencies"].setdefault("rebind_cold_start", LatencyHistogram())
    endpoint = "%s/32" % args.host
    before = sample_data_root(args.server_data_root)
    failures = 0
    t_start = time.monotonic()
    for actor in actors:
        try:
            await admin.issue_rebind_approval(actor.cred.device_id, endpoint)
            attempt = actor.next_attempt()
            body = json.dumps({
                "watchVersion": 1, "deviceId": actor.cred.device_id,
                "hostname": actor.cred.device_id.lower(), "username": "",
                "sessionId": 0, "logonId": 0, "identityGeneration": actor.identity_generation,
                "policyId": "", "effectiveRev": 0, "effectiveHash": "",
                "clientWatchId": actor.client_watch_id, "requestId": attempt.request_id,
                "requestSeq": actor.request_seq,
            }, separators=(",", ":")).encode("utf-8")
            target, headers = actor.build_signed_post(PATH_REBIND, attempt, body)
            resp = await actor.transport.request("POST", target, headers=headers,
                                                body=body, timeout=40.0)
            lat.add(resp.elapsed_ms)
            reason = actor.validate_response(resp, attempt, PATH_REBIND)
            if reason:
                report["counters"].invalid_resp("cold_start_" + reason)
                failures += 1
            elif resp.status == 200:
                tup = actor.read_tuple(resp)
                if tup:
                    actor.applied = tup
                    actor.last_change_at = time.monotonic()
            else:
                report["counters"].error("cold_start_status_%d" % resp.status)
                failures += 1
        except HttpError:
            failures += 1
    t_end = time.monotonic()
    after = sample_data_root(args.server_data_root)
    generation = None
    try:
        status = await admin.watch_status()
        generation = (status.get("publish") or {}).get("generation")
    except Exception:
        pass
    scenario = {
        "name": "cold_start_first_registration",
        "status": "pass" if failures == 0 else "fail",
        "devices": len(actors),
        "failures": failures,
        "wall_s": round(t_end - t_start, 3),
        "rebind_p50_ms": lat.percentile(0.50),
        "rebind_p99_ms": lat.percentile(0.99),
        "publisher_generation_after": generation,
        "data_root_before": before,
        "data_root_after": after,
        "state_growth_bytes": (
            (after or {}).get("watch-policy", {}).get("bytes", 0)
            - (before or {}).get("watch-policy", {}).get("bytes", 0)) if after and before else None,
        "not_measured": [
            "per-device publish fsync count / single-fsync latency distribution",
            "_configLock longest hold time",
        ],
        "not_measured_reason": (
            "not observable from outside the server process; needs server-side counters "
            "(or on-host tracing) on the target machine - recorded as an evidence gap"),
    }
    if failures:
        report["gate_failed"] = True
    return scenario


# ---------------------------------------------------------------------------
# The four Task 15 Step 1 self-checks
# ---------------------------------------------------------------------------

async def check_independent_credentials(args, admin, report, actors):
    """Per-device independent credentials, fresh nonce/requestId (durable replay enforced)."""
    name = "Load_UsesIndependentDeviceCredentialsAndFreshNonces"
    if len(actors) < 2:
        return {"name": name, "status": "not_run", "reason": "needs >= 2 devices"}
    evidence = {}
    ok = True
    a, b = actors[0], actors[1]
    # 1. the captured request is SENT once (must admit), then its exact bytes are REPLAYED
    attempt = a.next_attempt()
    query, headers = a._build_signed("GET", PATH_WATCH, attempt, b"")
    try:
        resp = await a.transport.request("GET", query, headers=headers, timeout=40.0)
        reason = a.validate_response(resp, attempt, PATH_WATCH)
        evidence["captured_request_admitted"] = {"status": resp.status, "validation": reason or "ok"}
        if reason or resp.status not in (200, 204):
            ok = False
    except HttpError as ex:
        evidence["captured_request_admitted"] = {"error": ex.kind}
        ok = False
    try:
        resp = await a.transport.request("GET", query, headers=headers, timeout=15.0)
        code = ""
        try:
            code = json.loads(resp.body.decode("utf-8", "replace")).get("errorCode", "")
        except Exception:
            pass
        evidence["replay_probe"] = {"status": resp.status, "errorCode": code}
        if resp.status != 401 or code != "nonce_replay":
            ok = False
    except HttpError as ex:
        evidence["replay_probe"] = {"error": ex.kind}
        ok = False
    # 2. cross-secret probe: device a's id signed with device b's secret -> 401 signature_invalid
    try:
        attempt = a.next_attempt()
        query, headers = a._build_signed("GET", PATH_WATCH, attempt, b"",
                                        sign_secret=b.cred.secret)
        resp = await a.transport.request("GET", query, headers=headers, timeout=15.0)
        code = ""
        try:
            code = json.loads(resp.body.decode("utf-8", "replace")).get("errorCode", "")
        except Exception:
            pass
        evidence["cross_secret_probe"] = {"status": resp.status, "errorCode": code}
        if resp.status != 401 or code != "signature_invalid":
            ok = False
    except HttpError as ex:
        evidence["cross_secret_probe"] = {"error": ex.kind}
        ok = False
    # 3. another device's keyId -> unsigned 401 unknown_key (never a signed error)
    try:
        attempt = a.next_attempt()
        saved_key = a.cred.key_id
        a.cred.key_id = b.cred.key_id
        try:
            query, headers = a._build_signed("GET", PATH_WATCH, attempt, b"")
        finally:
            a.cred.key_id = saved_key
        resp = await a.transport.request("GET", query, headers=headers, timeout=15.0)
        signed = bool(resp.header("X-NetGuard-Signature"))
        code = ""
        try:
            code = json.loads(resp.body.decode("utf-8", "replace")).get("errorCode", "")
        except Exception:
            pass
        evidence["wrong_key_id_probe"] = {"status": resp.status, "errorCode": code,
                                          "signed": signed}
        if resp.status != 401 or code != "unknown_key" or signed:
            ok = False
    except HttpError as ex:
        evidence["wrong_key_id_probe"] = {"error": ex.kind}
        ok = False
    # 4. credential independence across the whole fleet
    key_ids = [x.cred.key_id for x in actors]
    secrets = [x.cred.secret for x in actors]
    evidence["distinct_key_ids"] = len(set(key_ids)) == len(key_ids)
    evidence["distinct_secrets"] = len(set(secrets)) == len(secrets)
    evidence["secret_bit_length"] = 256
    if not (evidence["distinct_key_ids"] and evidence["distinct_secrets"]):
        ok = False
    return {"name": name, "status": "pass" if ok else "fail", "evidence": evidence}


async def check_reconnect_timing(args, admin, report, actors):
    """Reconnect timing is measured FROM ADMISSION RECOVERY, not from the fault instant."""
    name = "Load_ReconnectTimingStartsAfterAdmissionRecovers"
    counters = report["counters"]
    # steady watches, then a REAL abort storm (task cancel -> socket closed)
    deadline = time.monotonic() + 5.0
    tasks = [asyncio.ensure_future(drive_watch_phase(a, deadline)) for a in actors]
    await asyncio.sleep(3.0)
    for t in tasks:
        t.cancel()
        counters.aborts += 1
    await asyncio.wait(tasks, timeout=5.0)
    # recovery instant = now; reconnect = the device's next VALID authenticated response
    recover_times = await asyncio.gather(*[measure_recovery(a, 30.0) for a in actors])
    times_ms = [t for t in recover_times if t is not None]
    ok = len(times_ms) == len(actors) and all(t >= 0 for t in times_ms)
    return {
        "name": name,
        "status": "pass" if ok else "fail",
        "evidence": {
            "fault": "client_abort_storm (real socket aborts via task cancellation)",
            "reconnected_devices": len(times_ms),
            "total_devices": len(actors),
            "max_reconnect_after_recovery_ms": round(max(times_ms), 1) if times_ms else None,
            "note": "reconnect clock starts at the recovery instant (first valid "
                    "authenticated response after the fault), never at the fault instant; "
                    "the server-kill variant needs --server-cmd (fault mode) on the target",
        },
    }


async def check_fallback_full_policy(args, admin, report, actors):
    """A version-fallback device applies a real mutation through an AUTHENTICATED
    full-policy fetch (200 with kv/flat), not through watch."""
    name = "Load_FallbackTriggersAuthenticatedFullPolicy"
    if not actors:
        return {"name": name, "status": "not_run", "reason": "no devices"}
    actor = actors[0]
    evidence = {}
    ok = True
    try:
        resp, attempt = await actor.v1_get(PATH_VERSION, timeout=10.0)
        reason = actor.validate_response(resp, attempt, PATH_VERSION)
        before = actor.read_tuple(resp)
        evidence["version_before"] = {"status": resp.status, "validation": reason or "ok",
                                      "tuple": before}
        if reason or resp.status != 200:
            ok = False
        else:
            actor.applied = before
            template = "selfcheck-mutation %s | {username} | {dept}" % new_hex32()[:8]
            await admin.policy_update(template)
            resp2, attempt2 = await actor.v1_get(PATH_VERSION, timeout=10.0)
            reason2 = actor.validate_response(resp2, attempt2, PATH_VERSION)
            after = actor.read_tuple(resp2)
            evidence["version_after"] = {"status": resp2.status, "validation": reason2 or "ok",
                                         "tuple": after}
            if reason2 or resp2.status != 200 or after == before:
                ok = False
            else:
                resp3, attempt3 = await actor.v1_get(PATH_FULL_POLICY, timeout=15.0)
                reason3 = actor.validate_response(resp3, attempt3, PATH_FULL_POLICY)
                applied = actor.read_tuple(resp3)
                signed = bool(resp3.header("X-NetGuard-Signature"))
                body = resp3.body or b""
                evidence["full_policy"] = {
                    "status": resp3.status, "validation": reason3 or "ok",
                    "signed": signed, "tuple": applied,
                    "body_has_kv_flat": (b'"kv"' in body and b'"flat"' in body),
                }
                if (reason3 or resp3.status != 200 or not signed
                        or applied != after
                        or not evidence["full_policy"]["body_has_kv_flat"]):
                    ok = False
                else:
                    actor.applied = applied
    except HttpError as ex:
        evidence["error"] = ex.kind
        ok = False
    return {"name": name, "status": "pass" if ok else "fail", "evidence": evidence}


def validate_report_completeness(report):
    """Load_ReportsThreadsMemoryFdAndFinalTuple: every required report field present."""
    name = "Load_ReportsThreadsMemoryFdAndFinalTuple"
    missing = []
    resources = report.get("resources") or []
    if not resources:
        missing.append("resources samples")
    else:
        last = resources[-1]
        for field in ("pendingDevices", "schedulerLagLastMs", "server_threads",
                      "threadPoolAvailable", "gcCollections", "server_workingSetBytes"):
            if last.get(field) is None:
                missing.append("resources.%s" % field)
        fd_field = last.get("server_fd_or_equivalent")
        if not fd_field or not fd_field.get("source"):
            missing.append("resources.server_fd_or_equivalent.source")
    finals = report.get("final_tuples") or []
    if not finals:
        missing.append("final_tuples")
    else:
        for row in finals:
            if not all(k in row for k in ("deviceId", "policyId", "rev", "hash")):
                missing.append("final_tuples row schema")
                break
    lat = report.get("latency_ms") or {}
    if not lat.get("watch"):
        missing.append("latency_ms.watch")
    if not report.get("counters"):
        missing.append("counters")
    if not report.get("thresholds"):
        missing.append("thresholds")
    return {
        "name": name,
        "status": "pass" if not missing else "fail",
        "evidence": {"missing": missing,
                     "resource_samples": len(resources),
                     "final_tuples": len(finals)},
    }


async def run_self_check(args, admin, ctx):
    """The four Task 15 Step 1 checks over a short real-HTTP run.
    Returns (watch_scenario, checks)."""
    actors = ctx["actors"]
    # short steady watch phase first (fills resources, latencies, final tuples)
    scenario = await run_watch(args, admin, ctx)
    checks = []
    checks.append(await check_independent_credentials(args, admin, ctx, actors))
    checks.append(await check_reconnect_timing(args, admin, ctx, actors))
    checks.append(await check_fallback_full_policy(args, admin, ctx, actors))
    # Load_ReportsThreadsMemoryFdAndFinalTuple runs on the FINAL report (async_main)
    try:
        await ctx["collector"].sample_once()
    except Exception:
        pass
    return scenario, checks


# ---------------------------------------------------------------------------
# Preflight, thresholds, main
# ---------------------------------------------------------------------------

async def preflight(admin):
    """All pre-conditions; any unmet item -> preflight failure (exit 2), never a pass."""
    checked = {}
    unmet = []
    try:
        version, features = await admin.probe_public()
        checked["server_reachable"] = version.status == 200
        if version.status != 200:
            unmet.append("server_unreachable: GET /api/version -> %s" % version.status)
    except Exception as ex:
        checked["server_reachable"] = False
        unmet.append("server_unreachable: %s" % ex)
        return {"ok": False, "checked": checked, "unmet": unmet}
    try:
        body = json.loads(features.body.decode("utf-8"))
        caps = body.get("features") or {}
        checked["policyWatchV1"] = caps.get("policyWatchV1")
        checked["policyVersionV1"] = caps.get("policyVersionV1")
        checked["effectiveHashSha256"] = caps.get("effectiveHashSha256")
        if not caps.get("policyWatchV1"):
            unmet.append("v1_watch_not_enabled: /api/version.features policyWatchV1 != true")
        if not caps.get("policyVersionV1"):
            unmet.append("v1_version_not_enabled: policyVersionV1 != true")
        if not caps.get("effectiveHashSha256"):
            unmet.append("v1_hash_not_enabled: effectiveHashSha256 != true")
    except Exception as ex:
        checked["features_parse"] = False
        unmet.append("version.features_unparseable: %s" % ex)
    try:
        await admin.login()
        checked["admin_login"] = True
    except Exception as ex:
        checked["admin_login"] = False
        unmet.append("admin_login_failed: %s" % ex)
        return {"ok": False, "checked": checked, "unmet": unmet}
    try:
        status = await admin.watch_status()
        checked["watch_status_admin_only"] = True
        checked["v1_open"] = (status.get("watch") or {}).get("v1Open")
        if not checked["v1_open"]:
            unmet.append("v1_http_not_open: /api/watch/status watch.v1Open != true")
    except Exception as ex:
        checked["watch_status_admin_only"] = False
        unmet.append("watch_status_failed: %s" % ex)
    return {"ok": len(unmet) == 0, "checked": checked, "unmet": unmet}


async def provision_devices(args, admin, report, creds):
    """Provision every device with an independent >= 256-bit secret via the admin API."""
    lat = report["latencies"].setdefault("provision", LatencyHistogram())
    sem = asyncio.Semaphore(8)

    async def one(cred):
        async with sem:
            t0 = time.monotonic()
            await admin.provision(cred)
            lat.add((time.monotonic() - t0) * 1000.0)

    await asyncio.gather(*[one(c) for c in creds])
    report["preflight"]["checked"]["devices_provisioned"] = len(creds)


def build_thresholds(args, report, scenarios):
    """The spec-15 gates. On non-target hardware they are observed_only / not_run -
    NEVER pass. --target-hardware switches them to real pass/fail evaluation."""
    lat = report.get("latency_ms") or {}
    watch = lat.get("watch") or {}
    is_target = bool(args.target_hardware)
    rows = []

    def row(gate, status, observed=None, note=None):
        rows.append({"gate": gate, "status": status, "observed": observed, "note": note})

    def scope_note():
        return ("target hardware run" if is_target else
                "local pre-check hardware (NOT the Kylin V10 ARM64 target): observed only, "
                "no capacity claim")

    watch_ok = (watch.get("p95_ms") is not None and watch.get("p95_ms") <= 1000
                and watch.get("p99_ms") is not None and watch.get("p99_ms") <= 2000)
    row("change response p95<=1000ms p99<=2000ms",
        ("pass" if watch_ok else "fail") if is_target else "observed_only",
        {"p95_ms": watch.get("p95_ms"), "p99_ms": watch.get("p99_ms"),
         "n": watch.get("n")}, scope_note())
    sync = next((s for s in scenarios if s.get("name") == "sync204_same_deadline"), None)
    if sync:
        row("204 p99 <= timeout+500ms",
            ("pass" if sync["p99_vs_timeout_plus_500ms"]["within"] else "fail")
            if is_target else "observed_only",
            sync["p99_vs_timeout_plus_500ms"], scope_note())
    else:
        row("204 p99 <= timeout+500ms", "not_run", None, "sync204 mode not executed in this run")
    resources = report.get("resources") or []
    last_res = resources[-1] if resources else {}
    row("500->5000 thread increment <= 32", "not_run", None,
        "needs the 5000-device target run (threads observed: %s)" % last_res.get("server_threads"))
    row("private bytes increment <= 512MiB, no growth across rounds", "not_run", None,
        "needs two 2-hour 5000-device target rounds (workingSet observed: %s)"
        % last_res.get("server_workingSetBytes"))
    row("fd peak <= 32768", "not_run", None,
        "needs target hardware fd measurement (platform equivalent observed: %s)"
        % ((last_res.get("server_fd_or_equivalent") or {}).get("value")))
    row("6001st distinct device 429", "not_run", None, "needs 6001+ devices (target)")
    row("all-version downgrade 1000-2500 version req/s", "not_run", None,
        "needs the 2-hour 5000-device target downgrade run")
    row("exit downgrade within 240s of Watch health", "not_run", None, "target fault scenario")
    counters = report.get("counters") or {}
    row("zero double-write / double-close / pending leak", "observed_only", {
        "writeFailures": (resources[-1].get("writeFailures") if resources else None),
        "forceClosedWrites": (resources[-1].get("forceClosedWrites") if resources else None),
        "abnormalReplacements": (resources[-1].get("abnormalReplacements") if resources else None),
        "pendingDevices": (resources[-1].get("pendingDevices") if resources else None),
    }, "server counters observed; the full proof needs the target run")
    row("5000 first-auth registration cold start", "not_run", None,
        "needs --mode cold-start on the target machine with a fresh data root")
    return rows


def build_not_run(args, scenarios):
    items = []
    names = set(s.get("name") for s in scenarios)
    if "fault_matrix" not in names:
        items.append({"item": "fault_matrix (server kill/restart, durable replay across restart)",
                      "reason": "fault mode not executed in this run"})
    if "version_fallback" not in names:
        items.append({"item": "all_version_downgrade_2h_5000",
                      "reason": "target-hardware scenario"})
    if "cold_start_first_registration" not in names:
        items.append({"item": "5000_first_auth_registration_cold_start",
                      "reason": "target-hardware scenario (needs fresh publisher state)"})
    items.append({"item": "kylin_v10_arm64_two_round_2h_5000_watch",
                  "reason": "no Kylin V10 ARM64 target hardware on this machine"})
    items.append({"item": "kylin_v10_arm64_2h_5000_full_version_downgrade",
                  "reason": "no Kylin V10 ARM64 target hardware on this machine"})
    items.append({"item": "publish_fsync_count_latency_and_configlock_hold",
                  "reason": "not externally observable; needs server-side counters on the target"})
    return items


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="NetGuard Watch v1 real-HTTP load / fault matrix / acceptance precheck")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8888)
    parser.add_argument("--mode", required=True,
                        choices=["watch", "self-check", "version-fallback", "sync204",
                                 "fault", "storm", "limit429", "cold-start"])
    parser.add_argument("--devices", type=int, default=50)
    parser.add_argument("--duration", type=float, default=60.0)
    parser.add_argument("--timeout-ms", type=int, default=WATCH_TIMEOUT_DEFAULT_MS)
    parser.add_argument("--output", default=None,
                        help="isolated report JSON path (required for acceptance evidence)")
    parser.add_argument("--admin-user", default="admin")
    parser.add_argument("--admin-password", default="Admin@8888",
                        help="default matches a FRESH isolated server data root only")
    parser.add_argument("--no-provision", action="store_true",
                        help="do not provision devices (use the already-provisioned ones)")
    parser.add_argument("--keep-alive", action="store_true",
                        help="reuse one connection per device (default: close per request, "
                             "matching the production wire KeepAlive=false)")
    parser.add_argument("--mutate-at", type=float, default=None,
                        help="seconds into the run to trigger one real policy update")
    parser.add_argument("--rebinds", type=int, default=100, help="storm mode: identity rebind count")
    parser.add_argument("--collect-interval", type=float, default=5.0)
    parser.add_argument("--server-cmd", default=None,
                        help="command that starts the ISOLATED server (fault/cold-start modes); "
                             "the tool sets NG_DATA_ROOT from --server-data-root and kills only "
                             "this process")
    parser.add_argument("--server-data-root", default=None)
    parser.add_argument("--server-pid", type=int, default=None,
                        help="server pid for fd/handle sampling when the tool does not own the server")
    parser.add_argument("--server-log", default=None)
    parser.add_argument("--target-hardware", action="store_true",
                        help="declare this run as the Kylin V10 ARM64 target run "
                             "(thresholds then evaluate as pass/fail instead of observed_only)")
    parser.add_argument("--device-prefix", default="PC-WLOAD")
    return parser.parse_args(argv)


def validate_inputs(args):
    problems = []
    if args.devices < 1:
        problems.append("--devices must be >= 1")
    if args.duration <= 0:
        problems.append("--duration must be > 0")
    if not (1 <= args.port <= 65535):
        problems.append("--port out of range")
    if args.mode == "watch" and not (MIN_WATCH_TIMEOUT_MS <= args.timeout_ms <= MAX_WATCH_TIMEOUT_MS):
        problems.append("--timeout-ms must be %d..%d for watch requests"
                        % (MIN_WATCH_TIMEOUT_MS, MAX_WATCH_TIMEOUT_MS))
    if args.mode == "cold-start" and not args.server_cmd:
        problems.append("--mode cold-start requires --server-cmd")
    if not args.host:
        problems.append("--host is required")
    if args.mutate_at is not None and args.mutate_at < 0:
        problems.append("--mutate-at must be >= 0")
    if not args.output:
        problems.append("--output report path is required for acceptance evidence")
    else:
        out_dir = os.path.dirname(os.path.abspath(args.output))
        if not os.path.isdir(out_dir):
            problems.append("--output directory does not exist: %s" % out_dir)
    return problems


async def async_main(args):
    lat_watch = LatencyHistogram()
    latencies = {"watch": lat_watch}
    report = {
        "tool": "ng_watch_load",
        "tool_version": TOOL_VERSION,
        "generated_utc": utc_iso_ms(),
        "meta": {
            "command": sys.argv,
            "mode": args.mode,
            "devices": args.devices,
            "duration_s": args.duration,
            "host": args.host,
            "port": args.port,
            "timeout_ms": args.timeout_ms,
            "keep_alive": bool(args.keep_alive),
            "python": platform.python_version(),
            "platform": platform.platform(),
            "system": platform.system(),
            "machine": platform.machine(),
            "target_hardware_declared": bool(args.target_hardware),
            "server_pid": args.server_pid,
        },
        "preflight": {},
        "scenarios": [],
        "checks": [],
        "counters": None,
        "latency_ms": {},
        "resources": [],
        "final_tuples": [],
        "thresholds": [],
        "not_run": [],
        "verdict": None,
        "verdict_reason": "",
    }
    report["_latencies"] = latencies
    report["latencies"] = latencies  # live reference (replaced by serialised JSON at the end)

    admin = AdminClient(args.host, args.port, args.admin_user, args.admin_password)
    server = ServerProc(args) if args.server_cmd else None
    if server is not None:
        # the tool owns the isolated server lifecycle: start it BEFORE the preflight
        # (NG_DATA_ROOT comes from --server-data-root; kill() stops only this process)
        server.start()
        await server.wait_ready(timeout=90.0, probe=admin.probe_public)
    pre = await preflight(admin)
    report["preflight"] = pre
    if not pre["ok"]:
        report["verdict"] = "fail"
        report["verdict_reason"] = ("preflight failed (never a capacity pass): "
                                    + "; ".join(pre["unmet"]))
        report["thresholds"] = build_thresholds(args, report, [])
        report["not_run"] = [{"item": "all scenarios", "reason": "preflight failed"}]
        return report, EXIT_PREFLIGHT

    counters = Counters()
    creds = [DeviceCredential("%s-%05d" % (args.device_prefix, i),
                             "key-%s-%05d" % (args.device_prefix.lower(), i),
                             os.urandom(32))
             for i in range(args.devices)]
    if not args.no_provision:
        await provision_devices(args, admin, report, creds)
        if args.mode == "cold-start":
            # NO auth probe here: in cold-start mode the FIRST authenticated v1 request
            # of every device must be its approval-gated re-registration, so a probe
            # would create the binding and destroy the scenario's precondition.
            report["preflight"]["checked"]["device_auth_probe"] = (
                "skipped (cold-start mode: the rebind IS the first authenticated request)")
        else:
            # verify a provisioned device REALLY authenticates end to end (unknown-key gate)
            probe = DeviceActor(creds[0], new_hex32(), counters, args.timeout_ms, args, lat_watch)
            try:
                resp, attempt = await probe.v1_get(PATH_VERSION, timeout=10.0)
                reason = probe.validate_response(resp, attempt, PATH_VERSION)
                if reason or resp.status != 200:
                    report["preflight"]["ok"] = False
                    report["preflight"]["unmet"].append(
                        "provisioned_device_auth_failed: status=%s validation=%s"
                        % (resp.status, reason or "ok"))
            except HttpError as ex:
                report["preflight"]["ok"] = False
                report["preflight"]["unmet"].append(
                    "provisioned_device_auth_failed: %s" % ex.kind)
            if not report["preflight"]["ok"]:
                report["verdict"] = "fail"
                report["verdict_reason"] = ("preflight failed: provisioned device cannot "
                                            "authenticate")
                return report, EXIT_PREFLIGHT
    else:
        report["preflight"]["checked"]["devices_provisioned"] = "not_provisioned_by_this_run"

    actors = [DeviceActor(c, new_hex32(), counters, args.timeout_ms, args, lat_watch)
              for c in creds]
    for a in actors:
        _attach_backoff(a)
    t0 = time.monotonic()
    collector = ResourceCollector(admin, args, args.server_pid, t0)
    stop_event = asyncio.Event()
    gate_failed = [False]

    def fail():
        gate_failed[0] = True

    ctx = {
        "actors": actors,
        "counters": counters,
        "collector": collector,
        "stop_event": stop_event,
        "server": server,
        "t0": t0,
        "latencies": latencies,
        "gate_failed": False,
    }
    report["_ctx"] = ctx

    try:
        if args.mode == "watch":
            report["scenarios"].append(await run_watch(args, admin, ctx))
        elif args.mode == "self-check":
            scenario, checks = await run_self_check(args, admin, ctx)
            report["scenarios"].append(scenario)
            report["checks"] = checks
        elif args.mode == "version-fallback":
            report["scenarios"].append(await run_version_fallback(args, admin, ctx))
        elif args.mode == "sync204":
            report["scenarios"].append(await run_sync204(args, admin, ctx))
        elif args.mode == "fault":
            report["scenarios"].append(await run_fault(args, admin, ctx))
        elif args.mode == "storm":
            report["scenarios"].append(await run_storm(args, admin, ctx))
        elif args.mode == "limit429":
            report["scenarios"].append(await run_limit429(args, admin, ctx))
        elif args.mode == "cold-start":
            report["scenarios"].append(await run_cold_start(args, admin, ctx))
    finally:
        for actor in actors:
            try:
                await actor.transport.abort_open()
            except Exception:
                pass
        # final sample BEFORE killing the managed server (a dead server has no metrics)
        try:
            await collector.sample_once()
        except Exception:
            pass
        if server is not None:
            server.kill()

    # final tuples
    report["final_tuples"] = [{
        "deviceId": a.cred.device_id,
        "policyId": a.applied["policyId"],
        "rev": a.applied["rev"],
        "hash": a.applied["hash"],
        "valid_responses": a.valid_responses,
        "converged": bool(a.applied["policyId"]),
    } for a in actors]
    report["counters"] = counters.snapshot()
    if INVALID_SAMPLES:
        # bounded raw captures for diagnosis (headers/body heads only; no secrets)
        report["invalid_samples"] = list(INVALID_SAMPLES)
    report["latency_ms"] = {k: (v.to_json() if isinstance(v, LatencyHistogram) else v)
                            for k, v in latencies.items()}
    report["resources"] = collector.samples
    report["thresholds"] = build_thresholds(args, report, report["scenarios"])
    report["not_run"] = build_not_run(args, report["scenarios"])

    # every run must produce a complete report (the Load_Reports* invariant)
    completeness = validate_report_completeness(report)
    if not any(c.get("name") == completeness["name"] for c in report["checks"]):
        if args.mode == "self-check" or completeness["status"] == "fail":
            report["checks"].append(completeness)

    gate = ctx.get("gate_failed") or gate_failed[0]
    if any(c.get("status") == "fail" for c in report["checks"]):
        gate = True
    if any(s.get("status") == "fail" for s in report["scenarios"]):
        gate = True
    if gate:
        report["verdict"] = "fail"
        report["verdict_reason"] = "one or more checks/scenarios failed - see checks/thresholds"
        return report, EXIT_GATE
    report["verdict"] = "pass"
    report["verdict_reason"] = (
        "pre-check invariants passed on THIS hardware (real HTTP, per-device credentials, "
        "signature + durable-replay validation, report completeness). This is NOT the "
        "target Kylin V10 ARM64 capacity acceptance - see thresholds/not_run.")
    return report, EXIT_OK


def main(argv):
    args = parse_args(argv)
    problems = validate_inputs(args)
    if problems:
        sys.stderr.write("INPUT-VALIDATION-FAILED:\n")
        for p in problems:
            sys.stderr.write("  - %s\n" % p)
        return EXIT_PREFLIGHT
    if sys.version_info < (3, 7):
        sys.stderr.write("python 3.7+ required (Kylin V10 stock python3.7 is supported)\n")
        return EXIT_PREFLIGHT
    report, code = asyncio.run(async_main(args))
    report.pop("_ctx", None)
    report.pop("_latencies", None)
    report.pop("latencies", None)  # live histogram objects - latency_ms carries the JSON form
    text = json.dumps(report, indent=1, ensure_ascii=False)
    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write(text)
    summary = {
        "verdict": report.get("verdict"),
        "reason": report.get("verdict_reason"),
        "preflight_ok": (report.get("preflight") or {}).get("ok"),
        "unmet": (report.get("preflight") or {}).get("unmet"),
        "scenarios": [(s.get("name"), s.get("status")) for s in report.get("scenarios", [])],
        "checks": [(c.get("name"), c.get("status")) for c in report.get("checks", [])],
    }
    sys.stdout.write(json.dumps(summary, indent=1, ensure_ascii=False) + "\n")
    sys.stdout.write("report: %s\n" % args.output)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
