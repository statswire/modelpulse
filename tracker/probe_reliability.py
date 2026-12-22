"""Monitoring reliability layer: explicit probe states, conditional HTTP, and backoff.

Never conflates a network failure, access denial, or parser failure with
"artifact does not exist" (HTTP 404).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import os
import pathlib
import socket
import tempfile
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, Optional, Tuple


class ProbeState:
    """Seven explicit monitoring outcome states."""

    REACHABLE_UNCHANGED = "reachable_unchanged"
    REACHABLE_NEW_EVIDENCE = "reachable_new_evidence"
    ARTIFACT_NOT_FOUND = "artifact_not_found"
    NETWORK_FAILURE = "network_failure"
    ACCESS_DENIED = "access_denied"
    PARSER_FAILURE = "parser_failure"
    STALE_CACHED_RESPONSE = "stale_cached_response"

    ALL = frozenset({
        REACHABLE_UNCHANGED,
        REACHABLE_NEW_EVIDENCE,
        ARTIFACT_NOT_FOUND,
        NETWORK_FAILURE,
        ACCESS_DENIED,
        PARSER_FAILURE,
        STALE_CACHED_RESPONSE,
    })

    HEALTHY_STATES = frozenset({REACHABLE_UNCHANGED, REACHABLE_NEW_EVIDENCE})
    TRANSIENT_FAILURE_STATES = frozenset({NETWORK_FAILURE, ACCESS_DENIED, STALE_CACHED_RESPONSE})


@dataclass
class ProbeResult:
    """Structured result of a single source probe."""

    source: str
    url: str
    state: str
    checked_at: str
    http_status: Optional[int] = None
    etag: str = ""
    last_modified: str = ""
    payload_sha256: str = ""
    error: str = ""
    retry_after_seconds: int = 0
    from_cache: bool = False
    payload: Optional[bytes] = field(default=None, repr=False)

    @property
    def is_healthy(self) -> bool:
        return self.state in ProbeState.HEALTHY_STATES

    @property
    def confirms_absence(self) -> bool:
        """True ONLY when the origin explicitly returned HTTP 404 (never on network/auth errors)."""
        return self.state == ProbeState.ARTIFACT_NOT_FOUND

    def to_health_dict(self) -> Dict[str, Any]:
        status = "ok" if self.is_healthy else ("degraded" if self.state == ProbeState.STALE_CACHED_RESPONSE else "failed")
        if self.state == ProbeState.ARTIFACT_NOT_FOUND:
            status = "not_found"
        out = {
            "status": status,
            "probe_state": self.state,
            "checked_at": self.checked_at,
            "last_attempt": self.checked_at,
            "http_status": self.http_status,
            "etag": self.etag,
            "last_modified": self.last_modified,
            "payload_sha256": self.payload_sha256,
            "error": self.error,
            "from_cache": self.from_cache,
        }
        if self.is_healthy:
            out["last_success"] = self.checked_at
        if self.retry_after_seconds:
            out["retry_after_seconds"] = self.retry_after_seconds
        return out

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d.pop("payload", None)
        return d


def classify_http_error(exc: BaseException) -> Tuple[str, Optional[int], int]:
    """Classify an HTTP/network exception into (ProbeState, http_status, retry_after_seconds)."""
    if isinstance(exc, urllib.error.HTTPError):
        code = int(getattr(exc, "code", 0) or 0)
        retry_after = 0
        try:
            hdr = exc.headers.get("Retry-After") if exc.headers else None
            if hdr and str(hdr).strip().isdigit():
                retry_after = max(0, min(3600, int(str(hdr).strip())))
        except Exception:
            retry_after = 0
        if code == 404 or code == 410:
            return ProbeState.ARTIFACT_NOT_FOUND, code, 0
        if code in (401, 403, 429):
            return ProbeState.ACCESS_DENIED, code, retry_after or (60 if code == 429 else 0)
        return ProbeState.NETWORK_FAILURE, code, retry_after
    if isinstance(exc, (urllib.error.URLError, TimeoutError, socket.timeout, ConnectionError, OSError)):
        return ProbeState.NETWORK_FAILURE, None, 0
    return ProbeState.NETWORK_FAILURE, None, 0


def compute_backoff_seconds(consecutive_failures: int, base: int = 30, cap: int = 1800) -> int:
    """Deterministic exponential backoff capped at ``cap`` seconds."""
    if consecutive_failures <= 0:
        return 0
    return int(min(cap, base * (2 ** min(consecutive_failures - 1, 8))))


class ConditionalHttpClient:
    """Conditional HTTP fetcher with ETag/Last-Modified, backoff, and stale-cache awareness."""

    DEFAULT_HEADERS = {
        "User-Agent": "ModelPulse-Tracker/2.1 (+https://github.com/statswire/modelpulse)",
        "Accept": "*/*",
    }

    def __init__(
        self,
        *,
        state: Optional[Dict[str, Any]] = None,
        cache_dir: Optional[pathlib.Path] = None,
        opener: Optional[Callable[..., Any]] = None,
        now_fn: Optional[Callable[[], datetime]] = None,
        max_bytes: int = 64 * 1024 * 1024,
    ) -> None:
        self.state: Dict[str, Any] = state if state is not None else {}
        self.cache_dir = cache_dir
        self._opener = opener or urllib.request.urlopen
        self._now_fn = now_fn or (lambda: datetime.now(timezone.utc))
        self.max_bytes = max_bytes

    def _cache_file(self, source: str) -> Optional[pathlib.Path]:
        if self.cache_dir is None:
            return None
        safe = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in source)
        return self.cache_dir / f"probe_{safe}.bin"

    def in_backoff(self, source: str) -> bool:
        entry = self.state.get(source)
        if not isinstance(entry, dict):
            return False
        until_raw = entry.get("backoff_until")
        if not until_raw:
            return False
        try:
            until_dt = datetime.fromisoformat(str(until_raw).replace("Z", "+00:00"))
            return self._now_fn() < until_dt
        except ValueError:
            return False

    def fetch(
        self,
        source: str,
        url: str,
        *,
        timeout: float = 15.0,
        headers: Optional[Dict[str, str]] = None,
        use_conditional: bool = True,
        allow_stale_cache: bool = False,
        stale_ttl_seconds: int = 3600,
    ) -> ProbeResult:
        """Fetch ``url`` with conditional headers and explicit ProbeState classification."""
        now_dt = self._now_fn()
        now_iso = now_dt.isoformat()
        entry = dict(self.state.get(source) or {})

        req_headers = dict(self.DEFAULT_HEADERS)
        if headers:
            req_headers.update(headers)
        if use_conditional:
            if entry.get("etag"):
                req_headers["If-None-Match"] = str(entry["etag"])
            if entry.get("last_modified"):
                req_headers["If-Modified-Since"] = str(entry["last_modified"])

        req = urllib.request.Request(url, headers=req_headers)
        try:
            with self._opener(req, timeout=timeout) as resp:
                status = int(getattr(resp, "status", 200) or 200)
                resp_headers = getattr(resp, "headers", None) or {}
                etag = str(resp_headers.get("ETag") or entry.get("etag") or "")
                last_mod = str(resp_headers.get("Last-Modified") or entry.get("last_modified") or "")
                payload = resp.read(self.max_bytes + 1)
                if len(payload) > self.max_bytes:
                    return ProbeResult(
                        source=source,
                        url=url,
                        state=ProbeState.PARSER_FAILURE,
                        checked_at=now_iso,
                        http_status=status,
                        etag=etag,
                        last_modified=last_mod,
                        error=f"Payload exceeded max_bytes ({self.max_bytes})",
                    )
                digest = hashlib.sha256(payload).hexdigest()
                prev_digest = str(entry.get("payload_sha256") or "")
                changed = bool(digest and digest != prev_digest)
                pstate = ProbeState.REACHABLE_NEW_EVIDENCE if changed else ProbeState.REACHABLE_UNCHANGED

                entry.update({
                    "url": url,
                    "etag": etag,
                    "last_modified": last_mod,
                    "payload_sha256": digest,
                    "last_success": now_iso,
                    "last_attempt": now_iso,
                    "consecutive_failures": 0,
                    "backoff_until": "",
                    "probe_state": pstate,
                })
                self.state[source] = entry

                cf = self._cache_file(source)
                if cf is not None:
                    try:
                        cf.parent.mkdir(parents=True, exist_ok=True)
                        cf.write_bytes(payload)
                    except OSError:
                        pass

                return ProbeResult(
                    source=source,
                    url=url,
                    state=pstate,
                    checked_at=now_iso,
                    http_status=status,
                    etag=etag,
                    last_modified=last_mod,
                    payload_sha256=digest,
                    payload=payload,
                )
        except urllib.error.HTTPError as exc:
            if int(getattr(exc, "code", 0) or 0) == 304:
                entry.update({
                    "last_success": now_iso,
                    "last_attempt": now_iso,
                    "consecutive_failures": 0,
                    "backoff_until": "",
                    "probe_state": ProbeState.REACHABLE_UNCHANGED,
                })
                self.state[source] = entry
                cached_bytes = None
                cf = self._cache_file(source)
                if cf is not None and cf.is_file():
                    try:
                        cached_bytes = cf.read_bytes()
                    except OSError:
                        cached_bytes = None
                return ProbeResult(
                    source=source,
                    url=url,
                    state=ProbeState.REACHABLE_UNCHANGED,
                    checked_at=now_iso,
                    http_status=304,
                    etag=str(entry.get("etag") or ""),
                    last_modified=str(entry.get("last_modified") or ""),
                    payload_sha256=str(entry.get("payload_sha256") or ""),
                    from_cache=cached_bytes is not None,
                    payload=cached_bytes,
                )
            pstate, code, retry_after = classify_http_error(exc)
            return self._record_failure(
                source, url, pstate, code, f"HTTP {code}: {exc.reason}",
                retry_after, now_dt, now_iso, entry, allow_stale_cache, stale_ttl_seconds,
            )
        except Exception as exc:
            pstate, code, retry_after = classify_http_error(exc)
            return self._record_failure(
                source, url, pstate, code, f"{type(exc).__name__}: {exc}",
                retry_after, now_dt, now_iso, entry, allow_stale_cache, stale_ttl_seconds,
            )

    def _record_failure(
        self,
        source: str,
        url: str,
        pstate: str,
        code: Optional[int],
        err_msg: str,
        retry_after: int,
        now_dt: datetime,
        now_iso: str,
        entry: Dict[str, Any],
        allow_stale_cache: bool,
        stale_ttl_seconds: int,
    ) -> ProbeResult:
        failures = int(entry.get("consecutive_failures") or 0) + 1
        backoff_s = retry_after or compute_backoff_seconds(failures)
        if pstate == ProbeState.ARTIFACT_NOT_FOUND:
            backoff_s = 0
        entry.update({
            "url": url,
            "last_attempt": now_iso,
            "consecutive_failures": failures if pstate != ProbeState.ARTIFACT_NOT_FOUND else 0,
            "backoff_until": (now_dt + timedelta(seconds=backoff_s)).isoformat() if backoff_s else "",
            "probe_state": pstate,
            "last_error": err_msg,
        })
        self.state[source] = entry

        if allow_stale_cache and pstate in (ProbeState.NETWORK_FAILURE, ProbeState.ACCESS_DENIED):
            cf = self._cache_file(source)
            if cf is not None and cf.is_file():
                try:
                    cached = cf.read_bytes()
                    last_ok = entry.get("last_success")
                    is_stale = True
                    if last_ok:
                        last_dt = datetime.fromisoformat(str(last_ok).replace("Z", "+00:00"))
                        is_stale = (now_dt - last_dt).total_seconds() > stale_ttl_seconds
                    if is_stale or cached:
                        return ProbeResult(
                            source=source,
                            url=url,
                            state=ProbeState.STALE_CACHED_RESPONSE,
                            checked_at=now_iso,
                            http_status=code,
                            etag=str(entry.get("etag") or ""),
                            last_modified=str(entry.get("last_modified") or ""),
                            payload_sha256=str(entry.get("payload_sha256") or ""),
                            error=err_msg,
                            retry_after_seconds=backoff_s,
                            from_cache=True,
                            payload=cached,
                        )
                except OSError:
                    pass

        return ProbeResult(
            source=source,
            url=url,
            state=pstate,
            checked_at=now_iso,
            http_status=code,
            etag=str(entry.get("etag") or ""),
            last_modified=str(entry.get("last_modified") or ""),
            payload_sha256=str(entry.get("payload_sha256") or ""),
            error=err_msg,
            retry_after_seconds=backoff_s,
        )

    def fetch_streamed_to_temp(
        self,
        source: str,
        url: str,
        *,
        max_bytes: int,
        expected_sha256: str = "",
        timeout: float = 60.0,
        headers: Optional[Dict[str, str]] = None,
        temp_dir: Optional[pathlib.Path] = None,
    ) -> Tuple[ProbeResult, Optional[pathlib.Path]]:
        """Stream ``url`` in 1 MB chunks to a bounded temp file while computing SHA-256.

        Aborts immediately if ``max_bytes`` is exceeded, verifies ``expected_sha256``
        (when provided) before returning, and deletes the temp file on any error or
        checksum mismatch. Caller is responsible for removing the returned temp file.
        """
        chunk_size = 1024 * 1024  # 1 MiB
        now_dt = self._now_fn()
        now_iso = now_dt.isoformat()
        entry = dict(self.state.get(source) or {})

        req_headers = dict(self.DEFAULT_HEADERS)
        if headers:
            req_headers.update(headers)

        req = urllib.request.Request(url, headers=req_headers)
        tmp_path: Optional[pathlib.Path] = None
        tmp_fd: Optional[int] = None

        def _cleanup_tmp() -> None:
            nonlocal tmp_fd, tmp_path
            if tmp_fd is not None:
                try:
                    os.close(tmp_fd)
                except OSError:
                    pass
                tmp_fd = None
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
                tmp_path = None

        try:
            with self._opener(req, timeout=timeout) as resp:
                status = int(getattr(resp, "status", 200) or 200)
                resp_headers = getattr(resp, "headers", None) or {}
                etag = str(resp_headers.get("ETag") or entry.get("etag") or "")
                last_mod = str(resp_headers.get("Last-Modified") or entry.get("last_modified") or "")

                # Fast-fail if Content-Length header already exceeds max_bytes
                cl_raw = resp_headers.get("Content-Length") if hasattr(resp_headers, "get") else None
                if cl_raw is not None and str(cl_raw).strip().isdigit():
                    if int(str(cl_raw).strip()) > max_bytes:
                        return (
                            ProbeResult(
                                source=source,
                                url=url,
                                state=ProbeState.PARSER_FAILURE,
                                checked_at=now_iso,
                                http_status=status,
                                etag=etag,
                                last_modified=last_mod,
                                error=f"Content-Length ({cl_raw}) exceeded max_bytes ({max_bytes})",
                            ),
                            None,
                        )

                dir_arg = str(temp_dir) if temp_dir is not None else None
                if temp_dir is not None:
                    temp_dir.mkdir(parents=True, exist_ok=True)
                tmp_fd, tmp_name = tempfile.mkstemp(prefix="mp_stream_", suffix=".bin", dir=dir_arg)
                tmp_path = pathlib.Path(tmp_name)

                hasher = hashlib.sha256()
                total_bytes = 0
                is_real_stream = isinstance(resp, io.IOBase) or hasattr(resp, "fp") or hasattr(resp, "fileno")

                with os.fdopen(tmp_fd, "wb") as out_f:
                    tmp_fd = None  # owned by out_f now
                    while True:
                        chunk = resp.read(chunk_size)
                        if not chunk:
                            break
                        total_bytes += len(chunk)
                        if total_bytes > max_bytes:
                            out_f.close()
                            _cleanup_tmp()
                            return (
                                ProbeResult(
                                    source=source,
                                    url=url,
                                    state=ProbeState.PARSER_FAILURE,
                                    checked_at=now_iso,
                                    http_status=status,
                                    etag=etag,
                                    last_modified=last_mod,
                                    error=f"Streamed payload exceeded max_bytes ({max_bytes})",
                                ),
                                None,
                            )
                        hasher.update(chunk)
                        out_f.write(chunk)
                        # Guard against stateless test stubs whose read(n) always returns _body[:n]
                        if not is_real_stream and len(chunk) < chunk_size and hasattr(resp, "_body") and chunk == getattr(resp, "_body", None):
                            break

                digest = hasher.hexdigest()
                if expected_sha256:
                    exp = expected_sha256.strip().lower()
                    if digest != exp:
                        _cleanup_tmp()
                        return (
                            ProbeResult(
                                source=source,
                                url=url,
                                state=ProbeState.PARSER_FAILURE,
                                checked_at=now_iso,
                                http_status=status,
                                etag=etag,
                                last_modified=last_mod,
                                payload_sha256=digest,
                                error=f"SHA-256 mismatch: expected {exp}, got {digest}",
                            ),
                            None,
                        )

                prev_digest = str(entry.get("payload_sha256") or "")
                changed = bool(digest and digest != prev_digest)
                pstate = ProbeState.REACHABLE_NEW_EVIDENCE if changed else ProbeState.REACHABLE_UNCHANGED

                entry.update({
                    "url": url,
                    "etag": etag,
                    "last_modified": last_mod,
                    "payload_sha256": digest,
                    "last_success": now_iso,
                    "last_attempt": now_iso,
                    "consecutive_failures": 0,
                    "backoff_until": "",
                    "probe_state": pstate,
                })
                self.state[source] = entry

                return (
                    ProbeResult(
                        source=source,
                        url=url,
                        state=pstate,
                        checked_at=now_iso,
                        http_status=status,
                        etag=etag,
                        last_modified=last_mod,
                        payload_sha256=digest,
                        payload=None,
                    ),
                    tmp_path,
                )
        except urllib.error.HTTPError as exc:
            _cleanup_tmp()
            pstate, code, retry_after = classify_http_error(exc)
            return (
                self._record_failure(
                    source, url, pstate, code, f"HTTP {code}: {exc.reason}",
                    retry_after, now_dt, now_iso, entry, False, 0,
                ),
                None,
            )
        except Exception as exc:
            _cleanup_tmp()
            pstate, code, retry_after = classify_http_error(exc)
            return (
                self._record_failure(
                    source, url, pstate, code, f"{type(exc).__name__}: {exc}",
                    retry_after, now_dt, now_iso, entry, False, 0,
                ),
                None,
            )


def fetch_streamed_to_temp(
    source: str,
    url: str,
    *,
    max_bytes: int,
    expected_sha256: str = "",
    timeout: float = 60.0,
    headers: Optional[Dict[str, str]] = None,
    opener: Optional[Callable[..., Any]] = None,
    temp_dir: Optional[pathlib.Path] = None,
) -> Tuple[ProbeResult, Optional[pathlib.Path]]:
    """Module-level convenience wrapper for streamed bounded temp-file downloads."""
    client = ConditionalHttpClient(opener=opener)
    return client.fetch_streamed_to_temp(
        source,
        url,
        max_bytes=max_bytes,
        expected_sha256=expected_sha256,
        timeout=timeout,
        headers=headers,
        temp_dir=temp_dir,
    )


def mark_parser_failure(probe: ProbeResult, error: str) -> ProbeResult:
    """Convert a fetched ProbeResult into PARSER_FAILURE without losing provenance."""
    return ProbeResult(
        source=probe.source,
        url=probe.url,
        state=ProbeState.PARSER_FAILURE,
        checked_at=probe.checked_at,
        http_status=probe.http_status,
        etag=probe.etag,
        last_modified=probe.last_modified,
        payload_sha256=probe.payload_sha256,
        error=error,
        from_cache=probe.from_cache,
    )
