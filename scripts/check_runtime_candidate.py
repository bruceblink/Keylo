#!/usr/bin/env python3
"""Run a bounded loopback runtime candidate health and safety check.

The probe deliberately accepts only loopback URLs.  It produces local evidence
for startup latency, public health responses, readiness state and fixed
cardinality metrics without contacting a deployed service or printing response
bodies.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import statistics
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit, urlunsplit


LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
DEFAULT_REQUESTS = 20
DEFAULT_TIMEOUT_SECONDS = 2.0
DEFAULT_P95_MILLISECONDS = 1_000.0
DEFAULT_MAX_MILLISECONDS = 2_000.0
ALLOWED_METRIC_LABELS = {"le", "outcome", "status_class"}
SENSITIVE_MARKERS = (
    "password",
    "secret",
    "private key",
    "client_secret",
    "authorization: bearer",
)
NON_HTTP_DSN = re.compile(r"\b(?!https?://)[a-z][a-z0-9+.-]*://")
CREDENTIAL_URL = re.compile(r"\b[a-z][a-z0-9+.-]*://[^/\s\"'<>]*@")


@dataclass(frozen=True)
class HttpResult:
    status: int
    headers: dict[str, str]
    body: bytes
    elapsed_milliseconds: float


def normalize_loopback_url(value: str) -> str:
    """Validate and normalize a URL that cannot address a remote host."""

    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("base URL must use http or https")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("base URL must not contain credentials, query, or fragment")
    hostname = parsed.hostname
    if hostname is None or hostname.lower() not in LOOPBACK_HOSTS:
        raise ValueError("base URL must resolve to localhost, 127.0.0.1, or ::1")
    if parsed.path not in {"", "/"}:
        raise ValueError("base URL must not include a path")
    host = f"[{hostname}]" if ":" in hostname else hostname
    netloc = host if parsed.port is None else f"{host}:{parsed.port}"
    return urlunsplit((parsed.scheme, netloc, "", "", ""))


def _open_request(base_url: str, path: str, method: str, payload: bytes | None, timeout: float) -> HttpResult:
    request = urllib.request.Request(
        base_url + path,
        data=payload,
        headers={"Accept": "application/json, text/plain", "Content-Type": "application/json"},
        method=method,
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    started = time.perf_counter()
    try:
        response = opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as error:
        body = error.read()
        headers = {key.lower(): value for key, value in error.headers.items()}
        return HttpResult(error.code, headers, body, (time.perf_counter() - started) * 1_000)
    except (urllib.error.URLError, TimeoutError) as error:
        raise RuntimeError(f"loopback request failed for {path}: {type(error).__name__}") from error
    with response:
        return HttpResult(
            response.status,
            {key.lower(): value for key, value in response.headers.items()},
            response.read(),
            (time.perf_counter() - started) * 1_000,
        )


def _json_body(result: HttpResult, path: str) -> dict[str, Any]:
    try:
        value = json.loads(result.body)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise RuntimeError(f"{path} did not return JSON") from error
    if not isinstance(value, dict):
        raise RuntimeError(f"{path} returned a non-object JSON value")
    return value


def _assert_no_sensitive_markers(body: bytes, path: str) -> None:
    text = body.decode("utf-8", errors="replace").lower()
    if NON_HTTP_DSN.search(text) or CREDENTIAL_URL.search(text):
        raise RuntimeError(f"{path} response contains a sensitive marker")
    for marker in SENSITIVE_MARKERS:
        if marker in text:
            raise RuntimeError(f"{path} response contains a sensitive marker")


def _metric_labels(line: str) -> set[str]:
    if "{" not in line or "}" not in line:
        return set()
    labels = line.split("{", 1)[1].split("}", 1)[0]
    result = set()
    for item in labels.split(","):
        key = item.split("=", 1)[0].strip()
        if key:
            result.add(key)
    return result


def validate_metrics(result: HttpResult) -> None:
    """Check fixed-cardinality metric output without accepting identity labels."""

    if result.status != 200:
        raise RuntimeError("/metrics must return HTTP 200")
    text = result.body.decode("utf-8", errors="replace")
    if "keylo_http_requests_total" not in text:
        raise RuntimeError("/metrics omitted the HTTP request counter")
    for line in text.splitlines():
        labels = _metric_labels(line)
        if labels - ALLOWED_METRIC_LABELS:
            raise RuntimeError("/metrics contains an unapproved label key")
    _assert_no_sensitive_markers(result.body, "/metrics")


def _percentile(values: list[float], percentile: float) -> float:
    if not values:
        raise ValueError("at least one latency sample is required")
    ordered = sorted(values)
    rank = (len(ordered) - 1) * percentile
    lower = math.floor(rank)
    upper = math.ceil(rank)
    if lower == upper:
        return ordered[lower]
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (rank - lower)


def validate_latency_budget(
    latencies: list[float],
    minimum_samples: int,
    p95_limit: float,
    max_limit: float,
) -> dict[str, float]:
    """Validate a bounded local latency sample and return stable summary values."""

    if len(latencies) < minimum_samples:
        raise RuntimeError(f"at least {minimum_samples} latency samples are required")
    if any(not math.isfinite(value) or value < 0 for value in latencies):
        raise RuntimeError("latency samples must be finite and non-negative")
    p50 = statistics.median(latencies)
    p95 = _percentile(latencies, 0.95)
    maximum = max(latencies)
    if p95 > p95_limit:
        raise RuntimeError("p95 latency exceeded the local candidate budget")
    if maximum > max_limit:
        raise RuntimeError("maximum latency exceeded the local candidate budget")
    return {"p50_ms": round(p50, 3), "p95_ms": round(p95, 3), "max_ms": round(maximum, 3)}


def run_probe(
    base_url: str,
    requests: int = DEFAULT_REQUESTS,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    p95_limit: float = DEFAULT_P95_MILLISECONDS,
    max_limit: float = DEFAULT_MAX_MILLISECONDS,
) -> dict[str, Any]:
    """Run the loopback-only health, readiness and safety checks."""

    base_url = normalize_loopback_url(base_url)
    if not 10 <= requests <= 100:
        raise ValueError("requests must be between 10 and 100")
    if not 0 < timeout <= 10:
        raise ValueError("timeout must be greater than zero and at most 10 seconds")
    if not 0 < p95_limit <= max_limit:
        raise ValueError("latency budgets must be positive and ordered")

    health_latencies: list[float] = []
    for _ in range(requests):
        result = _open_request(base_url, "/healthz", "GET", None, timeout)
        if result.status != 200:
            raise RuntimeError("/healthz must return HTTP 200")
        body = _json_body(result, "/healthz")
        if body.get("status") != "ok" or body.get("service") != "keylo":
            raise RuntimeError("/healthz returned an unexpected status")
        _assert_no_sensitive_markers(result.body, "/healthz")
        health_latencies.append(result.elapsed_milliseconds)

    readiness = _open_request(base_url, "/readyz", "GET", None, timeout)
    if readiness.status not in {200, 503}:
        raise RuntimeError("/readyz must return HTTP 200 or 503")
    readiness_body = _json_body(readiness, "/readyz")
    expected_status = "ok" if readiness.status == 200 else "error"
    if readiness_body.get("status") != expected_status:
        raise RuntimeError("/readyz status does not match its HTTP status")
    _assert_no_sensitive_markers(readiness.body, "/readyz")

    metrics = _open_request(base_url, "/metrics", "GET", None, timeout)
    validate_metrics(metrics)

    protected = _open_request(base_url, "/protected", "GET", None, timeout)
    if protected.status != 401:
        raise RuntimeError("/protected must reject an anonymous request")
    _assert_no_sensitive_markers(protected.body, "/protected")

    invalid_token = _open_request(
        base_url,
        "/v1/auth/token",
        "POST",
        b"{}",
        timeout,
    )
    if invalid_token.status != 422:
        raise RuntimeError("invalid token payload must return HTTP 422")
    _assert_no_sensitive_markers(invalid_token.body, "/v1/auth/token")

    return {
        "result": "passed",
        "scope": "isolated-loopback",
        "base_host": urlsplit(base_url).hostname,
        "health_requests": requests,
        "latency_budget_ms": {"p95": p95_limit, "max": max_limit},
        "health_latency_ms": validate_latency_budget(
            health_latencies, requests, p95_limit, max_limit
        ),
        "readiness_status": readiness.status,
        "safety_checks": {
            "health_response": "passed",
            "readiness_response": "passed",
            "metrics_cardinality": "passed",
            "anonymous_protected_route": "passed",
            "invalid_token_payload": "passed",
        },
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base_url", help="loopback URL of the local candidate service")
    parser.add_argument("--requests", type=int, default=DEFAULT_REQUESTS)
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_SECONDS)
    parser.add_argument("--p95-ms", type=float, default=DEFAULT_P95_MILLISECONDS)
    parser.add_argument("--max-ms", type=float, default=DEFAULT_MAX_MILLISECONDS)
    parser.add_argument("--json", dest="json_path", help="write the redacted report to a file")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        report = run_probe(args.base_url, args.requests, args.timeout, args.p95_ms, args.max_ms)
    except (RuntimeError, ValueError) as error:
        print(f"runtime candidate check failed: {error}", file=sys.stderr)
        return 1
    encoded = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.json_path:
        try:
            with open(args.json_path, "x", encoding="utf-8") as output:
                output.write(encoded)
        except OSError as error:
            print(
                "runtime candidate check failed: cannot write report: "
                f"{type(error).__name__}",
                file=sys.stderr,
            )
            return 1
    print(encoded, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
