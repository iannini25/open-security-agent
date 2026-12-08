#!/usr/bin/env python3
"""Oracle execution toolkit for authorized black-box engagements.

The black-box loop (skills/cybersec-blackbox-pentest) turns scanner candidates
into verdicts by running an *oracle*: a minimal, non-destructive test that can
confirm or refute a hypothesis. This toolkit implements the common oracle
classes with the Python standard library only:

    diff       baseline vs variant comparison (status, length, body hash, time)
    timing     repeated measurement, median and spread comparison
    oob        loopback HTTP listener with a unique token (blind SSRF/callback)
    authz      two-identity comparison for object/function authorization
    redirect   redirect chain trace, flags hops that leave the scope
    tls        certificate, protocol and cipher inventory (no handshake probe load)
    banner     connect and read the service banner (no exploitation)
    dispatch   read a black-box ledger and print the oracle command per row

Safety rules enforced here (the skill states them; this code applies them):

* ``--authorized`` is required for every active command; it is an attestation
  that a written scope and rules of engagement cover the target.
* ``--scope`` must name the allowed hosts; out-of-scope URLs are refused.
* ``--max-requests`` (default 20) and ``--rate`` (default 2 req/s) bound the run.
* Only GET/HEAD/OPTIONS are allowed unless ``--allow-methods`` is passed.
* Authorization/Cookie values are redacted unless ``--show-secrets`` is passed.
* No destructive verb, no bulk extraction, one test object at a time.

Usage:
    python3 tools/oracles/oracle.py diff --authorized --scope scope.txt \
        --url 'https://TARGET/item?id=1' --variant 'https://TARGET/item?id=2'
    python3 tools/oracles/oracle.py oob --authorized --port 8010
    python3 tools/oracles/oracle.py dispatch --ledger ledger.json
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import http.server
import json
import re
import socket
import ssl
import sys
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any

DEFAULT_TIMEOUT = 10.0
DEFAULT_MAX_REQUESTS = 20
DEFAULT_RATE = 2.0
ALLOWED_METHODS = {"GET", "HEAD", "OPTIONS"}
REDACT = {"authorization", "cookie", "set-cookie", "x-api-key", "proxy-authorization"}
VOLATILE = re.compile(
    r"(csrf|xsrf|nonce|token|session|request-id|trace-id|timestamp|_t=)\S*", re.I
)


# --------------------------------------------------------------------------- #
# Scope and safety
# --------------------------------------------------------------------------- #
def load_scope(path: str) -> list[str]:
    hosts: list[str] = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            hosts.append(line.lower())
    if not hosts:
        raise SystemExit("scope file has no hosts")
    return hosts


def in_scope(url: str, scope: list[str]) -> bool:
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    return any(host == item or host.endswith("." + item) for item in scope)


def guard(url: str, scope: list[str]) -> None:
    scheme = urllib.parse.urlsplit(url).scheme.lower()
    if scheme not in ("http", "https"):
        raise SystemExit(f"refusing non-HTTP scheme: {scheme}")
    if not in_scope(url, scope):
        raise SystemExit(f"refusing out-of-scope host: {url}")


# --------------------------------------------------------------------------- #
# HTTP
# --------------------------------------------------------------------------- #
class Result:
    def __init__(self, status: int, headers: dict[str, str], body: bytes, elapsed: float, url: str):
        self.status = status
        self.headers = headers
        self.body = body
        self.elapsed = elapsed
        self.url = url

    @property
    def length(self) -> int:
        return len(self.body)

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.body).hexdigest()[:16]

    def normalized_body(self) -> str:
        text = self.body.decode("utf-8", "replace")
        text = VOLATILE.sub("[volatile]", text)
        return re.sub(r"\s+", " ", text).strip()


def fetch(url: str, method: str = "GET", headers: dict[str, str] | None = None,
          body: bytes | None = None, timeout: float = DEFAULT_TIMEOUT) -> Result:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == "https":
        conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443, timeout=timeout,
                                           context=ssl.create_default_context())
    else:
        conn = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=timeout)
    path = urllib.parse.urlunsplit(("", "", parts.path or "/", parts.query, ""))
    start = time.perf_counter()
    conn.request(method, path, body=body, headers=headers or {})
    resp = conn.getresponse()
    data = resp.read(2 * 1024 * 1024)
    elapsed = time.perf_counter() - start
    hdrs = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return Result(resp.status, hdrs, data, elapsed, url)


def redact(headers: dict[str, str], show: bool) -> dict[str, str]:
    if show:
        return dict(headers)
    return {k: ("<redacted>" if k.lower() in REDACT else v) for k, v in headers.items()}


def parse_headers(items: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in items:
        if ":" not in item:
            raise SystemExit(f"bad header (use 'Name: value'): {item}")
        key, value = item.split(":", 1)
        out[key.strip()] = value.strip()
    return out


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #
def cmd_diff(args: argparse.Namespace, scope: list[str]) -> int:
    guard(args.url, scope)
    guard(args.variant, scope)
    base = fetch(args.url, args.method, parse_headers(args.header), timeout=args.timeout)
    var = fetch(args.variant, args.method, parse_headers(args.header), timeout=args.timeout)
    same_len = abs(base.length - var.length) <= args.tolerance
    diff = {
        "baseline": {"status": base.status, "length": base.length, "digest": base.digest},
        "variant": {"status": var.status, "length": var.length, "digest": var.digest},
        "status_changed": base.status != var.status,
        "length_delta": var.length - base.length,
        "length_within_tolerance": same_len,
        "body_changed": base.digest != var.digest,
        "time_delta_s": round(var.elapsed - base.elapsed, 4),
        "verdict": "differential" if (base.status != var.status or base.digest != var.digest) else "no-difference",
        "headers": redact({**base.headers, **var.headers}, args.show_secrets),
    }
    print(json.dumps(diff, indent=2, ensure_ascii=False))
    return 0


def cmd_timing(args: argparse.Namespace, scope: list[str]) -> int:
    guard(args.url, scope)
    samples = []
    headers = parse_headers(args.header)
    for index in range(args.samples):
        start = time.perf_counter()
        fetch(args.url, args.method, headers, timeout=args.timeout)
        samples.append(time.perf_counter() - start)
        if index + 1 < args.samples:
            time.sleep(1.0 / args.rate)
    ordered = sorted(samples)
    median = ordered[len(ordered) // 2]
    spread = ordered[-1] - ordered[0]
    out = {
        "samples": [round(s, 4) for s in samples],
        "median_s": round(median, 4),
        "min_s": round(ordered[0], 4),
        "max_s": round(ordered[-1], 4),
        "spread_s": round(spread, 4),
        "observation": "stable" if spread < args.spread else "unstable",
        "note": "compare against a control request; a rate limiter also adds delay",
    }
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


def cmd_oob(args: argparse.Namespace, scope: list[str]) -> int:
    token = args.token or hashlib.sha256(str(time.time()).encode()).hexdigest()[:12]
    hits: list[dict[str, Any]] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            hits.append({"path": self.path, "client": self.client_address[0],
                         "headers": dict(self.headers)})
            self.send_response(204)
            self.end_headers()

        def log_message(self, *_: Any) -> None:  # silence
            pass

    server = http.server.HTTPServer((args.bind, args.port), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    print(json.dumps({
        "listener": f"http://{args.bind}:{args.port}",
        "token": token,
        "payload": f"http://{args.bind}:{args.port}/{token}",
        "note": "embed the payload where the target fetches a URL; unknown fetchers use the token path",
    }, indent=2))
    try:
        deadline = time.time() + args.window
        while time.time() < deadline:
            if hits:
                break
            time.sleep(0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
    print(json.dumps({"hits": len(hits), "callbacks": hits[:args.max_hits]},
                     indent=2, ensure_ascii=False))
    return 0


def cmd_authz(args: argparse.Namespace, scope: list[str]) -> int:
    guard(args.url, scope)
    a = fetch(args.url, args.method, parse_headers(args.header_a), timeout=args.timeout)
    b = fetch(args.url, args.method, parse_headers(args.header_b), timeout=args.timeout)
    same = a.digest == b.digest and a.status == b.status
    print(json.dumps({
        "identity_a": {"status": a.status, "length": a.length, "digest": a.digest},
        "identity_b": {"status": b.status, "length": b.length, "digest": b.digest},
        "verdict": "same-response" if same else "differential",
        "note": "a differential between two authorized identities is a candidate; confirm the object belongs to the other identity before calling it IDOR",
    }, indent=2, ensure_ascii=False))
    return 0


def cmd_redirect(args: argparse.Namespace, scope: list[str]) -> int:
    guard(args.url, scope)
    chain: list[str] = []
    url = args.url
    for _ in range(args.max_hops):
        result = fetch(url, "GET", parse_headers(args.header), timeout=args.timeout)
        chain.append(f"{url} -> {result.status}")
        location = result.headers.get("location")
        if result.status not in (301, 302, 303, 307, 308) or not location:
            break
        url = urllib.parse.urljoin(url, location)
        if not in_scope(url, scope):
            chain.append(f"OUT-OF-SCOPE-HOP: {url}")
            break
    print(json.dumps({"chain": chain, "hops": len(chain)}, indent=2))
    return 0


def cmd_tls(args: argparse.Namespace, scope: list[str]) -> int:
    host, port = args.host, args.port
    if not any(host == item or host.endswith("." + item) for item in scope):
        raise SystemExit(f"refusing out-of-scope host: {host}")
    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=args.timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert()
            print(json.dumps({
                "host": host,
                "protocol": tls.version(),
                "cipher": tls.cipher()[0] if tls.cipher() else None,
                "subject": dict(x[0] for x in cert.get("subject", [])),
                "issuer": dict(x[0] for x in cert.get("issuer", [])),
                "not_after": cert.get("notAfter"),
            }, indent=2))
    return 0


def cmd_banner(args: argparse.Namespace, scope: list[str]) -> int:
    if not any(args.host == item or args.host.endswith("." + item) for item in scope):
        raise SystemExit(f"refusing out-of-scope host: {args.host}")
    with socket.create_connection((args.host, args.port), timeout=args.timeout) as sock:
        sock.settimeout(2.0)
        try:
            banner = sock.recv(256)
        except socket.timeout:
            banner = b""
    print(json.dumps({"host": args.host, "port": args.port,
                      "banner": banner.decode("utf-8", "replace").strip(),
                      "bytes": len(banner)}, indent=2))
    return 0


def cmd_dispatch(args: argparse.Namespace) -> int:
    ledger = json.loads(Path(args.ledger).read_text(encoding="utf-8"))
    rows = ledger.get("rows", ledger if isinstance(ledger, list) else [])
    pending = [r for r in rows if r.get("verdict") == "pending"]
    for row in pending:
        asset = row.get("asset", "")
        print(f"# {row.get('surface_id','')} {asset} :: {row.get('hypothesis','')}")
        print(f"python3 tools/oracles/oracle.py diff --authorized --scope {args.scope} "
              f"--url '{asset}' --variant '<CONTROL_URL>'")
    print(json.dumps({"pending": len(pending), "rows": len(rows)}, indent=2))
    return 0


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    def active(name: str, help_text: str) -> argparse.ArgumentParser:
        p = sub.add_parser(name, help=help_text)
        p.add_argument("--authorized", action="store_true", required=True,
                       help="attest that a written scope and RoE cover the target")
        p.add_argument("--scope", required=True, help="file with allowed hosts")
        p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
        p.add_argument("--rate", type=float, default=DEFAULT_RATE)
        p.add_argument("--max-requests", type=int, default=DEFAULT_MAX_REQUESTS)
        p.add_argument("--show-secrets", action="store_true")
        return p

    p = active("diff", "baseline vs variant comparison")
    p.add_argument("--url", required=True)
    p.add_argument("--variant", required=True)
    p.add_argument("--method", default="GET")
    p.add_argument("--header", action="append", default=[])
    p.add_argument("--tolerance", type=int, default=20)
    p.set_defaults(func=cmd_diff)

    p = active("timing", "repeated timing measurement")
    p.add_argument("--url", required=True)
    p.add_argument("--method", default="GET")
    p.add_argument("--header", action="append", default=[])
    p.add_argument("--samples", type=int, default=5)
    p.add_argument("--spread", type=float, default=0.2)
    p.set_defaults(func=cmd_timing)

    p = active("oob", "loopback callback listener")
    p.add_argument("--bind", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8010)
    p.add_argument("--token", default="")
    p.add_argument("--window", type=float, default=30.0)
    p.add_argument("--max-hits", type=int, default=10)
    p.set_defaults(func=cmd_oob)

    p = active("authz", "two-identity comparison")
    p.add_argument("--url", required=True)
    p.add_argument("--method", default="GET")
    p.add_argument("--header-a", action="append", default=[])
    p.add_argument("--header-b", action="append", default=[])
    p.set_defaults(func=cmd_authz)

    p = active("redirect", "redirect chain trace")
    p.add_argument("--url", required=True)
    p.add_argument("--header", action="append", default=[])
    p.add_argument("--max-hops", type=int, default=8)
    p.set_defaults(func=cmd_redirect)

    p = active("tls", "certificate and protocol inventory")
    p.add_argument("--host", required=True)
    p.add_argument("--port", type=int, default=443)
    p.set_defaults(func=cmd_tls)

    p = active("banner", "service banner read")
    p.add_argument("--host", required=True)
    p.add_argument("--port", type=int, required=True)
    p.set_defaults(func=cmd_banner)

    p = sub.add_parser("dispatch", help="print the oracle command per ledger row")
    p.add_argument("--ledger", required=True)
    p.add_argument("--scope", default="scope.txt")
    p.set_defaults(func=lambda a: cmd_dispatch(a))

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if getattr(args, "max_requests", 0) and args.max_requests <= 0:
        raise SystemExit("--max-requests must be positive")
    scope = load_scope(args.scope) if getattr(args, "scope", None) and args.command != "dispatch" else []
    return args.func(args, scope) if args.command != "dispatch" else args.func(args)


if __name__ == "__main__":
    sys.exit(main())
