"""Review reverse-proxy and edge configuration (nginx) without contacting the server.

The edge decides who the application thinks the client is, which TLS a browser negotiates and
which headers reach it. A pilot's most serious medium finding sat in `nginx.conf`: the real-IP
module trusted a CDN's address ranges with no authenticated origin pull, so any tenant of that CDN
(a Worker, for example) could connect from a trusted range and choose the client IP the app saw.

Checks, per `server` block (directives inherit from `http` as nginx does):
  - trusted-proxy-header-spoofable: `set_real_ip_from` trusts public or catch-all ranges and the
    origin is not locked to the proxy (no `ssl_verify_client on`); worse when `allow`/`deny` then
    authorizes by that address;
  - legacy-tls-protocol: `ssl_protocols` enables SSLv3, TLSv1 or TLSv1.1;
  - pq-hybrid-group-missing: a TLS server whose `ssl_ecdh_curve` offers no hybrid post-quantum
    group (X25519MLKEM768), the baseline this toolkit requires for key establishment;
  - session-tickets-enabled: tickets are on (nginx's default) without `ssl_session_ticket_key`
    rotation, which weakens forward secrecy;
  - hsts-missing: a TLS server that sends no Strict-Transport-Security header;
  - directory-listing: `autoindex on`.

Each finding is a declaration to confirm against the running edge, not a verified exposure.
Caddy and Traefik are not read yet.
"""
import hashlib
import ipaddress
import re
from pathlib import Path

from . import scope_walk
from .finding import relative_location
from .inputs import is_link, read_scoped

SCHEMA = "open-security-agent/edge-config@1"
MAX_BYTES = 512 * 1024
MAX_FILES = 500
MAX_INCLUDE_DEPTH = 6
SKIP_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next", "vendor"})
NGINX_HINT = re.compile(r"(?m)^\s*(?:server|http|location|upstream)\b[^;{]*\{")
NGINX_NAME = re.compile(r"(?i)(?:^|/)(?:nginx[^/]*\.conf|[^/]+\.conf|nginx\.conf\.template|[^/]+\.conf\.template)$")
PQ_GROUPS = re.compile(r"(?i)\b(?:X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|X25519Kyber768Draft00|x25519_kyber768"
                       r"|p256_kyber768|MLKEM768|MLKEM1024)\b")
LEGACY_TLS = ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1")
RULES = {
    "trusted-proxy-header-spoofable": (
        "medium", "CWE-290",
        "The real client IP is taken from a header sent by trusted address ranges, and the origin does not "
        "require the proxy to authenticate. Anyone who can reach the origin from those ranges (another tenant "
        "of the same CDN, a Worker) chooses the IP the application sees. Require authenticated origin pulls "
        "(`ssl_verify_client on` with the CDN's origin CA) or a secret the proxy injects, and firewall the origin "
        "to the proxy."),
    "ip-allowlist-on-spoofable-ip": (
        "high", "CWE-290",
        "`allow`/`deny` decides access by an address that the trusted-proxy header can set. Lock the origin to "
        "the proxy first, or authorize by something the client cannot choose."),
    "legacy-tls-protocol": (
        "medium", "CWE-326",
        "Remove SSLv3, TLSv1 and TLSv1.1 from `ssl_protocols`; keep TLSv1.2 and TLSv1.3."),
    "pq-hybrid-group-missing": (
        "low", "CWE-327",
        "Offer a hybrid post-quantum key exchange first, e.g. `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` "
        "(OpenSSL 3.5+), so recorded traffic is not exposed to a future quantum attacker."),
    "session-tickets-enabled": (
        "low", "CWE-327",
        "Set `ssl_session_tickets off;` or rotate `ssl_session_ticket_key` files; a long-lived ticket key "
        "undoes forward secrecy for every session it encrypted."),
    "hsts-missing": (
        "low", "CWE-319",
        "Send `add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;` on TLS servers."),
    "directory-listing": (
        "low", "CWE-548",
        "Turn `autoindex` off unless the listing is meant to be public."),
}


def _lexemes(text):
    """Yield nginx lexemes: words (quotes kept as one word), ';', '{', '}' with their line number."""
    i, n, line = 0, len(text), 1
    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
            i += 1
        elif c.isspace():
            i += 1
        elif c == "#":
            while i < n and text[i] != "\n":
                i += 1
        elif c in ";{}":
            yield c, line
            i += 1
        elif c in "\"'":
            j = i + 1
            while j < n and text[j] != c:
                if text[j] == "\\":
                    j += 1
                elif text[j] == "\n":
                    line += 1
                j += 1
            yield text[i + 1:j], line
            i = j + 1
        else:
            j = i
            while j < n and not text[j].isspace() and text[j] not in ";{}#":
                j += 1
            yield text[i:j], line
            i = j


def parse(text):
    """A tree of {'name', 'args', 'line', 'children'} nodes; unbalanced braces raise ValueError."""
    root = {"name": "", "args": [], "line": 0, "children": []}
    stack, words, first_line = [root], [], None
    for lexeme, line in _lexemes(text):
        if lexeme == ";":
            if words:
                stack[-1]["children"].append({"name": words[0], "args": words[1:], "line": first_line, "children": []})
            words, first_line = [], None
        elif lexeme == "{":
            node = {"name": words[0] if words else "", "args": words[1:], "line": first_line or line, "children": []}
            stack[-1]["children"].append(node)
            stack.append(node)
            words, first_line = [], None
        elif lexeme == "}":
            if len(stack) == 1:
                raise ValueError("unbalanced '}'")
            stack.pop()
            words, first_line = [], None
        else:
            if not words:
                first_line = line
            words.append(lexeme)
    if len(stack) != 1:
        raise ValueError("unclosed block")
    return root


def _directives(node, name):
    return [child for child in node["children"] if child["name"] == name and not child["children"]]


def _effective(name, *scopes):
    """The innermost scope's directives win, as with nginx inheritance."""
    for scope in reversed(scopes):
        found = _directives(scope, name) if scope else []
        if found:
            return found
    return []


def _public_ranges(args):
    public = []
    for arg in args:
        if arg in ("unix:",):
            continue
        try:
            network = ipaddress.ip_network(arg, strict=False)
        except ValueError:
            continue  # hostnames are resolved by nginx at start; not judged here
        if network.prefixlen == 0 or not (network.is_private or network.is_loopback or network.is_link_local):
            public.append(str(network))
    return public


def _servers(tree):
    """(http_node_or_None, server_node) pairs, also for files that are a bare server include."""
    pairs = []
    for child in tree["children"]:
        if child["name"] == "http":
            pairs.extend((child, server) for server in child["children"] if server["name"] == "server")
        elif child["name"] == "server":
            pairs.append((None, child))
    return pairs


def _finding(rule, node, observed):
    severity, cwe, guidance = RULES[rule]
    return {"rule": rule, "severity": severity, "cwe": cwe, "path": node.get("path"), "line": node["line"],
            "observed": observed[:200], "guidance": guidance}


def analyze_tree(tree, path):
    findings = []
    for http, server in _servers(tree):
        scopes = (tree, http, server)
        listens = " ".join(" ".join(d["args"]) for d in _directives(server, "listen"))
        tls = bool(re.search(r"\bssl\b|\b443\b|\bquic\b", listens)) or bool(_effective("ssl_certificate", *scopes))

        real_ip_ranges = []
        for directive in _effective("set_real_ip_from", *scopes):
            real_ip_ranges.extend(_public_ranges(directive["args"]))
        header = _effective("real_ip_header", *scopes)
        verify = _effective("ssl_verify_client", *scopes)
        locked = any(d["args"][:1] in (["on"], ["optional"]) for d in verify)
        if real_ip_ranges and header and not locked:
            findings.append(_finding("trusted-proxy-header-spoofable", header[0],
                                     f"real_ip_header {' '.join(header[0]['args'])}; set_real_ip_from {', '.join(real_ip_ranges[:4])}"))
            acl = [d for scope in (server, *[c for c in server["children"] if c["name"] == "location"])
                   for d in _directives(scope, "allow")]
            if acl:
                findings.append(_finding("ip-allowlist-on-spoofable-ip", acl[0],
                                         "allow " + " ".join(acl[0]["args"])))

        protocols = _effective("ssl_protocols", *scopes)
        if protocols:
            legacy = [p for p in protocols[-1]["args"] if p in LEGACY_TLS]
            if legacy:
                findings.append(_finding("legacy-tls-protocol", protocols[-1], "ssl_protocols " + " ".join(legacy)))

        if tls:
            curves = _effective("ssl_ecdh_curve", *scopes)
            if not any(PQ_GROUPS.search(" ".join(d["args"])) for d in curves):
                observed = ("ssl_ecdh_curve " + " ".join(curves[-1]["args"])) if curves else "ssl_ecdh_curve unset"
                findings.append(_finding("pq-hybrid-group-missing", curves[-1] if curves else server, observed))
            tickets = _effective("ssl_session_tickets", *scopes)
            ticket_keys = _effective("ssl_session_ticket_key", *scopes)
            if (not tickets or tickets[-1]["args"][:1] != ["off"]) and not ticket_keys:
                findings.append(_finding("session-tickets-enabled", tickets[-1] if tickets else server,
                                         "ssl_session_tickets " + (tickets[-1]["args"][0] if tickets else "default(on)")))
            headers = [d for scope in scopes if scope for d in _directives(scope, "add_header")]
            headers += [d for scope in scopes if scope for d in _directives(scope, "more_set_headers")]
            if not any("strict-transport-security" in " ".join(d["args"]).lower() for d in headers):
                findings.append(_finding("hsts-missing", server, "server " + (listens or "listen ?")))

        for scope in (server, *[c for c in server["children"] if c["name"] == "location"]):
            for directive in _directives(scope, "autoindex"):
                if directive["args"][:1] == ["on"]:
                    findings.append(_finding("directory-listing", directive, "autoindex on"))
    return findings


def _annotate(node, path):
    node["path"] = path
    for child in node["children"]:
        _annotate(child, path)
    return node


def _include_targets(node, base_dir, root):
    """In-scope files an `include` directive names, relative to the scope."""
    pattern = " ".join(node["args"]).strip().strip("\"'")
    if not pattern or pattern.startswith("/") or ".." in pattern.split("/"):
        return []  # an absolute or parent path is outside the declared scope and is not read
    targets = []
    for candidate in sorted(base_dir.glob(pattern))[:50]:
        if is_link(candidate) or not candidate.is_file():
            continue
        try:
            targets.append(candidate.relative_to(root).as_posix())
        except ValueError:
            continue
    return targets


def _graft(node, base_dir, root, read, depth=0, included=None):
    """Replace each `include` with the included file's nodes, keeping their own path and line."""
    children = []
    for child in node["children"]:
        if child["name"] == "include" and not child["children"]:
            for rel in _include_targets(child, base_dir, root):
                if included is not None:
                    included.add(rel)
                tree = read(rel)
                if tree is None or depth >= MAX_INCLUDE_DEPTH:
                    continue
                _graft(tree, (root / rel).parent, root, read, depth + 1, included)
                children.extend(tree["children"])
        else:
            _graft(child, base_dir, root, read, depth, included)
            children.append(child)
    node["children"] = children
    return node


def analyze(raw, path=None):
    text = raw.decode("utf-8", "replace")
    tree = _annotate(parse(text), path)
    return {"schema": SCHEMA, "path": path, "source_sha256": hashlib.sha256(raw).hexdigest(),
            "findings": analyze_tree(tree, path)}


def audit_directory(scope, *, max_files=MAX_FILES):
    root = Path(scope)
    if is_link(root) or not root.is_dir():
        raise ValueError("The declared scope must be a real directory")
    manifest, texts = [], {}
    skipped = {"unparseable": 0, "limit-reached": 0, "too-large": 0, "symlink": 0}
    for current, dirnames, filenames in scope_walk.walk(root):
        current_path = Path(current)
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not is_link(current_path / d))
        for filename in sorted(filenames):
            file_path = current_path / filename
            rel = relative_location(file_path.relative_to(root).as_posix())
            if rel is None or not NGINX_NAME.search(rel):
                continue
            if is_link(file_path):
                skipped["symlink"] += 1
                continue
            try:
                if file_path.stat().st_size > MAX_BYTES:
                    skipped["too-large"] += 1
                    continue
                raw = read_scoped(root, rel, limit=MAX_BYTES)
            except (OSError, ValueError):
                skipped["too-large"] += 1
                continue
            text = raw.decode("utf-8", "replace")
            if not NGINX_HINT.search(text) and not re.search(r"(?m)^\s*(?:listen|server_name|proxy_pass|ssl_\w+)\s", text):
                continue
            if len(texts) >= max_files:
                skipped["limit-reached"] += 1
                continue
            texts[rel] = text
            manifest.append(f"{rel}:{hashlib.sha256(raw).hexdigest()}")

    def read(rel):
        if rel not in texts:
            return None
        try:
            return _annotate(parse(texts[rel]), rel)
        except ValueError:
            return None

    # A file another file includes is analyzed inside its parent, where http-level settings apply.
    included = set()
    for rel in texts:
        tree = read(rel)
        if tree is not None:
            _graft(tree, (root / rel).parent, root, read, included=included)
    findings = []
    for rel in texts:
        if rel in included:
            continue
        tree = read(rel)
        if tree is None:
            skipped["unparseable"] += 1
            continue
        findings.extend(analyze_tree(_graft(tree, (root / rel).parent, root, read), rel))
    unique, seen = [], set()
    for row in findings:  # a file included by two parents yields the same row twice
        key = (row["rule"], row["path"], row["line"], row["observed"])
        if key not in seen:
            seen.add(key)
            unique.append(row)
    return {
        "schema": SCHEMA,
        "manifest_sha256": hashlib.sha256("\n".join(manifest).encode("utf-8")).hexdigest(),
        "complete": not skipped["limit-reached"],
        "limits_reached": [f"files>{max_files}"] if skipped["limit-reached"] else [],
        "files_scanned": len(texts),
        "files_skipped": {k: v for k, v in skipped.items() if v},
        "findings": unique,
        "basis": "Static reading of nginx configuration in the declared directory, with in-scope includes resolved "
                 "into their parent and reported at their own file and line. Variables, environment templating and "
                 "runtime state are not evaluated; Caddy and Traefik are not read. Each finding is a declaration to "
                 "confirm against the running edge.",
    }
