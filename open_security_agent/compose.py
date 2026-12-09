"""Review Docker Compose service hardening without starting anything.

Checks, per service:
  - privileged-container: `privileged: true`;
  - docker-socket-mount: `/var/run/docker.sock` mounted (control of the host's Docker daemon);
  - host-network: `network_mode: host`;
  - no-new-privileges-missing: no `security_opt: [no-new-privileges:true]`;
  - capabilities-not-dropped: no `cap_drop: [ALL]`;
  - secret-in-command: a literal password, token or credential URL in `command`, `entrypoint` or
    `healthcheck.test` (visible in `docker inspect` and process listings);
  - literal-secret-env: an `environment` secret given as a literal instead of `${VAR}` or a secret;
  - database-port-published: a database or cache port published on every interface;
  - unpinned-image: an image with no tag or `:latest`;
  - private-key-mount-writable: a private key or certificate store mounted without `:ro`.

Values are never echoed: a secret finding names the key or flag, not its value. A file with YAML
anchors needs PyYAML (`pip install open-security-agent[yaml]`); without it the file is reported as
not read rather than guessed.
"""
import hashlib
import re
from pathlib import Path

from . import scope_walk, yaml_subset
from .finding import relative_location
from .inputs import is_link, read_scoped

SCHEMA = "open-security-agent/compose@1"
MAX_BYTES = 512 * 1024
MAX_FILES = 300
SKIP_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next", "vendor"})
COMPOSE_NAME = re.compile(r"(?i)(?:^|/)(?:docker-)?compose(?:[._-][\w.-]+)?\.ya?ml$")
SECRET_KEY = re.compile(r"(?i)(?:pass(?:word|wd)?|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|credentials?|dsn)")
SECRET_ARG = re.compile(
    r"(?i)(?:--?(?:pass(?:word)?|token|secret|api-?key)[=\s]+(?!\$)[^\s'\"]{4,}"
    r"|\b-p(?!\$)[^\s'\"$]{4,}"
    r"|\b[A-Z0-9_]*(?:PASSWORD|SECRET|TOKEN|API_KEY)=(?!\$)[^\s'\"]{4,}"
    r"|://[^\s:/@'\"]+:(?!\$)[^\s@'\"]{3,}@"
    r"|\bBearer\s+(?!\$)[A-Za-z0-9._-]{12,})"
)
DB_PORTS = {"5432": "PostgreSQL", "3306": "MySQL/MariaDB", "6379": "Redis", "27017": "MongoDB", "9200": "Elasticsearch",
            "11211": "Memcached", "5672": "RabbitMQ", "1433": "SQL Server", "26257": "CockroachDB", "8086": "InfluxDB"}
KEY_PATH = re.compile(r"(?i)(?:\.(?:pem|key|p8|p12|pfx|jks)$|id_(?:rsa|ed25519|ecdsa)|/ssl/private|letsencrypt|/certs?\b|secrets?/)")
RULES = {
    "privileged-container": ("high", "CWE-250", "Remove `privileged: true`; add only the capabilities the service needs."),
    "docker-socket-mount": ("high", "CWE-269",
                            "Do not mount the Docker socket; it grants root on the host. Use a socket proxy with an allowlist if needed."),
    "host-network": ("medium", "CWE-668", "Use a bridge network and publish only the ports the service needs."),
    "no-new-privileges-missing": ("low", "CWE-250", "Add `security_opt: [\"no-new-privileges:true\"]`."),
    "capabilities-not-dropped": ("low", "CWE-250", "Add `cap_drop: [ALL]` and `cap_add` back only what is required."),
    "secret-in-command": ("medium", "CWE-214",
                          "Pass the credential through an environment variable or a Docker secret, not the command line."),
    "literal-secret-env": ("medium", "CWE-798",
                           "Reference `${VAR}` from an untracked .env or a Docker secret instead of a literal value."),
    "database-port-published": ("medium", "CWE-668",
                                "Bind to 127.0.0.1 (`127.0.0.1:5432:5432`) or drop the published port and use the internal network."),
    "unpinned-image": ("low", "CWE-829", "Pin the image to a version tag (and ideally a digest)."),
    "private-key-mount-writable": ("low", "CWE-732", "Mount key and certificate stores read-only (`:ro`)."),
}


def _load(text):
    try:
        import yaml  # optional dependency
        return list(yaml.safe_load_all(text))
    except ImportError:
        return yaml_subset.load_all(text)


def _line_of(lines, needle, start=0):
    for index in range(start, len(lines)):
        if needle in lines[index]:
            return index + 1
    return None


def _flatten(value):
    if isinstance(value, list):
        return " ".join(str(v) for v in value)
    return "" if value is None else str(value)


def _finding(rule, path, line, service, observed):
    severity, cwe, guidance = RULES[rule]
    return {"rule": rule, "severity": severity, "cwe": cwe, "path": path, "line": line, "service": service,
            "observed": observed[:160], "guidance": guidance}


def _volume_parts(volume):
    if isinstance(volume, dict):
        return str(volume.get("source") or ""), str(volume.get("target") or ""), bool(volume.get("read_only"))
    text = str(volume)
    pieces = text.split(":")
    mode = pieces[2] if len(pieces) > 2 else ""
    return pieces[0], pieces[1] if len(pieces) > 1 else "", "ro" in mode.split(",")


def analyze_document(doc, path, text):
    findings = []
    services = (doc or {}).get("services") if isinstance(doc, dict) else None
    if not isinstance(services, dict):
        return findings
    lines = text.splitlines()
    for name, svc in services.items():
        if not isinstance(svc, dict):
            continue
        anchor = _line_of(lines, f"{name}:") or 1

        def at(key):
            return _line_of(lines, f"{key}:", anchor - 1) or anchor

        if svc.get("privileged") is True:
            findings.append(_finding("privileged-container", path, at("privileged"), name, "privileged: true"))
        if str(svc.get("network_mode", "")).lower() == "host":
            findings.append(_finding("host-network", path, at("network_mode"), name, "network_mode: host"))
        security_opt = _flatten(svc.get("security_opt")).replace(" ", "")
        if "no-new-privileges" not in security_opt or "no-new-privileges:false" in security_opt:
            findings.append(_finding("no-new-privileges-missing", path, anchor, name, "security_opt without no-new-privileges"))
        cap_drop = [str(c).upper() for c in (svc.get("cap_drop") or [])] if isinstance(svc.get("cap_drop"), list) else []
        if "ALL" not in cap_drop and svc.get("privileged") is not True:
            findings.append(_finding("capabilities-not-dropped", path, anchor, name, "cap_drop without ALL"))
        image = str(svc.get("image") or "")
        if image and "$" not in image and "@sha256:" not in image:
            reference = image.rsplit("/", 1)[-1]
            tag = reference.rsplit(":", 1)[1] if ":" in reference else None
            if tag is None or tag.lower() == "latest":
                findings.append(_finding("unpinned-image", path, at("image"), name, image))
        for volume in svc.get("volumes") or []:
            source, target, read_only = _volume_parts(volume)
            if "docker.sock" in source or "docker.sock" in target:
                findings.append(_finding("docker-socket-mount", path, _line_of(lines, "docker.sock", anchor - 1) or anchor,
                                         name, f"{source}:{target}"))
            elif (KEY_PATH.search(source) or KEY_PATH.search(target)) and not read_only:
                findings.append(_finding("private-key-mount-writable", path,
                                         _line_of(lines, source, anchor - 1) or anchor, name, f"{source}:{target}"))
        healthcheck = svc.get("healthcheck") if isinstance(svc.get("healthcheck"), dict) else {}
        for key, value in (("command", svc.get("command")), ("entrypoint", svc.get("entrypoint")),
                           ("healthcheck", healthcheck.get("test"))):
            if SECRET_ARG.search(_flatten(value)):
                findings.append(_finding("secret-in-command", path, at(key), name, f"{key} carries a literal credential"))
        environment = svc.get("environment")
        pairs = environment.items() if isinstance(environment, dict) else (
            (item.split("=", 1) + [""])[:2] for item in environment or [] if isinstance(item, str))
        for key, value in pairs:
            literal = "" if value is None else str(value)
            if SECRET_KEY.search(str(key)) and literal and not literal.startswith("$") and "_FILE" not in str(key).upper():
                findings.append(_finding("literal-secret-env", path, _line_of(lines, str(key), anchor - 1) or anchor,
                                         name, f"{key}=<literal>"))
        for port in svc.get("ports") or []:
            if isinstance(port, dict):
                host_ip, published, container = str(port.get("host_ip") or ""), str(port.get("published") or ""), str(port.get("target") or "")
            else:
                pieces = str(port).split("/")[0].split(":")
                if len(pieces) == 3:
                    host_ip, published, container = pieces
                elif len(pieces) == 2:
                    host_ip, published, container = "", pieces[0], pieces[1]
                else:
                    continue  # a bare container port is published on an ephemeral host port only on request
            if container in DB_PORTS and host_ip in ("", "0.0.0.0", "::", "[::]"):
                findings.append(_finding("database-port-published", path, _line_of(lines, str(port), anchor - 1) or anchor,
                                         name, f"{DB_PORTS[container]} {published}:{container} on all interfaces"))
    return findings


def audit_directory(scope, *, max_files=MAX_FILES):
    root = Path(scope)
    if is_link(root) or not root.is_dir():
        raise ValueError("The declared scope must be a real directory")
    findings, manifest, files_scanned = [], [], 0
    skipped = {"unparseable": 0, "needs-pyyaml": 0, "limit-reached": 0, "too-large": 0}
    for current, dirnames, filenames in scope_walk.walk(root):
        current_path = Path(current)
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not is_link(current_path / d))
        for filename in sorted(filenames):
            file_path = current_path / filename
            rel = relative_location(file_path.relative_to(root).as_posix())
            if rel is None or not COMPOSE_NAME.search(rel) or is_link(file_path):
                continue
            if files_scanned >= max_files:
                skipped["limit-reached"] += 1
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
            try:
                documents = _load(text)
            except ValueError:
                skipped["needs-pyyaml" if re.search(r"(?m)[&*][A-Za-z_][\w-]*", text) else "unparseable"] += 1
                continue
            except Exception:  # PyYAML's own errors
                skipped["unparseable"] += 1
                continue
            files_scanned += 1
            manifest.append(f"{rel}:{hashlib.sha256(raw).hexdigest()}")
            for doc in documents:
                findings.extend(analyze_document(doc, rel, text))
    limits = [f"files>{max_files}"] if skipped["limit-reached"] else []
    if skipped["needs-pyyaml"]:
        limits.append("yaml-anchors-need-pyyaml")
    return {
        "schema": SCHEMA,
        "manifest_sha256": hashlib.sha256("\n".join(manifest).encode("utf-8")).hexdigest(),
        "complete": not (skipped["limit-reached"] or skipped["needs-pyyaml"]),
        "limits_reached": limits,
        "files_scanned": files_scanned,
        "files_skipped": {k: v for k, v in skipped.items() if v},
        "findings": findings,
        "basis": "Static reading of Compose files in the declared directory. Overrides merged at `docker compose up` "
                 "time, `.env` interpolation and the running daemon are not evaluated; secret values are never echoed.",
    }
