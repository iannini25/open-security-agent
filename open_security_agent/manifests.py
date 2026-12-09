"""Review every Kubernetes object in a declared directory in one run.

JSON files are read with the standard library. YAML files, including multi-document
files, are read when PyYAML is installed (`pip install open-security-agent[yaml]`);
without it they are counted as skipped with the reason. Nothing is executed and
Helm or Go templates are not rendered.
"""
import hashlib
import json
import os
import re
from pathlib import Path

from . import scope_walk
from . import finding, review
from .inputs import is_link, read_scoped

SCHEMA = "open-security-agent/manifest-review@1"
MAX_FILES = 2000
MAX_BYTES = 1024 * 1024
MAX_OBJECTS = 5000
MAX_ROWS = 20000
SKIP_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", ".terraform"})
WORKLOADS = review.TEMPLATES | {"Pod", "CronJob"}
CLUSTER = frozenset(review.CLUSTER_VERSIONS) | {"List"}


YAML_EXTRA_HINT = (
    'Install the yaml extra to read YAML: pip install "open-security-agent[yaml]".'
)


def _yaml():
    try:
        import yaml
    except ImportError:
        return None
    return yaml


def _documents(raw, suffix, yaml):
    if suffix == ".json":
        return [finding.parse(raw)]
    text = raw.decode("utf-8")
    if "{{" in text:
        raise LookupError("template")
    # A YAML alias can expand one small node into an exponential structure (a billion-laughs DoS).
    # A manifest has no use for aliases, so refuse any before safe_load_all builds the documents.
    if any(isinstance(event, yaml.AliasEvent) for event in yaml.parse(text, Loader=yaml.SafeLoader)):
        raise ValueError("YAML aliases are not accepted in manifests")
    return [doc for doc in yaml.safe_load_all(text) if doc is not None]


def _review(doc, profile, image_digests=False, readonly_root=False):
    raw = json.dumps(doc, default=str).encode("utf-8")
    kind = doc.get("kind")
    if kind in WORKLOADS:
        return review.audit(raw, profile, image_digests=image_digests, readonly_root=readonly_root)
    if kind in CLUSTER:
        return review.audit_cluster(raw)
    return None


MAX_CANDIDATES = 50000
# A `kind` or `apiVersion` key, in JSON or YAML: Helm templates may lack apiVersion but still declare kind.
KIND_KEY = re.compile(rb'(?m)(?:"(?:kind|apiVersion)"\s*:|^[ \t-]*(?:kind|apiVersion)\s*:)')
LIMIT_CEILING = 10


def read_manifest(raw, suffix):
    """One operator-named manifest as JSON bytes, with the hash of its source bytes.

    Only ``.yaml`` and ``.yml`` are converted. Every other suffix, including none
    (``pod.manifest``), keeps the JSON default it has always had, and its bytes are
    passed through untouched so ``input_sha256`` stays the hash of the file the
    operator named. A YAML file must hold exactly one document, because a partial
    result from a multi-document file would hide the objects it does not review;
    its digest likewise covers the original file bytes.
    """
    suffix = (suffix or "").lower()
    digest = hashlib.sha256(raw).hexdigest()
    if suffix not in (".yaml", ".yml"):
        return raw, digest
    yaml = _yaml()
    if yaml is None:
        raise ValueError(YAML_EXTRA_HINT)
    try:
        documents = _documents(raw, suffix, yaml)
    except LookupError:
        raise ValueError(
            "The manifest contains a template expression ({{ ... }}); render it first"
        ) from None
    if len(documents) != 1:
        raise ValueError(
            f"Expected exactly one document in the manifest, found {len(documents)}"
        )
    return json.dumps(documents[0], default=str).encode("utf-8"), digest


def review_directory(scope, *, profile="linux-policy", image_digests=False, readonly_root=False, max_files=MAX_FILES):
    """Review every Kubernetes object under `scope`.

    `max_files` caps the Kubernetes files read, not every JSON or YAML file: a file with no
    `kind` or `apiVersion` key is set aside by a byte check before parsing and never counts.
    """
    if not (1 <= max_files <= MAX_FILES * LIMIT_CEILING):
        raise ValueError(f"max_files must be between 1 and {MAX_FILES * LIMIT_CEILING}")
    root = Path(scope)
    if is_link(root) or not root.is_dir():
        raise ValueError("The declared scope must be a real directory")
    yaml = _yaml()
    skipped = {"yaml-needs-pyyaml": 0, "template": 0, "unparseable": 0, "too-large": 0, "unreadable": 0,
               "symlink": 0, "unsupported-path": 0, "not-kubernetes": 0, "limit-reached": 0}
    unsupported_kinds, rejected, objects, entries = {}, [], [], []
    by_rule, files_read, rows, candidates = {}, 0, 0, 0
    limits = set()
    for current, dirnames, filenames in scope_walk.walk(root):
        current_path = Path(current)
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not is_link(current_path / d))
        for filename in sorted(filenames):
            path = current_path / filename
            suffix = path.suffix.lower()
            if suffix not in (".json", ".yaml", ".yml"):
                continue
            if is_link(path):
                skipped["symlink"] += 1
                continue
            rel = finding.relative_location(path.relative_to(root).as_posix())
            if rel is None:
                skipped["unsupported-path"] += 1
                continue
            if candidates >= MAX_CANDIDATES:
                skipped["limit-reached"] += 1
                limits.add(f"candidate-files>{MAX_CANDIDATES}")
                continue
            candidates += 1
            try:
                if path.stat().st_size > MAX_BYTES:
                    skipped["too-large"] += 1
                    continue
                raw = read_scoped(root, rel, limit=MAX_BYTES)
            except (OSError, ValueError):
                skipped["unreadable"] += 1
                continue
            # package.json, translations and CI files are not Kubernetes; they neither parse nor count.
            if not KIND_KEY.search(raw):
                skipped["not-kubernetes"] += 1
                continue
            if suffix != ".json" and yaml is None:
                skipped["yaml-needs-pyyaml"] += 1
                continue
            for label, used, cap in (("kubernetes-files", files_read, max_files), ("objects", len(objects), MAX_OBJECTS),
                                     ("check-rows", rows, MAX_ROWS)):
                if used >= cap:
                    limits.add(f"{label}>{cap}")
            if files_read >= max_files or len(objects) >= MAX_OBJECTS or rows >= MAX_ROWS:
                skipped["limit-reached"] += 1
                continue
            try:
                documents = _documents(raw, suffix, yaml)
            except LookupError:
                skipped["template"] += 1
                continue
            except Exception:  # a YAML or JSON syntax error in a file we do not control
                skipped["unparseable"] += 1
                continue
            files_read += 1
            entries.append(f"{rel}:{hashlib.sha256(raw).hexdigest()}")
            kubernetes = False
            for index, doc in enumerate(documents):
                if not isinstance(doc, dict) or not isinstance(doc.get("kind"), str) or "apiVersion" not in doc:
                    continue
                kubernetes = True
                kind = doc["kind"]
                try:
                    report = _review(doc, profile, image_digests, readonly_root)
                except (ValueError, RecursionError):
                    rejected.append({"path": rel, "document": index})
                    continue
                if report is None:
                    label = kind if finding.TOKEN.fullmatch(kind) and len(kind) <= 60 else "other"
                    unsupported_kinds[label] = unsupported_kinds.get(label, 0) + 1
                    continue
                review_rows = [row for row in report["observations"] if row["state"] != "pass"]
                for row in report["observations"]:
                    counts = by_rule.setdefault(row["rule"], {"pass": 0, "review": 0})
                    counts["review" if row["state"] != "pass" else "pass"] += 1
                rows += len(report["observations"])
                objects.append({"path": rel, "document": index, "resource": report["resource"],
                                "profile": report["profile"], "checks": len(report["observations"]),
                                "review": [{"rule": r["rule"], "at": r["at"], "observed": r.get("observed"),
                                            "guidance": r.get("guidance")} for r in review_rows]})
            if not kubernetes:
                skipped["not-kubernetes"] += 1
    total_review = sum(c["review"] for c in by_rule.values())
    return {
        "schema": SCHEMA, "profile": profile,
        "state": "needs-review", "image_digests": image_digests, "readonly_root": readonly_root,
        "manifest_sha256": hashlib.sha256("\n".join(entries).encode()).hexdigest(),
        "complete": not skipped["limit-reached"] and not skipped["yaml-needs-pyyaml"],
        "limits_reached": sorted(limits) + (["yaml-needs-pyyaml"] if skipped["yaml-needs-pyyaml"] else []),
        "yaml_support": yaml is not None,
        "files_read": files_read, "objects_reviewed": len(objects),
        "objects_with_review": sum(1 for obj in objects if obj["review"]),
        "checks": {"pass": sum(c["pass"] for c in by_rule.values()), "review": total_review},
        "by_rule": dict(sorted(by_rule.items())),
        "files_skipped": {key: value for key, value in skipped.items() if value},
        "unsupported_kinds": dict(sorted(unsupported_kinds.items())),
        "rejected_objects": rejected[:200],
        "objects": [obj for obj in objects if obj["review"]],
        "basis": "Static review of declared fields. A review row names a field to check, not a confirmed weakness. "
                 "Templates are not rendered, admission and runtime defaults are not seen, and skipped files need separate review.",
    }
