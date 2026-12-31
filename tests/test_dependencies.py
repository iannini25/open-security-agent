import json
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

from open_security_agent import assess, dependencies, remediation
from open_security_agent.dependencies import pep440_key, semver_key


def advisory(id, ecosystem, name, *events, kind="ECOSYSTEM", severity=None, **extra):
    affected = {"package": {"ecosystem": ecosystem, "name": name}, "versions": extra.pop("versions", []),
                "ranges": [{"type": kind, "events": [dict([event]) for event in events]}] if events else []}
    return {"id": id, "summary": "ADVISORY TEXT", "details": "ADVISORY TEXT", "affected": [affected],
            **({"database_specific": {"severity": severity}} if severity else {}), **extra}


class DependencyCase(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.root = self.base / "app"
        self.root.mkdir()

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text if isinstance(text, str) else json.dumps(text), encoding="utf-8")

    def export(self, *advisories, name="osv.zip"):
        path = self.base / name
        with zipfile.ZipFile(path, "w") as archive:
            for index, item in enumerate(advisories):
                archive.writestr(f"{index}.json", item if isinstance(item, str) else json.dumps(item))
        return path

    def audit(self, *advisories):
        return dependencies.audit_directory(self.root, [self.export(*advisories)])

    def hits(self, *advisories):
        return [(f["package"], f["version"], f["advisory"], f["fixed"]) for f in self.audit(*advisories)["findings"]]


class VersionOrderTest(unittest.TestCase):
    def test_pep440_order(self):
        order = ["1.0.dev1", "1.0a1.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0.post1.dev1", "1.0.post1", "1.0.1", "1.10", "1!0.1"]
        keys = [pep440_key(v) for v in order]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(len(set(keys)), len(keys))
        for a, b in (("1.0", "1.0.0"), ("1.0-1", "1.0.post1"), ("1.0C1", "1.0rc1"), ("2.0+cu118", "2.0")):
            self.assertEqual(pep440_key(a), pep440_key(b))

    def test_semver_order(self):
        order = ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.10"]
        keys = [semver_key(v) for v in order]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(semver_key("2.0.0+incompatible"), semver_key("2.0.0"))

    def test_text_that_is_not_a_version(self):
        for text in ("", "latest", "1.2.x", "git+https://x", "9" * 5000, "1.0 || 2.0"):
            self.assertIsNone(semver_key(text))
            self.assertIsNone(pep440_key(text))


class LockfileTest(DependencyCase):
    def test_requirements_pins(self):
        self.write("requirements-dev.txt", "# note\n-r base.txt\nDemo_Pkg[extra]==1.2 ; python_version > '3'\n"
                                           "hashed==1.0 \\\n    --hash=sha256:00\nflask>=2\nwild==1.*\nboth==1.0,<2\n")
        report = self.audit(advisory("GHSA-a", "PyPI", "demo-pkg", ("introduced", "0"), ("fixed", "1.3")),
                            advisory("GHSA-b", "PyPI", "hashed", ("introduced", "0"), ("fixed", "2")),
                            advisory("GHSA-c", "PyPI", "flask", ("introduced", "0")),
                            advisory("GHSA-d", "PyPI", "wild", ("introduced", "0")))
        self.assertEqual([(f["package"], f["line"], f["fixed"]) for f in report["findings"]], [("demo-pkg", 3, "1.3"), ("hashed", 4, "2")])
        self.assertEqual((report["packages_checked"], report["unresolved"], report["complete"]), (2, 3, True))

    def test_python_locks_skip_packages_without_a_registry_version(self):
        self.write("a/uv.lock", '[[package]]\nname="demo"\nversion="1.0"\nsource={registry="https://pypi.org/simple"}\n'
                                '[[package]]\nname="self"\nversion="1.0"\nsource={editable="."}\n')
        self.write("b/poetry.lock", '[[package]]\nname="demo"\nversion="1.1"\n[[package]]\nname="self"\nversion="1.0"\n'
                                    '[package.source]\ntype="git"\nurl="https://example.invalid/x"\n'
                                    '[[package]]\nname="private"\nversion="1.0"\n[package.source]\ntype="legacy"\nurl="https://example.invalid"\n')
        everything = [advisory(f"GHSA-{n}", "PyPI", n, ("introduced", "0")) for n in ("demo", "self", "private")]
        self.assertEqual(self.hits(*everything), [("demo", "1.0", "GHSA-demo", None), ("demo", "1.1", "GHSA-demo", None),
                                                  ("private", "1.0", "GHSA-private", None)])

    def test_npm_locks(self):
        self.write("new/package-lock.json", {"lockfileVersion": 3, "packages": {
            "": {"name": "app", "version": "1.0.0"}, "packages/own": {"version": "1.0.0"},
            "node_modules/own": {"link": True, "resolved": "packages/own"},
            "node_modules/@s/lib": {"version": "1.0.0"}, "node_modules/x/node_modules/@s/lib": {"version": "2.0.0"},
            "node_modules/alias": {"name": "real", "version": "1.0.0"},
            "node_modules/forked": {"version": "1.0.0", "resolved": "git+ssh://git@example.invalid/x.git#0"}}})
        self.write("old/package-lock.json", {"lockfileVersion": 1, "dependencies": {
            "x": {"version": "1.0.0", "dependencies": {"@s/lib": {"version": "1.5.0"}}}, "alias": {"version": "npm:real@1.1.0"}}})
        everything = [advisory(f"GHSA-{i}", "npm", n, ("introduced", "0"), ("fixed", "2.0.0"), kind="SEMVER")
                      for i, n in enumerate(("@s/lib", "real", "own", "app", "forked"))]
        self.assertEqual(sorted(hit[:2] for hit in self.hits(*everything)),
                         [("@s/lib", "1.0.0"), ("@s/lib", "1.5.0"), ("real", "1.0.0"), ("real", "1.1.0")])

    def test_pnpm_lock_versions(self):
        for key in ("/@s/lib/1.0.0_react@18.0.0", "/@s/lib@1.0.0(react@18.0.0)", "'@s/lib@1.0.0'"):
            with self.subTest(key=key):
                self.write("pnpm-lock.yaml", f"lockfileVersion: '9.0'\n\npackages:\n\n  {key}:\n    resolution: {{integrity: x}}\n"
                                             "\nsnapshots:\n\n  '@s/lib@0.1.0':\n    x: 1\n")
                self.assertEqual(self.hits(advisory("GHSA-a", "npm", "@s/lib", ("introduced", "0"), ("fixed", "1.1.0"), kind="SEMVER")),
                                 [("@s/lib", "1.0.0", "GHSA-a", "1.1.0")])

    def test_go_mod_follows_replace(self):
        self.write("go.mod", "module example.invalid/app\ngo 1.22\nrequire example.invalid/one v1.0.0 // indirect\n"
                             "require (\n\texample.invalid/old v1.0.0\n\texample.invalid/local v1.0.0\n\texample.invalid/pseudo v0.0.0-20200101000000-abcdefabcdef\n)\n"
                             "replace example.invalid/old => example.invalid/new v1.5.0\nreplace (\n\texample.invalid/local => ../local\n)\n")
        everything = [advisory(f"GO-{n}", "Go", f"example.invalid/{n}", ("introduced", "0"), ("fixed", "2.0.0"), kind="SEMVER")
                      for n in ("one", "old", "new", "local", "pseudo")]
        self.assertEqual([hit[0].split("/")[1] for hit in self.hits(*everything)], ["one", "new", "pseudo"])

    def test_cargo_lock_skips_workspace_members(self):
        self.write("Cargo.lock", '[[package]]\nname="own"\nversion="1.0.0"\n[[package]]\nname="dep"\nversion="1.0.0"\n'
                                 'source="registry+https://github.com/rust-lang/crates.io-index"\n')
        self.assertEqual([hit[0] for hit in self.hits(advisory("RUSTSEC-1", "crates.io", "own", ("introduced", "0"), kind="SEMVER"),
                                                     advisory("RUSTSEC-2", "crates.io", "dep", ("introduced", "0"), kind="SEMVER"))], ["dep"])


class MatchTest(DependencyCase):
    def test_ranges(self):
        events = (("introduced", "1.0"), ("fixed", "1.5"), ("introduced", "2.0"), ("last_affected", "2.3"))
        expected = {"0.9": None, "1.0": (">=1.0, <1.5", "1.5"), "1.5": None, "2.3": (">=2.0, <=2.3", None), "2.3.1": None, "1.5rc1": (">=1.0, <1.5", "1.5")}
        for version, result in expected.items():
            with self.subTest(version=version):
                self.write("requirements.txt", f"demo=={version}\n")
                found = self.audit(advisory("GHSA-a", "PyPI", "demo", *events))["findings"]
                self.assertEqual([(f["affected"], f["fixed"]) for f in found], [result] if result else [])

    def test_listed_versions_and_git_ranges(self):
        self.write("requirements.txt", "demo==1.0\n")
        self.assertEqual(self.hits(advisory("GHSA-a", "PyPI", "demo", versions=["1.0.0"])), [("demo", "1.0", "GHSA-a", None)])
        self.assertEqual(self.hits(advisory("GHSA-a", "PyPI", "demo", ("introduced", "0"), kind="GIT")), [])

    def test_aliases_merge_and_withdrawn_records_are_ignored(self):
        self.write("requirements.txt", "demo==1.0\n")
        found = self.audit(advisory("PYSEC-1", "PyPI", "demo", ("introduced", "0"), ("fixed", "1.1"), aliases=["CVE-1"]),
                           advisory("GHSA-a", "PyPI", "demo", ("introduced", "0"), aliases=["CVE-1"], severity="MODERATE"),
                           advisory("GHSA-b", "PyPI", "demo", ("introduced", "0"), withdrawn="2026-01-01T00:00:00Z"))["findings"]
        self.assertEqual([(f["advisory"], f["severity"], f["fixed"]) for f in found], [("GHSA-a", "medium", "1.1")])

    def test_malicious_release_is_critical_even_with_a_ghsa_alias(self):
        self.write("requirements.txt", "demo==1.0\n")
        found = self.audit(advisory("GHSA-a", "PyPI", "demo", ("introduced", "0"), severity="HIGH"),
                           advisory("MAL-1", "PyPI", "demo", versions=["1.0"], aliases=["GHSA-a"]))["findings"]
        self.assertEqual([(f["rule"], f["severity"], f["cwe"]) for f in found], [("malicious-package", "critical", "CWE-506")])


class CoverageTest(DependencyCase):
    def test_what_was_not_checked_is_a_limit(self):
        self.write("requirements.txt", "demo==1.0\n")
        self.write("go.mod", "require example.invalid/x v1.0.0\n")
        self.write("web/yarn.lock", "")
        self.write("bad/package-lock.json", "{")
        report = self.audit(advisory("GHSA-a", "PyPI", "other", ("introduced", "0")), "not json", {"id": "GHSA-x", "affected": [1]})
        self.assertFalse(report["complete"])
        self.assertEqual(report["limits_reached"], ["no-advisories-for:Go", "unparseable-lockfile:bad/package-lock.json",
                                                    "unreadable-advisories:2", "unsupported-lockfile:yarn.lock"])

    def test_malformed_lockfiles_never_raise(self):
        for name in dependencies.READERS:
            for text in ("", "[]", "{}", "null", '{"packages": {"node_modules/a": 1}}', '{"dependencies": {"a": []}}',
                         '[[package]]\nname=1', 'package=1', "[" * 5000):
                with self.subTest(name=name, text=text[:30]):
                    self.write(name, text)
                    self.assertEqual(self.audit()["findings"], [])
            (self.root / name).unlink()

    def test_long_whitespace_is_read_in_linear_time(self):
        self.write("requirements.txt", "a" + " " * 200_000 + "x\n")
        self.write("go.mod", "replace a" + " " * 200_000 + "x\n")
        start = time.monotonic()
        self.audit()
        self.assertLess(time.monotonic() - start, 5)

    def test_export_that_is_not_a_zip(self):
        path = self.base / "all.zip"
        path.write_text("<html>")
        with self.assertRaisesRegex(ValueError, "--osv-db"):
            dependencies.audit_directory(self.root, [path])


class AssessTest(DependencyCase):
    def setUp(self):
        super().setUp()
        self.write("api/requirements.txt", "demo==1.0\n")
        self.db = self.export(advisory("GHSA-a", "PyPI", "demo", ("introduced", "0"), ("fixed", "1.1"), severity="HIGH"))

    def rows(self, report):
        return [f for f in report["findings"] if f["analyzer"] == "dependencies"]

    def test_runs_only_with_an_export(self):
        self.assertNotIn("dependencies", [a["analyzer"] for a in assess.assess(self.root)["analyzers"]])

    def test_plan_names_the_upgrade_and_no_advisory_text_is_kept(self):
        report = assess.assess(self.root, osv_databases=[self.db])
        self.assertEqual([(f["severity"], f["path"], f["line"]) for f in self.rows(report)], [("high", "api/requirements.txt", 1)])
        self.assertIn("Upgrade demo to 1.1 or later", remediation.plan_markdown(report))
        self.assertIn("demo 1.0 → 1.1 (GHSA-a)", remediation.plan_markdown(report, "pt"))
        self.assertNotIn("ADVISORY TEXT", json.dumps(report))

    def test_ids_match_across_whole_split_and_prefix_runs(self):
        whole = self.rows(assess.assess(self.root, osv_databases=[self.db]))
        split = self.rows(assess.assess_split(self.root, ["api"], osv_databases=[self.db]))
        part = self.rows(assess.assess(self.root / "api", prefix="api", osv_databases=[self.db]))
        self.assertEqual(len(whole), 1)
        self.assertEqual([f["id"] for f in whole], [f["id"] for f in split])
        self.assertEqual([f["id"] for f in whole], [f["id"] for f in part])

    def test_an_upgrade_is_a_confirmed_fix(self):
        for filename, vulnerable, fixed in (("api/requirements.txt", "demo==1.0\n", "demo==1.1\n"),
                                            ("api/uv.lock", '[[package]]\nname="demo"\nversion="1.0"\n', '[[package]]\nname="demo"\nversion="1.1"\n')):
            with self.subTest(filename=filename):
                self.write("api/requirements.txt", "")
                self.write(filename, vulnerable)
                before = assess.assess(self.root, osv_databases=[self.db])
                self.write(filename, fixed)
                counts = assess.compare(before, assess.assess(self.root, osv_databases=[self.db]))["counts"]
                self.assertEqual((counts["fixed"], counts["fixed_unverified"], counts["still_open"]), (1, 0, 0))

    def test_command_line(self):
        self.write("api/requirements.txt", "demo==1.0\nflask>=2\n")
        run = subprocess.run([sys.executable, "-m", "open_security_agent", "assess", "--scope", str(self.root), "--out",
                              str(self.base / "out"), "--no-pdf", "--sarif", str(self.base / "out.sarif"), "--osv-db", str(self.db)],
                             cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("1 entries have no exact registry version", run.stderr)
        self.assertEqual(json.loads(run.stdout)["summary"]["by_analyzer"], {"dependencies": 1})
        self.assertIn("vulnerable-dependency", (self.base / "out.sarif").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
