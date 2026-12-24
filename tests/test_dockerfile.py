"""Dockerfile review: the final stage's user, remote ADD, base image, curl | sh and sudo."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from open_security_agent import dockerfile
from open_security_agent.assess import assess
from open_security_agent.html_reports import CATALOG


def rules(report):
    return [(row["rule"], row["line"]) for row in report["findings"]]


class DockerfileTest(unittest.TestCase):
    def test_final_stage_declarations_are_reported_with_cwe(self):
        report = dockerfile.analyze((
            "# syntax=docker/dockerfile:1\n"
            "FROM python:3.12-slim AS build\n"
            "USER root\n"
            "RUN pip wheel -r requirements.txt\n"
            "\n"
            "FROM python:latest\n"
            "ADD https://example.invalid/tool.tar.gz /opt/\n"
            "RUN curl -fsSL https://example.invalid/install.sh | sh\n"
            "CMD [\"python\", \"app.py\"]\n"
        ).encode(), "Dockerfile")
        self.assertEqual(rules(report), [
            ("root-user", 6), ("unpinned-base-image", 6), ("remote-add", 7), ("curl-pipe-shell", 8),
        ])
        self.assertEqual({row["cwe"] for row in report["findings"]}, {"CWE-250", "CWE-829", "CWE-494"})
        self.assertEqual(report["stages"], 2)
        # The earlier stage runs as root only to prepare the build; the image that is tagged is the final one.
        self.assertEqual(next(row for row in report["findings"] if row["rule"] == "root-user")["observed"], "unset")

    def test_non_root_final_stage_is_not_reported(self):
        report = dockerfile.analyze((
            "FROM python:3.12-slim AS build\n"
            "USER root\n"
            "RUN pip wheel -r requirements.txt\n"
            "FROM python:3.12-slim\n"
            "RUN useradd app\n"
            "USER app\n"
            "CMD [\"python\", \"app.py\"]\n"
        ).encode(), "Dockerfile")
        self.assertEqual(report["findings"], [])

    def test_a_stage_reference_is_not_an_image(self):
        report = dockerfile.analyze((
            "FROM python:3.12-slim AS base\n"
            "RUN true\n"
            "FROM base AS test\n"
            "USER app\n"
        ).encode(), "Dockerfile")
        self.assertEqual(report["findings"], [])

    def test_base_image_tag_and_digest(self):
        digest = "a" * 64
        cases = {
            "FROM python:3.12-slim\nUSER app\n": [],
            f"FROM python@sha256:{digest}\nUSER app\n": [],
            f"FROM python:3.12-slim@sha256:{digest}\nUSER app\n": [],
            "FROM python\nUSER app\n": [("unpinned-base-image", 1)],
            "FROM python:latest\nUSER app\n": [("unpinned-base-image", 1)],
            "FROM registry.example:5000/team/app:1\nUSER app\n": [],
            "FROM registry.example:5000/team/app\nUSER app\n": [("unpinned-base-image", 1)],
        }
        for body, expected in cases.items():
            with self.subTest(body=body):
                self.assertEqual(rules(dockerfile.analyze(body.encode())), expected)

    def test_digest_rule_is_opt_in(self):
        body = b"FROM python:3.12-slim\nUSER app\n"
        self.assertEqual(rules(dockerfile.analyze(body, image_digests=True)), [("base-image-digest", 1)])

    def test_unresolvable_base_image_is_skipped(self):
        report = dockerfile.analyze(b"ARG BASE=python:3.12-slim\nFROM $BASE\nUSER app\n")
        self.assertEqual(report["findings"], [])

    def test_root_user_forms(self):
        cases = {"USER app\n": [], "USER 1000:1000\n": [], "USER 0\n": [("root-user", 2)],
                 "USER 0:0\n": [("root-user", 2)], "USER root\n": [("root-user", 2)],
                 "USER root:root\n": [("root-user", 2)], "USER ROOT\n": [("root-user", 2)]}
        for user, expected in cases.items():
            with self.subTest(user=user):
                body = ("FROM python:3.12-slim\n" + user).encode()
                found = [row for row in rules(dockerfile.analyze(body)) if row[0] == "root-user"]
                self.assertEqual(found, expected)

    def test_only_the_last_user_instruction_counts(self):
        report = dockerfile.analyze(b"FROM python:3.12-slim\nUSER root\nUSER app\n")
        self.assertEqual(report["findings"], [])

    def test_continuations_json_add_and_comments(self):
        report = dockerfile.analyze((
            "FROM python:3.12-slim\n"
            "USER app\n"
            "# RUN curl https://example.invalid/x | sh\n"
            "ADD [\"https://example.invalid/x.tgz\", \"/opt/\"]\n"
            "RUN curl -fsSL https://example.invalid/y \\\n"
            "    | bash -s -- --quiet\n"
            "RUN wget -qO- https://example.invalid/z | /bin/sh\n"
        ).encode(), "Dockerfile")
        self.assertEqual(rules(report), [("remote-add", 4), ("curl-pipe-shell", 5), ("curl-pipe-shell", 7)])

    def test_a_local_add_and_unpiped_download_are_not_reported(self):
        report = dockerfile.analyze((
            "FROM python:3.12-slim\n"
            "USER app\n"
            "ADD rootfs.tar.gz /opt/\n"
            "RUN curl -fsSLO https://example.invalid/file.tgz && tar -xzf file.tgz\n"
            "RUN echo 'curl https://example.invalid/x | sh'\n"
        ).encode(), "Dockerfile")
        self.assertEqual(report["findings"], [])

    def assert_sudo(self, run, expected):
        with self.subTest(run=run):
            report = dockerfile.analyze(f"FROM python:3.12-slim\nUSER app\n{run}\n".encode())
            self.assertEqual(rules(report), [("sudo-in-run", 3)] if expected else [])

    def test_sudo_invocations_are_reported(self):
        for run in (
            "RUN sudo apt-get update",
            "run sudo apt-get update",
            "RUN apt-get update && sudo apt-get install curl",
            "RUN apt-get update&&sudo apt-get install curl",
            "RUN command1; sudo command2",
            "RUN command1 || sudo command2",
            "RUN command1 & sudo command2",
            "RUN sudo command1;command2",
            "RUN echo secret | sudo -S command2",
            "RUN /usr/bin/sudo -E make install",
            "RUN \"sudo\" make install",
            "RUN DEBIAN_FRONTEND=noninteractive OPTS=\"-a -b\" sudo apt-get update",
            "RUN NOTE='a; b' sudo make install",
            "RUN VERSION=$(cat version) sudo make install",
            "RUN env A=1 sudo make install",
            "RUN if [ -f x ]; then sudo rm x; fi",
            "RUN [ -f x ] && sudo rm x",
            "RUN (cd /src && sudo make install)",
            "RUN { sudo make install; }",
            "RUN echo $(sudo cat /etc/shadow)",
            "RUN echo `sudo cat /etc/shadow`",
            "RUN echo \"$(sudo cat /etc/shadow)\"",
            "RUN echo \"`sudo cat /etc/shadow`\"",
            "RUN KEY=\"$(cat \"a b\" | sudo tee c)\" make",
            "RUN echo \"$(sudo cat $(cat list))\"",
            "RUN make > /dev/null 2>&1 && sudo make install",
            "RUN 2>/dev/null sudo make install",
            "RUN diff <(sudo cat a) b",
            "RUN echo 'quoted; text' && sudo make install",
            "RUN --mount=type=cache,target=/var/cache/apt sudo apt-get update",
            "RUN [\"sudo\", \"apt-get\", \"update\"]",
            "RUN [\"/usr/bin/sudo\", \"apt-get\", \"update\"]",
            "RUN --mount=type=cache,target=/var/cache/apt [\"sudo\", \"apt-get\", \"update\"]",
        ):
            self.assert_sudo(run, True)

    def test_sudo_mentions_are_not_reported(self):
        for run in (
            "# RUN sudo apt-get update",
            "RUN make # first; sudo make install",
            "RUN make && \\\n# sudo make install",
            "RUN apt-get install -y sudo",
            "RUN apt-get install -y sudo=1.9.13p3-1 && make",
            "RUN apt-get install -y 'curl' \"sudo\"; make",
            "RUN apt-get install -y curl \\\n    sudo \\\n    git",
            "RUN apt-get install -y $(cat packages) sudo",
            "RUN apt-get install -y `cat packages` sudo",
            "RUN pip install sudo-tools pseudo",
            "RUN sudoedit /etc/hosts",
            "RUN pseudo make",
            "RUN ./sudo-setup.sh",
            "RUN /opt/sudo/bin/setup",
            "RUN rm -rf /etc/sudoers.d/app /usr/bin/sudo",
            "RUN command -v sudo",
            "RUN TOOL=sudo make",
            "RUN export TOOL=sudo && make",
            "RUN > sudo make",
            "RUN make &> log sudo",
            "RUN echo 'run sudo make install'",
            "RUN echo \"first; sudo make install\"",
            "RUN echo \"say \\\"hi\\\" && sudo make\"",
            "RUN echo '$(sudo make)'",
            "RUN echo '\"$(sudo make)\"'",
            "RUN echo \"\\$(sudo make)\"",
            "RUN echo \"$(date) && sudo make\"",
            "RUN echo \"$(apt-cache show sudo)\"",
            "RUN echo first \\; sudo make",
            "RUN [\"apt-get\", \"install\", \"sudo\"]",
            "RUN [\"sudo-setup\", \"x\"]",
            "RUN [\"echo\", \"a && sudo b\"]",
            "RUN useradd app",
            "ENV TOOL=sudo",
            "LABEL note=\"a && sudo b\"",
            "CMD sudo app",
            "ENTRYPOINT [\"sudo\", \"app\"]",
            "COPY sudo /opt/sudo",
        ):
            self.assert_sudo(run, False)

    def test_malformed_run_arguments_do_not_fail(self):
        for run in ("RUN", "RUN []", "RUN [1, 2]", "RUN echo 'open", "RUN ) ` (", "RUN " + "[" * 100000):
            self.assert_sudo(run, False)

    def test_sudo_finding_structure_and_continuation_lines(self):
        report = dockerfile.analyze((
            "FROM python:3.12-slim\n"
            "USER app\n"
            "\n"
            "RUN apt-get update \\\n"
            "    && sudo apt-get install \\\n"
            "       curl \\\n"
            "    && sudo make install\n"
            "# a comment\n"
            "RUN sudo true\n"
        ).encode(), "Dockerfile")
        # One row per RUN, on the line where the instruction starts.
        self.assertEqual(rules(report), [("sudo-in-run", 4), ("sudo-in-run", 9)])
        self.assertEqual(report["by_rule"], {"sudo-in-run": 2})
        row = report["findings"][0]
        self.assertEqual((row["severity"], row["cwe"], row["path"]), ("medium", "CWE-250", "Dockerfile"))
        self.assertEqual(row["observed"], "sudo")
        self.assertEqual(row["guidance"], dockerfile.RULES["sudo-in-run"][2])

    def test_each_run_is_judged_on_its_own_line(self):
        report = dockerfile.analyze((
            "FROM python:3.12-slim\n"
            "RUN sudo first; sudo second\n"
            "RUN apt-get install -y sudo\n"
            "RUN echo \"open ( quote\" (\n"
            "RUN make \\\n"
            "    && make test\n"
            "USER app\n"
            "RUN [\"sudo\", \"third\"]\n"
            "RUN make && sudo fourth\n"
        ).encode(), "Dockerfile")
        self.assertEqual(rules(report), [("sudo-in-run", 2), ("sudo-in-run", 8), ("sudo-in-run", 9)])

    def test_sudo_arguments_are_not_echoed(self):
        for run in ("RUN sudo mysql -pPRIVATE_SENTINEL", "RUN [\"sudo\", \"mysql\", \"-pPRIVATE_SENTINEL\"]"):
            with self.subTest(run=run):
                report = dockerfile.analyze(f"FROM python:3.12-slim\nUSER app\n{run}\n".encode())
                self.assertEqual(rules(report), [("sudo-in-run", 3)])
                self.assertNotIn("PRIVATE_SENTINEL", json.dumps(report))

    def test_sudo_is_checked_in_the_final_stage_only(self):
        early = b"FROM python:3.12-slim AS build\nRUN sudo make\nFROM python:3.12-slim\nUSER app\n"
        self.assertEqual(rules(dockerfile.analyze(early)), [])
        self.assertEqual(rules(dockerfile.analyze(early + b"RUN sudo make\n")), [("sudo-in-run", 5)])

    def test_sudo_does_not_replace_the_piped_shell_rule(self):
        body = b"FROM python:3.12-slim\nUSER app\nRUN curl https://example.invalid/x | sudo -E bash\n"
        self.assertEqual(rules(dockerfile.analyze(body)), [("curl-pipe-shell", 3), ("sudo-in-run", 3)])

    def test_every_rule_has_report_text(self):
        for rule in dockerfile.RULES:
            with self.subTest(rule=rule):
                self.assertIn(f"dockerfile-{rule}", CATALOG)

    def test_no_from_is_not_an_error(self):
        report = dockerfile.analyze(b"# only a comment\n")
        self.assertEqual((report["findings"], report["stages"], report["final_stage"]), ([], 0, None))

    def test_invalid_input_is_refused(self):
        with self.assertRaises(ValueError):
            dockerfile.analyze(b"x" * (dockerfile.MAX_BYTES + 1))


class DockerfileDirectoryTest(unittest.TestCase):
    def tree(self, root):
        (root / "services").mkdir()
        (root / "services" / "Dockerfile").write_text(
            "FROM python:latest\nADD https://example.invalid/x /x\n", encoding="utf-8")
        (root / "Dockerfile.dev").write_text("FROM python:3.12-slim\nUSER app\n", encoding="utf-8")
        (root / "worker.dockerfile").write_text("FROM python\nUSER app\n", encoding="utf-8")
        (root / "notes.txt").write_text("FROM python:latest\n", encoding="utf-8")
        (root / "node_modules").mkdir()
        (root / "node_modules" / "Dockerfile").write_text("FROM python:latest\n", encoding="utf-8")
        return root

    def test_directory_review_counts_dockerfiles_only(self):
        with tempfile.TemporaryDirectory() as temp:
            report = dockerfile.audit_directory(self.tree(Path(temp)))
        self.assertEqual(report["files_scanned"], 3)
        self.assertEqual(report["by_rule"], {"remote-add": 1, "root-user": 1, "unpinned-base-image": 2})
        self.assertEqual({row["path"] for row in report["findings"]},
                         {"services/Dockerfile", "worker.dockerfile"})
        self.assertTrue(report["complete"])
        self.assertEqual(report["limits_reached"], [])

    def test_limit_marks_the_report_incomplete(self):
        with tempfile.TemporaryDirectory() as temp:
            report = dockerfile.audit_directory(self.tree(Path(temp)), max_files=2)
        self.assertEqual(report["files_scanned"], 2)
        self.assertFalse(report["complete"])
        self.assertEqual(report["limits_reached"], ["files"])
        self.assertEqual(report["files_skipped"].get("limit-reached"), 1)

    def test_scope_must_be_a_real_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "Dockerfile"
            path.write_text("FROM python:3.12-slim\n")
            with self.assertRaises(ValueError):
                dockerfile.audit_directory(path)


class AssessIntegrationTest(unittest.TestCase):
    def test_assess_reports_dockerfile_findings(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "Dockerfile").write_text(
                "FROM python:3.12-slim\nRUN curl -fsSL https://example.invalid/i.sh | sh\n", encoding="utf-8")
            (root / "app.py").write_text("print('inert fixture')\n", encoding="utf-8")
            report = assess(root, name="demo")
        analyzer = next(item for item in report["analyzers"] if item["analyzer"] == "dockerfile")
        self.assertTrue(analyzer["complete"])
        self.assertEqual(analyzer["files_scanned"], 1)
        found = {(item["category"], item["line"], item["severity"], item["cwe"])
                 for item in report["findings"] if item["analyzer"] == "dockerfile"}
        self.assertEqual(found, {("dockerfile-root-user", 1, "medium", "CWE-250"),
                                 ("dockerfile-curl-pipe-shell", 2, "high", "CWE-494")})
        self.assertEqual(json.loads(json.dumps(report))["analyzers"][0]["analyzer"], "discover")


class CliTest(unittest.TestCase):
    def test_review_one_dockerfile_and_the_opt_in_digest_rule(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temp:
            (Path(temp) / "Dockerfile").write_text("FROM python:3.12-slim\nUSER app\n", encoding="utf-8")
            plain = subprocess.run([sys.executable, "-m", "open_security_agent", "dockerfile", "Dockerfile",
                                    "--scope", temp], cwd=root, capture_output=True, text=True, encoding="utf-8")
            opted = subprocess.run([sys.executable, "-m", "open_security_agent", "dockerfile", "Dockerfile",
                                    "--scope", temp, "--image-digests"], cwd=root, capture_output=True, text=True,
                                   encoding="utf-8")
        self.assertEqual(plain.returncode, 0, plain.stderr)
        self.assertEqual(json.loads(plain.stdout)["findings"], [])
        self.assertEqual(opted.returncode, 0, opted.stderr)
        self.assertEqual([row["rule"] for row in json.loads(opted.stdout)["findings"]], ["base-image-digest"])


if __name__ == "__main__":
    unittest.main()
