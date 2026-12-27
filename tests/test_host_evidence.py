import hashlib
import json
import unittest

from open_security_agent.host_evidence import (
    collect,
    load,
    parse_listening,
    parse_sshd,
    parse_ufw,
)


class HostEvidenceTest(unittest.TestCase):
    def test_sshd_hardened_config_has_no_findings(self):
        # Synthetic sshd -T output: hardened settings (keys present, safe values).
        text = "\n".join([
            "port 22",
            "addressfamily any",
            "listenaddress 0.0.0.0",
            "permitrootlogin no",
            "passwordauthentication no",
            "kbdinteractiveauthentication no",
            "permitemptypasswords no",
            "maxauthtries 3",
            "x11forwarding no",
            "pubkeyauthentication yes",
        ])
        self.assertEqual(parse_sshd(text), [])

    def test_sshd_risky_settings_report_expected_findings(self):
        text = "\n".join([
            "permitrootlogin yes",
            "passwordauthentication yes",
            "kbdinteractiveauthentication yes",
            "permitemptypasswords yes",
            "maxauthtries 10",
            "x11forwarding yes",
        ])
        findings = parse_sshd(text)
        by_rule = {f["rule"]: f for f in findings}
        self.assertEqual(set(by_rule), {
            "ssh-root-password-login",
            "ssh-password-login",
            "ssh-keyboard-interactive",
            "ssh-empty-passwords",
            "ssh-many-auth-tries",
            "ssh-x11-forwarding",
        })
        self.assertEqual(by_rule["ssh-password-login"]["severity"], "high")
        self.assertEqual(by_rule["ssh-root-password-login"]["severity"], "high")
        self.assertEqual(by_rule["ssh-empty-passwords"]["severity"], "critical")
        self.assertEqual(by_rule["ssh-keyboard-interactive"]["severity"], "medium")
        self.assertEqual(by_rule["ssh-many-auth-tries"]["severity"], "low")
        self.assertEqual(by_rule["ssh-x11-forwarding"]["severity"], "low")
        # Each finding names the setting and the line it came from.
        self.assertEqual(by_rule["ssh-root-password-login"]["line"], 1)
        self.assertEqual(by_rule["ssh-root-password-login"]["setting"], "permitrootlogin yes")
        self.assertEqual(by_rule["ssh-password-login"]["line"], 2)
        self.assertEqual(by_rule["ssh-password-login"]["cwe"], "CWE-307")
        for finding in findings:
            self.assertEqual(finding["source"], "sshd")

    def test_sshd_empty_or_malformed_input_raises(self):
        for text in ("", "not an sshd dump\njust garbage\n", "port 22\nlistenaddress 0.0.0.0\n"):
            with self.subTest(text=text):
                with self.assertRaisesRegex(ValueError, "does not look like `sshd -T` output"):
                    parse_sshd(text)

    def test_ufw_hardened_active_deny_has_no_findings(self):
        text = "\n".join([
            "Status: active",
            "Logging: on (low)",
            "Default: deny (incoming), allow (outgoing), disabled (routed)",
            "New profiles: skip",
            "",
            "To                         Action      From",
            "--                         ------      ----",
            "22/tcp                     ALLOW IN    Anywhere",
        ])
        self.assertEqual(parse_ufw(text), [])

    def test_ufw_inactive_and_allow_default_are_reported(self):
        inactive = "Status: inactive\n"
        findings = parse_ufw(inactive)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule"], "firewall-inactive")
        self.assertEqual(findings[0]["severity"], "high")
        self.assertEqual(findings[0]["line"], 1)
        self.assertEqual(findings[0]["setting"], "status inactive")

        allow_default = "\n".join([
            "Status: active",
            "Default: allow (incoming), allow (outgoing), disabled (routed)",
        ])
        findings = parse_ufw(allow_default)
        self.assertEqual([f["rule"] for f in findings], ["firewall-allow-incoming"])
        self.assertEqual(findings[0]["severity"], "high")
        self.assertEqual(findings[0]["line"], 2)
        self.assertEqual(findings[0]["setting"], "default allow (incoming)")

    def test_ufw_empty_or_malformed_input_raises(self):
        for text in ("", "some random output\nno status here\n"):
            with self.subTest(text=text):
                with self.assertRaisesRegex(ValueError, "does not look like `ufw status verbose` output"):
                    parse_ufw(text)

    def test_listening_hardened_bindings_have_no_findings(self):
        # Synthetic ss -tlnH output: services bound to loopback/private only.
        text = "\n".join([
            "LISTEN 0      4096    127.0.0.1:5432      0.0.0.0:*",
            "LISTEN 0      4096    127.0.0.1:6379      0.0.0.0:*",
            "LISTEN 0      4096      127.0.0.1:22       0.0.0.0:*",
            "LISTEN 0      511       10.0.0.5:3306     0.0.0.0:*",
        ])
        self.assertEqual(parse_listening(text), [])

    def test_listening_wildcard_exposed_services_are_reported(self):
        text = "\n".join([
            "LISTEN 0      4096      0.0.0.0:5432      0.0.0.0:*",
            "LISTEN 0      4096            *:6379            *:*",
            "LISTEN 0      4096         [::]:27017         [::]:*",
            "LISTEN 0      4096      127.0.0.1:22       0.0.0.0:*",  # safe
        ])
        findings = parse_listening(text)
        self.assertEqual([f["setting"] for f in findings], [
            "PostgreSQL on 0.0.0.0:5432",
            "Redis on *:6379",
            "MongoDB on [::]:27017",
        ])
        for finding in findings:
            self.assertEqual(finding["rule"], "service-on-all-interfaces")
            self.assertEqual(finding["severity"], "high")
            self.assertEqual(finding["cwe"], "CWE-668")
            self.assertEqual(finding["source"], "listening")
        # Line numbers point at the source line.
        self.assertEqual(findings[0]["line"], 1)
        self.assertEqual(findings[1]["line"], 2)
        self.assertEqual(findings[2]["line"], 3)

    def test_listening_empty_or_malformed_input_returns_no_findings(self):
        for text in ("", "\n\n", "garbage with no port", "LISTEN 0 4096 not-an-endpoint 0.0.0.0:*"):
            with self.subTest(text=text):
                self.assertEqual(parse_listening(text), [])

    def test_collect_and_load_round_trip(self):
        sshd_raw = b"permitrootlogin no\npasswordauthentication no\n"
        ufw_raw = b"Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n"
        doc = collect({"sshd": sshd_raw, "ufw": ufw_raw}, host="web-01")
        self.assertEqual(doc["schema"], "open-security-agent/host-evidence@1")
        self.assertEqual(doc["host"], "web-01")
        self.assertEqual(doc["findings"], [])
        self.assertEqual(doc["sources"]["sshd"], hashlib.sha256(sshd_raw).hexdigest())
        self.assertEqual(doc["sources"]["ufw"], hashlib.sha256(ufw_raw).hexdigest())
        self.assertIn("basis", doc)

        loaded = load(json.dumps(doc).encode("utf-8"))
        self.assertEqual(loaded["schema"], doc["schema"])
        self.assertEqual(loaded["findings"], [])

    def test_collect_rejects_invalid_inputs(self):
        with self.assertRaisesRegex(ValueError, "Give at least one of"):
            collect({})
        with self.assertRaisesRegex(ValueError, "Unknown host evidence source"):
            collect({"nope": b"x"})
        with self.assertRaisesRegex(ValueError, "must be text command output"):
            collect({"sshd": b"permitrootlogin no\x00passwordauthentication no\n"})
        with self.assertRaisesRegex(ValueError, "limited to 512 KiB"):
            collect({"sshd": b"a" * (512 * 1024 + 1)})

    def test_load_rejects_invalid_documents(self):
        for raw in (b"[]", b"{}", b'{"schema":"wrong","findings":[]}'):
            with self.subTest(raw=raw):
                with self.assertRaisesRegex(ValueError, "Expected open-security-agent/host-evidence@1"):
                    load(raw)


if __name__ == "__main__":
    unittest.main()
