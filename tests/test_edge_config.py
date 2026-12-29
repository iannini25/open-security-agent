"""Unit tests for open_security_agent.edge_config nginx security and TLS checks."""

import tempfile
import unittest
from pathlib import Path

from open_security_agent import edge_config


HARDENED_TLS_SERVER = b"""
http {
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
    ssl_session_tickets off;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;

    server {
        listen 443 ssl;
        server_name example.com;
        ssl_certificate /etc/ssl/fullchain.pem;
        ssl_verify_client on;
        set_real_ip_from 203.0.113.0/24;
        real_ip_header CF-Connecting-IP;
        autoindex off;

        location / {
            allow 203.0.113.0/24;
            deny all;
            proxy_pass http://app;
        }
    }
}
"""


class EdgeConfigParseTests(unittest.TestCase):
    def test_parses_blocks_quotes_comments_and_lines(self):
        config = """
        # top-level comment
        http {
            add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
            server {
                listen 443 ssl; # inline comment
                server_name 'example.com';
            }
        }
        """
        tree = edge_config.parse(config)
        self.assertEqual(len(tree["children"]), 1)
        http = tree["children"][0]
        self.assertEqual(http["name"], "http")
        self.assertEqual(http["line"], 3)
        header = http["children"][0]
        self.assertEqual(header["name"], "add_header")
        self.assertEqual(header["args"][1], "max-age=31536000; includeSubDomains")
        server = http["children"][1]
        self.assertEqual(server["name"], "server")
        self.assertEqual(server["children"][1]["args"], ["example.com"])

    def test_unbalanced_braces_raise_value_error(self):
        with self.assertRaises(ValueError):
            edge_config.parse("server { listen 80; ")
        with self.assertRaises(ValueError):
            edge_config.parse("server { listen 80; } }")


class EdgeConfigAnalyzeTests(unittest.TestCase):
    def _rules(self, raw):
        report = edge_config.analyze(raw, path="nginx.conf")
        self.assertEqual(report["schema"], edge_config.SCHEMA)
        self.assertEqual(report["path"], "nginx.conf")
        return report["findings"]

    def test_hardened_tls_server_has_no_findings(self):
        self.assertEqual(self._rules(HARDENED_TLS_SERVER), [])

    def test_detects_weak_tls_missing_pq_tickets_and_hsts(self):
        raw = b"""
        server {
            listen 443 ssl;
            ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
            ssl_ecdh_curve X25519:prime256v1;
        }
        """
        findings = self._rules(raw)
        by_rule = {f["rule"]: f for f in findings}
        self.assertEqual(
            set(by_rule),
            {
                "legacy-tls-protocol",
                "pq-hybrid-group-missing",
                "session-tickets-enabled",
                "hsts-missing",
            },
        )
        self.assertEqual(by_rule["legacy-tls-protocol"]["line"], 4)
        self.assertIn("TLSv1", by_rule["legacy-tls-protocol"]["observed"])
        self.assertIn("TLSv1.1", by_rule["legacy-tls-protocol"]["observed"])
        self.assertEqual(by_rule["pq-hybrid-group-missing"]["line"], 5)
        self.assertEqual(by_rule["session-tickets-enabled"]["observed"], "ssl_session_tickets default(on)")
        self.assertEqual(by_rule["hsts-missing"]["cwe"], "CWE-319")

    def test_detects_sslv2_and_sslv3_as_legacy_tls(self):
        raw = b"""
        server {
            listen 80;
            ssl_protocols SSLv2 SSLv3 TLSv1.2;
        }
        """
        findings = self._rules(raw)
        self.assertEqual([f["rule"] for f in findings], ["legacy-tls-protocol"])
        self.assertEqual(findings[0]["observed"], "ssl_protocols SSLv2 SSLv3")

    def test_ticket_key_rotation_clears_session_tickets_finding(self):
        raw = b"""
        server {
            listen 443 ssl;
            ssl_protocols TLSv1.2 TLSv1.3;
            ssl_ecdh_curve X25519MLKEM768:X25519;
            ssl_session_ticket_key /etc/nginx/ticket.key;
            more_set_headers "Strict-Transport-Security: max-age=31536000";
        }
        """
        self.assertEqual(self._rules(raw), [])

    def test_plain_http_server_skips_tls_checks_but_flags_autoindex(self):
        raw = b"""
        server {
            listen 80;
            location /files {
                autoindex on;
            }
        }
        """
        findings = self._rules(raw)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule"], "directory-listing")
        self.assertEqual(findings[0]["line"], 5)

    def test_spoofable_real_ip_and_allowlist_flagged_for_public_range(self):
        raw = b"""
        server {
            listen 80;
            set_real_ip_from 0.0.0.0/0;
            real_ip_header X-Forwarded-For;
            location /admin {
                allow 10.0.0.0/8;
                deny all;
            }
        }
        """
        findings = self._rules(raw)
        self.assertEqual(
            [f["rule"] for f in findings],
            ["trusted-proxy-header-spoofable", "ip-allowlist-on-spoofable-ip"],
        )
        self.assertEqual(findings[0]["line"], 5)
        self.assertEqual(findings[1]["line"], 7)

    def test_private_real_ip_range_and_verify_client_optional_do_not_flag(self):
        private = b"""
        server {
            listen 80;
            set_real_ip_from 10.0.0.0/8;
            set_real_ip_from 127.0.0.1;
            set_real_ip_from unix:;
            real_ip_header X-Forwarded-For;
            allow 10.0.0.0/8;
        }
        """
        self.assertEqual(self._rules(private), [])

        optional_mtls = b"""
        server {
            listen 80;
            set_real_ip_from 198.51.100.0/24;
            real_ip_header CF-Connecting-IP;
            ssl_verify_client optional;
        }
        """
        self.assertEqual(self._rules(optional_mtls), [])

    def test_server_block_overrides_http_scope(self):
        raw = b"""
        http {
            ssl_protocols TLSv1.2 TLSv1.3;
            ssl_ecdh_curve X25519MLKEM768:X25519;
            ssl_session_tickets off;
            add_header Strict-Transport-Security "max-age=31536000" always;
            server {
                listen 443 ssl;
                ssl_protocols TLSv1 TLSv1.2;
            }
        }
        """
        findings = self._rules(raw)
        self.assertEqual([f["rule"] for f in findings], ["legacy-tls-protocol"])
        self.assertEqual(findings[0]["line"], 9)


class EdgeConfigDirectoryAuditTests(unittest.TestCase):
    def test_audit_directory_resolves_in_scope_includes_and_ignores_parent_escape(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            conf_d = root / "conf.d"
            conf_d.mkdir()
            (conf_d / "site.conf").write_text(
                "server {\n"
                "    listen 443 ssl;\n"
                "    ssl_protocols TLSv1;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "nginx.conf").write_text(
                "http {\n"
                "    ssl_ecdh_curve X25519MLKEM768:X25519;\n"
                "    ssl_session_tickets off;\n"
                "    add_header Strict-Transport-Security \"max-age=31536000\" always;\n"
                "    include conf.d/*.conf;\n"
                "    include ../outside.conf;\n"
                "    include /etc/nginx/other.conf;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "broken.conf").write_text("server { listen 80;\n", encoding="utf-8")

            report = edge_config.audit_directory(root)
            self.assertEqual(report["schema"], edge_config.SCHEMA)
            self.assertTrue(report["complete"])
            self.assertEqual(report["files_scanned"], 3)
            self.assertEqual(report["files_skipped"], {"unparseable": 1})
            self.assertEqual(len(report["findings"]), 1)
            finding = report["findings"][0]
            self.assertEqual(finding["rule"], "legacy-tls-protocol")
            self.assertEqual(finding["path"], "conf.d/site.conf")
            self.assertEqual(finding["line"], 3)

    def test_audit_directory_rejects_missing_or_non_directory_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing"
            with self.assertRaises(ValueError):
                edge_config.audit_directory(missing)


if __name__ == "__main__":
    unittest.main()
