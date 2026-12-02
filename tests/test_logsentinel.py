import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import logsentinel as ls


class TestLogSentinel(unittest.TestCase):
    def setUp(self):
        auth, web = ls.demo_data()
        self.ssh = ls.detect_ssh(ls.parse_auth(auth))
        self.web = ls.detect_web(ls.parse_web(web))

    def rules(self, findings, ip):
        return {f["rule"] for f in findings if f["source_ip"] == ip}

    def test_brute_force_then_login_is_critical(self):
        self.assertIn("SSH_BRUTE_FORCE", self.rules(self.ssh, "203.0.113.45"))
        self.assertIn("LOGIN_AFTER_FAILURES", self.rules(self.ssh, "203.0.113.45"))

    def test_password_spray(self):
        self.assertIn("PASSWORD_SPRAY", self.rules(self.ssh, "203.0.113.45"))

    def test_brute_force_without_login(self):
        r = self.rules(self.ssh, "198.51.100.23")
        self.assertIn("SSH_BRUTE_FORCE", r)
        self.assertNotIn("LOGIN_AFTER_FAILURES", r)

    def test_normal_user_not_flagged(self):
        self.assertEqual(self.rules(self.ssh, "192.0.2.10"), set())

    def test_web_scanning(self):
        self.assertIn("WEB_SCANNING", self.rules(self.web, "198.51.100.77"))

    def test_web_attack_patterns(self):
        details = " ".join(f["detail"] for f in self.web if f["source_ip"] == "203.0.113.9")
        self.assertIn("SQL injection", details)
        self.assertIn("Path traversal", details)

    def test_report_has_mitre_ids(self):
        self.assertIn("T1110.001", ls.to_markdown(self.ssh))


if __name__ == "__main__":
    unittest.main()
