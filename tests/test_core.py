import unittest
import os
from sentinel.crypto.utils import hash_text, verify_hash, password_strength, generate_password
from sentinel.scanners.sast import SecureCodeScanner
from sentinel.cloud.auditor import CloudAuditor

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
EX = os.path.join(ROOT, "examples")


class TestCrypto(unittest.TestCase):
    def test_hash_and_verify(self):
        h = hash_text("hola", "sha256", salt="s1")
        self.assertTrue(verify_hash("hola", h, "sha256", salt="s1"))
        self.assertFalse(verify_hash("adios", h, "sha256", salt="s1"))

    def test_password_strength(self):
        weak = password_strength("123456")
        strong = password_strength("Tr3s!Segura#2026")
        self.assertLess(weak.score, strong.score)
        self.assertIn(strong.level, ("Fuerte", "Muy fuerte"))

    def test_generate_password(self):
        p = generate_password(16)
        self.assertEqual(len(p), 16)


class TestSAST(unittest.TestCase):
    def test_detects_eval(self):
        scanner = SecureCodeScanner()
        findings = scanner.scan_file(os.path.join(EX, "vulnerable_app.py"))
        rules = {f.rule for f in findings}
        self.assertIn("HARDCODED_SECRET", rules)
        self.assertIn("SHELL_INJECTION", rules)
        self.assertTrue(any(r in rules for r in ("AWS_ACCESS_KEY", "DANGEROUS_EVAL", "WEAK_HASH", "INSECURE_DESERIALIZATION")))


class TestCloud(unittest.TestCase):
    def test_detects_public_s3(self):
        auditor = CloudAuditor()
        res = auditor.audit_file(os.path.join(EX, "aws_insecure.json"))
        rules = {f.rule for f in res.findings}
        self.assertIn("PUBLIC_ACL", rules)
        self.assertIn("WILDCARD_PERMISSION", rules)
        self.assertIn("OPEN_INGRESS", rules)


if __name__ == "__main__":
    unittest.main()
