from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

SPEC = importlib.util.spec_from_file_location("cg_action_check", Path(__file__).resolve().parents[1] / "check.py")
check = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = check
SPEC.loader.exec_module(check)


def certificate(path: Path, days: int) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "synthetic.invalid")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=5)).not_valid_after(now + timedelta(days=days))
            .sign(key, hashes.SHA256()))
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


class InputTests(unittest.TestCase):
    def test_host_arguments_are_data(self):
        host = "example.invalid;echo"
        cmd, policy = check.build_command({"CG_HOST": host})
        self.assertEqual(cmd[-2:], ["--", host])
        self.assertEqual(policy, "critical")

    def test_rejects_ambiguous_or_missing_targets(self):
        for env in ({}, {"CG_HOST": "a", "CG_CONFIG_PATH": "x.toml"}):
            with self.assertRaises(ValueError):
                check.build_command(env)

    def test_rejects_invalid_policy(self):
        with self.assertRaises(ValueError):
            check.build_command({"CG_HOST": "a", "CG_FAIL_ON": "never"})

    def test_rejects_invalid_numeric_values(self):
        for env in ({"CG_TIMEOUT": "nan"}, {"CG_CRITICAL_DAYS": "40"}, {"CG_PORT": "0"}):
            with self.assertRaises(ValueError):
                check.build_command({"CG_HOST": "a", **env})

    def test_config_uses_end_of_options(self):
        cmd, _ = check.build_command({"CG_CONFIG_PATH": "--evil"})
        self.assertEqual(cmd[-2:], ["--", "--evil"])

    def test_custom_ca_is_literal(self):
        cmd, _ = check.build_command({"CG_HOST": "example.invalid", "CG_CA_FILE": "a ca.pem"})
        self.assertIn("a ca.pem", cmd)


class ReportTests(unittest.TestCase):
    def test_all_policies(self):
        for code in range(4):
            self.assertEqual(check.should_pass(check.Report(code), "critical"), code < 2)
            self.assertEqual(check.should_pass(check.Report(code), "warning"), code < 1)

    def test_invalid_payloads_fail_closed(self):
        for payload in ("not JSON", "{}", '{"schema_version":1,"exit_code":0,"results":[]}', '{"schema_version":1,"exit_code":0,"results":[{"status":"warning"}]}'):
            self.assertEqual(check.summarize(0, payload), check.Report(3))

    def test_no_metadata_in_outputs(self):
        raw = json.dumps({"schema_version": 1, "exit_code": 0, "results": [{"name": "secret\nstatus=error", "status": "ok", "remaining_days": 12.5}]})
        report = check.summarize(0, raw)
        values = check.output_values(report, "critical")
        self.assertEqual(values["minimum-days"], "12.5000")
        self.assertNotIn("secret", str(values))

    def test_report_files(self):
        with tempfile.TemporaryDirectory() as root:
            output, summary = Path(root) / "outputs", Path(root) / "summary"
            check.write_report(check.Report(1, 1, 15.5), "critical",
                               {"GITHUB_OUTPUT": str(output), "GITHUB_STEP_SUMMARY": str(summary)})
            self.assertIn("status=warning\n", output.read_text())
            self.assertIn("gate=pass\n", output.read_text())
            self.assertIn("**warning**", summary.read_text())


class IntegrationTests(unittest.TestCase):
    def test_valid_warning_critical_and_missing(self):
        with tempfile.TemporaryDirectory() as root:
            for days, expected in ((90, 0), (15, 1), (1, 2)):
                cert = Path(root) / f"fixture-{days}.pem"
                certificate(cert, days)
                cmd, _ = check.build_command({"CG_CERTIFICATE_FILE": str(cert)})
                result = check.scan(cmd)
                self.assertEqual(result.code, expected)
                self.assertEqual(result.count, 1)
            cmd, _ = check.build_command({"CG_CERTIFICATE_FILE": str(Path(root) / "absent.pem")})
            self.assertEqual(check.scan(cmd).code, 3)

    def test_batch(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            certificate(root / "good.pem", 90)
            certificate(root / "warn.pem", 15)
            config = root / "monitor.toml"
            config.write_text('warning_days=30\ncritical_days=7\n[[inventory]]\npath="good.pem"\n[[inventory]]\npath="warn.pem"\n')
            cmd, _ = check.build_command({"CG_CONFIG_PATH": str(config)})
            result = check.scan(cmd)
            self.assertEqual((result.code, result.count), (1, 2))


if __name__ == "__main__":
    unittest.main()
