from pathlib import Path
import tempfile
import unittest

from zerotrust_guard.secret_shield import audit_env_permissions, scan_for_secrets
from zerotrust_guard.telemetry_quarantine import evaluate_telemetry_batch


class GuardTests(unittest.TestCase):
    def test_quarantine_isolates_thermal_and_robotics_anomalies(self) -> None:
        batch = [
            {"rack": "r1", "gpu_temp_c": 62.5, "coolant_flow_lpm": 8.4, "robot_velocity_mps": 1.2},
            {"rack": "r2", "gpu_temp_c": 104.2, "coolant_flow_lpm": 0.4, "robot_velocity_mps": 1.0},
            {"rack": "r3", "gpu_temp_c": 58.0, "coolant_flow_lpm": 9.1, "robot_velocity_mps": 9.8},
            {"rack": "r4", "gpu_temp_c": 64.0, "coolant_flow_lpm": 8.8, "robot_velocity_mps": 0.9},
        ]
        res = evaluate_telemetry_batch(batch)
        self.assertEqual(len(res.accepted), 2)
        self.assertEqual(len(res.quarantined), 2)
        self.assertTrue(res.circuit_breaker_tripped)

    def test_secret_scanner_detects_token_and_passes_clean_code(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "clean.py").write_text("print('hello zero trust')\n", encoding="utf-8")
            self.assertEqual(scan_for_secrets(p), [])
            fake_tok = "ghp_" + "A1B2C3D4E5F6G7H8I9J0K1L2"
            (p / "bad.py").write_text(f"TOKEN = '{fake_tok}'\n", encoding="utf-8")
            self.assertEqual(len(scan_for_secrets(p)), 1)

    def test_env_lock_enforces_600(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            envp = Path(td) / ".env"
            envp.write_text("PORT=8080\n", encoding="utf-8")
            envp.chmod(0o644)
            res = audit_env_permissions(Path(td), fix=True)
            self.assertEqual(len(res), 1)
            self.assertTrue(res[0]["strict_600"])
            self.assertTrue(res[0]["fixed"])


if __name__ == "__main__":
    unittest.main()
