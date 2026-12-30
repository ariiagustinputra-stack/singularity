"""Negative controls for the local gate, independent of Cargo and the database."""
import json
import unittest
from unittest.mock import patch
import verify_service as gate


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.names = sorted(gate.official())
        self.meta = json.dumps({"packages": [{"name": "singularity", "targets": [
            {"name": "memory_service", "kind": ["test"], "test": True,
             "src_path": str(gate.ROOT / "tests/integration/memory_service.rs")}
        ]}]})

    def run_gate(self, listed, ran, suffix=""):
        listing = "".join(f"{n}: test\n" for n in listed) + f"{len(listed)} tests, 0 benchmarks"
        log = f"running {len(ran)} tests\n" + "".join(f"test {n} ... ok\n" for n in ran)
        log += (f"test result: ok. {len(ran)} passed; 0 failed; 0 ignored; "
                f"0 measured; 0 filtered out; finished in 0.01s{suffix}")
        with patch.object(gate, "cargo", side_effect=[self.meta, listing, log]), patch("builtins.print"):
            return gate.verify()

    def test_manifest_is_independent(self):
        self.assertEqual(self.run_gate(self.names, self.names[::-1]), 0)
        wrong = self.names[:-1] + ["replacement"]
        self.assertEqual(self.run_gate(wrong, wrong), 2)
        with self.assertRaises(ValueError):
            self.run_gate(self.names, wrong)

    def test_refuses_duplicate_or_ambiguous_results(self):
        duplicate = self.names + self.names[:1]
        with self.assertRaises(ValueError):
            self.run_gate(duplicate, duplicate)
        with self.assertRaises(ValueError):
            self.run_gate(self.names, self.names, "\nextra output")

    def test_incomplete_results(self):
        summary = "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s"
        rows = "running 2 tests\ntest a ... ok\ntest b ... ok\n"
        for log in [rows, rows + summary.replace("0 filtered", "1 filtered"),
                    rows.replace("ok", "ignored") + summary,
                    rows.replace("ok", "FAILED") + summary]:
            with self.subTest(log=log), self.assertRaises(ValueError):
                gate.parse(log, False)

    def test_missing_target_and_pipeline_error(self):
        with self.assertRaises(ValueError):
            gate.target({"packages": []})
        with patch("subprocess.run") as proc:
            proc.return_value.returncode = 101
            with self.assertRaisesRegex(ValueError, "exit 101"):
                gate.cargo("test")


if __name__ == "__main__":
    unittest.main()
