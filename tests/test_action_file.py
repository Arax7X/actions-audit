import os
import subprocess
import unittest
from pathlib import Path

import yaml

import actions_audit


ROOT = Path(__file__).resolve().parents[1]


class ActionFileTest(unittest.TestCase):
    def test_the_action_passes_its_own_audit(self):
        self.assertEqual(actions_audit.audit(yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))), [])

    @unittest.skipIf(os.name == "nt", "needs bash")
    def test_the_baseline_is_passed_only_when_given(self):
        for value, expected in (("", "--github -- ."), ("my base.json", "--github --baseline=my base.json -- .")):
            script = 'set -- --github ${BASELINE:+"--baseline=$BASELINE"} -- .; echo "$*"'
            out = subprocess.run(["bash", "-c", script], env={**os.environ, "BASELINE": value},
                                 capture_output=True, text=True, check=True).stdout.strip()
            self.assertEqual(out, expected)
        self.assertIn('${BASELINE:+"--baseline=$BASELINE"}', (ROOT / "action.yml").read_text(encoding="utf-8"))

if __name__ == "__main__":
    unittest.main()
