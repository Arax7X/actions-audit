import tempfile
import unittest
from pathlib import Path

import yaml

import actions_audit


ACTION = """
name: hello
runs:
  using: composite
  steps:
    - shell: bash
      run: echo "${{ inputs.title }}"
    - shell: bash
      env: {T: "${{ inputs.title }}"}
      run: echo "$T"
"""


class CompositeTest(unittest.TestCase):
    def test_an_input_pasted_into_a_script_is_found(self):
        found = actions_audit.audit(yaml.safe_load(ACTION))
        self.assertEqual([(s, p) for s, p, _ in found], [("medium", "runs.steps[1]")])

    def test_local_actions_are_picked_up(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name in (".github/workflows/ci.yml", ".github/actions/setup/action.yml", "action.yml"):
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_text("{}", encoding="utf-8")
            names = sorted(p.relative_to(root).as_posix() for p in actions_audit.files_in([folder]))
        self.assertEqual(names, [".github/actions/setup/action.yml", ".github/workflows/ci.yml", "action.yml"])

if __name__ == "__main__":
    unittest.main()
