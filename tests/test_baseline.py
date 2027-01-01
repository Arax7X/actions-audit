import contextlib
import io
import tempfile
import unittest
from pathlib import Path

import actions_audit


WORKFLOW = """on: push
permissions: {}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: someone/tool@v1
"""


def run(*args):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        code = actions_audit.main(list(args))
    return code, out.getvalue()


class BaselineTest(unittest.TestCase):
    def test_only_new_findings_are_reported(self):
        with tempfile.TemporaryDirectory() as folder:
            flow, saved = Path(folder) / "ci.yml", Path(folder) / "baseline.json"
            flow.write_text(WORKFLOW, encoding="utf-8")
            saved.write_text(run(str(flow), "--json")[1], encoding="utf-8")
            args = (str(flow), "--baseline", str(saved), "--fail-on", "medium")
            self.assertEqual(run(*args)[0], 0)
            flow.write_text(WORKFLOW.replace("steps:\n", "steps:\n      - uses: other/tool@v2\n"), encoding="utf-8")
            code, text = run(*args)
        self.assertEqual(code, 1)
        self.assertIn("other/tool", text)
        self.assertNotIn("someone/tool", text)

if __name__ == "__main__":
    unittest.main()
