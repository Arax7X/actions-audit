import contextlib
import io
import tempfile
import unittest
from pathlib import Path

import actions_audit


class DeepFileTest(unittest.TestCase):
    def test_one_unreadable_file_does_not_hide_the_others(self):
        with tempfile.TemporaryDirectory() as folder:
            deep, fine = Path(folder) / "deep.yml", Path(folder) / "fine.yml"
            deep.write_text("a: " + "[" * 3000 + "]" * 3000, encoding="utf-8")
            fine.write_text("on: push\npermissions: write-all\njobs: {}\n", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(actions_audit.main([str(deep), str(fine)]), 2)
        self.assertIn("write to everything", out.getvalue())
        self.assertIn("deep.yml", err.getvalue())

if __name__ == "__main__":
    unittest.main()
