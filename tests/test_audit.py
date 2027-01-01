import unittest

import yaml

import actions_audit

SHA = "a" * 40


def problems(text):
    return [m for _, _, m in actions_audit.audit(yaml.safe_load(text))]


def job(step, on="push"):
    return f"on: {on}\npermissions: {{}}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - {step}\n"


class AuditTest(unittest.TestCase):
    def test_script_injection(self):
        found = problems(job('run: echo "${{ github.event.issue.title }}"'))
        self.assertTrue(any("github.event.issue.title" in m for m in found))

    def test_env_is_safe(self):
        self.assertEqual(problems(job('env: {T: "${{ github.event.issue.title }}"}\n        run: echo "$T"')), [])

    def test_pull_request_target_checkout(self):
        step = f'uses: actions/checkout@{SHA}\n        with: {{ref: "${{{{ github.event.pull_request.head.sha }}}}"}}'
        self.assertTrue(any("secrets" in m for m in problems(job(step, "pull_request_target"))))
        self.assertEqual(problems(job(step, "pull_request")), [])

    def test_pinning(self):
        self.assertEqual(problems(job(f"uses: someone/tool@{SHA}")), [])
        self.assertTrue(problems(job("uses: someone/tool@v1")))

    def test_piped_download(self):
        self.assertTrue(problems(job("run: curl -s https://x.example/i.sh | bash")))

    def test_annotation_escapes(self):
        text = actions_audit.annotation({"severity": "high", "file": "a,b.yml", "place": "p", "problem": "x\ny"})
        self.assertEqual(text, "::error file=a%2Cb.yml::p: x%0Ay")


class OddTriggerTest(unittest.TestCase):
    def test_a_trigger_that_is_not_a_name_does_not_crash(self):
        for odd in (True, 7, [{"push": None}]):
            self.assertIsInstance(actions_audit.audit({"on": odd, "jobs": {}}), list)


if __name__ == "__main__":
    unittest.main()
