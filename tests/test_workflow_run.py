import unittest

import yaml

import actions_audit


SHA = "a" * 40


def problems(step):
    text = f"on: workflow_run\npermissions: {{}}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - {step}\n"
    return [m for _, _, m in actions_audit.audit(yaml.safe_load(text))]


class WorkflowRunTest(unittest.TestCase):
    def test_checking_out_the_triggering_code_is_found(self):
        step = f'uses: actions/checkout@{SHA}\n        with: {{ref: "${{{{ github.event.workflow_run.head_sha }}}}"}}'
        self.assertTrue(any("workflow_run checks out" in m for m in problems(step)))

    def test_the_branch_name_in_a_script_is_found(self):
        self.assertTrue(problems('run: echo "${{ github.event.workflow_run.head_branch }}"'))

if __name__ == "__main__":
    unittest.main()
