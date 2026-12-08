"""Tests for PipelineGuard. Run: python -m unittest -v"""

import pathlib
import unittest

import pipelineguard as pg

EXAMPLES = pathlib.Path(__file__).parent / "examples"

BASE = """name: CI
on:
  push:
    branches: [main]
permissions:
  contents: read
concurrency:
  group: ci
  cancel-in-progress: true
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@1111111111111111111111111111111111111111
        with:
          persist-credentials: false
      - run: python -m pytest -q
"""


def ids(report):
    return [f["id"] for f in report["findings"]]


class TestSamples(unittest.TestCase):
    def test_hardened_sample_scores_100(self):
        report = pg.audit((EXAMPLES / "hardened.yml").read_text())
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["findings"], [])

    def test_risky_sample_scores_far_below_hardened(self):
        risky = pg.audit((EXAMPLES / "risky.yml").read_text())
        hardened = pg.audit((EXAMPLES / "hardened.yml").read_text())
        self.assertLess(risky["score"], hardened["score"])
        self.assertEqual(risky["grade"], "F")
        for expected in ("prt-checkout-head", "secret-echo",
                         "missing-permissions", "unpinned-action",
                         "curl-pipe-shell", "deploy-without-tests",
                         "missing-timeout", "missing-concurrency"):
            self.assertIn(expected, ids(risky))


class TestParsing(unittest.TestCase):
    def test_on_boolean_key_quirk(self):
        # YAML 1.1 loaders parse the trigger key `on` as boolean True.
        report = pg.audit(BASE)
        self.assertEqual(report["triggers"], ["push"])
        self.assertEqual(report["score"], 100)

    def test_quoted_on_key(self):
        report = pg.audit(BASE.replace("on:", "'on':", 1))
        self.assertEqual(report["triggers"], ["push"])

    def test_invalid_yaml_raises(self):
        with self.assertRaises(pg.WorkflowError):
            pg.audit("jobs: [unclosed\n  - : :")

    def test_non_workflow_raises(self):
        with self.assertRaises(pg.WorkflowError):
            pg.audit("just: a mapping\nwith: no workflow keys\n")

    def test_empty_input_raises(self):
        with self.assertRaises(pg.WorkflowError):
            pg.audit("")


class TestChecks(unittest.TestCase):
    def test_missing_permissions(self):
        report = pg.audit(BASE.replace("permissions:\n  contents: read\n", ""))
        self.assertIn("missing-permissions", ids(report))

    def test_write_all_is_critical(self):
        report = pg.audit(BASE.replace("permissions:\n  contents: read",
                                       "permissions: write-all"))
        finding = next(f for f in report["findings"]
                       if f["id"] == "write-all-permissions")
        self.assertEqual(finding["severity"], "critical")

    def test_unpinned_and_pinned_actions(self):
        unpinned = pg.audit(BASE.replace(
            "actions/checkout@1111111111111111111111111111111111111111",
            "actions/checkout@v4"))
        self.assertIn("unpinned-action", ids(unpinned))
        self.assertNotIn("unpinned-action", ids(pg.audit(BASE)))

    def test_local_action_not_flagged(self):
        report = pg.audit(BASE.replace(
            "actions/checkout@1111111111111111111111111111111111111111",
            "./.github/actions/my-action"))
        self.assertNotIn("unpinned-action", ids(report))

    def test_checkout_persist_credentials(self):
        report = pg.audit(BASE.replace("          persist-credentials: false\n", ""))
        self.assertIn("checkout-persist-credentials", ids(report))

    def test_missing_timeout_and_concurrency(self):
        report = pg.audit(BASE.replace("    timeout-minutes: 10\n", "")
                          .replace("concurrency:\n  group: ci\n"
                                   "  cancel-in-progress: true\n", ""))
        self.assertIn("missing-timeout", ids(report))
        self.assertIn("missing-concurrency", ids(report))

    def test_secret_echo_vs_secret_in_run(self):
        echo = pg.audit(BASE.replace(
            "python -m pytest -q", "echo ${{ secrets.TOKEN }}"))
        self.assertIn("secret-echo", ids(echo))
        plain = pg.audit(BASE.replace(
            "python -m pytest -q", "deploy --token ${{ secrets.TOKEN }}"))
        self.assertIn("secret-in-run", ids(plain))
        self.assertNotIn("secret-echo", ids(plain))

    def test_script_injection(self):
        report = pg.audit(BASE.replace(
            "python -m pytest -q",
            'echo "${{ github.event.issue.title }}"'))
        self.assertIn("script-injection", ids(report))

    def test_curl_pipe_shell(self):
        report = pg.audit(BASE.replace(
            "python -m pytest -q", "curl -fsSL https://x.example/i.sh | sh"))
        self.assertIn("curl-pipe-shell", ids(report))

    def test_pull_request_target_without_head_checkout(self):
        text = BASE.replace("  push:\n    branches: [main]",
                            "  pull_request_target:")
        report = pg.audit(text)
        self.assertIn("prt-trigger", ids(report))
        self.assertNotIn("prt-checkout-head", ids(report))

    def test_deploy_without_tests_or_environment(self):
        text = BASE.replace("python -m pytest -q", "./deploy.sh --prod")
        report = pg.audit(text)
        self.assertIn("deploy-without-tests", ids(report))
        self.assertIn("deploy-no-environment", ids(report))

    def test_self_hosted_runner_on_pr(self):
        text = (BASE.replace("  push:\n    branches: [main]",
                             "  pull_request:")
                    .replace("runs-on: ubuntu-latest",
                             "runs-on: [self-hosted, linux]"))
        self.assertIn("self-hosted-pr", ids(pg.audit(text)))

    def test_setup_without_cache(self):
        text = BASE.replace(
            "      - run: python -m pytest -q",
            "      - uses: actions/setup-python@"
            "2222222222222222222222222222222222222222\n"
            "      - run: python -m pytest -q")
        self.assertIn("no-cache", ids(pg.audit(text)))

    def test_changed_input_changes_output(self):
        good = pg.audit(BASE)
        worse = pg.audit(BASE.replace("permissions:\n  contents: read",
                                      "permissions: write-all"))
        self.assertLess(worse["score"], good["score"])
        self.assertNotEqual(ids(good), ids(worse))


class TestRealWorldShapes(unittest.TestCase):
    def test_matrix_job(self):
        text = BASE.replace(
            "    runs-on: ubuntu-latest",
            "    runs-on: ${{ matrix.os }}\n"
            "    strategy:\n"
            "      fail-fast: false\n"
            "      matrix:\n"
            "        os: [ubuntu-latest, windows-latest]\n"
            "        python: ['3.11', '3.12']")
        report = pg.audit(text)
        self.assertEqual(report["jobs"], ["test"])

    def test_reusable_workflow_unpinned(self):
        text = """name: Call
on: [push]
permissions:
  contents: read
concurrency: ci
jobs:
  call:
    uses: octo-org/octo-repo/.github/workflows/reusable.yml@v1
    secrets: inherit
"""
        self.assertIn("unpinned-reusable-workflow", ids(pg.audit(text)))

    def test_composite_action(self):
        text = """name: My Action
description: Does things
runs:
  using: composite
  steps:
    - uses: actions/checkout@v4
    - shell: bash
      run: echo hello
"""
        report = pg.audit(text)
        self.assertIn("unpinned-action", ids(report))

    def test_multiline_run_block_and_env_secret_ok(self):
        text = BASE.replace(
            "      - run: python -m pytest -q",
            "      - name: Test\n"
            "        env:\n"
            "          TOKEN: ${{ secrets.TOKEN }}\n"
            "        run: |\n"
            "          python -m pip install -r requirements.txt\n"
            "          python -m pytest -q")
        report = pg.audit(text)
        self.assertNotIn("secret-in-run", ids(report))
        self.assertNotIn("secret-echo", ids(report))
        self.assertEqual(report["score"], 100)


class TestHarden(unittest.TestCase):
    def test_harden_adds_guardrails_and_todos(self):
        hardened = pg.harden((EXAMPLES / "risky.yml").read_text())
        self.assertIn("contents: read", hardened)
        self.assertIn("concurrency:", hardened)
        self.assertIn("timeout-minutes: 15", hardened)
        self.assertIn("persist-credentials: false", hardened)
        self.assertIn("TODO_PIN_FULL_40_CHAR_SHA", hardened)

    def test_hardened_output_reaudits_better(self):
        risky = (EXAMPLES / "risky.yml").read_text()
        before = pg.audit(risky)["score"]
        after = pg.audit(pg.harden(risky))["score"]
        self.assertGreater(after, before)


class TestCli(unittest.TestCase):
    def test_cli_json_and_fail_under(self):
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = pg.main(["audit", str(EXAMPLES / "hardened.yml"), "--json"])
        self.assertEqual(code, 0)
        self.assertIn('"score": 100', buf.getvalue())
        with redirect_stdout(io.StringIO()):
            code = pg.main(["audit", str(EXAMPLES / "risky.yml"),
                            "--fail-under", "75"])
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
