"""Tests for workflow_scan.py. Run: python3 -m unittest discover -s tests"""

import os
import subprocess
import sys
import tempfile
import textwrap
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import workflow_scan  # noqa: E402

PIN = "a" * 40


def scan(yaml):
    return workflow_scan.scan_workflow(".github/workflows/ci.yml", textwrap.dedent(yaml).lstrip())


def rules(yaml):
    return sorted((f.rule, f.line) for f in scan(yaml))


class PermissionTests(unittest.TestCase):
    def test_clean_workflow(self):
        self.assertEqual([], rules(f"""
            name: ci
            on: [pull_request]
            permissions:
              contents: read
            jobs:
              test:
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/checkout@v4
                  - uses: some-org/setup-thing@{PIN} # v2.1.0
                  - run: make test
            """))

    def test_write_all_workflow_and_job(self):
        self.assertEqual([("write-all-permissions", 2), ("write-all-permissions", 6)], rules("""
            on: push
            permissions: write-all
            jobs:
              build:
                runs-on: ubuntu-latest
                permissions: write-all
                steps:
                  - run: echo hi
            """))

    def test_missing_permissions_names_the_jobs(self):
        found = scan("""
            on: push
            jobs:
              build:
                runs-on: ubuntu-latest
                steps:
                  - run: echo hi
              deploy:
                runs-on: ubuntu-latest
                permissions:
                  contents: read
                steps:
                  - run: echo hi
            """)
        self.assertEqual(["missing-permissions"], [f.rule for f in found])
        self.assertIn("build", found[0].message)
        self.assertNotIn("deploy", found[0].message)

    def test_every_job_has_permissions_is_fine(self):
        self.assertEqual([], rules("""
            on: push
            jobs:
              build:
                runs-on: ubuntu-latest
                permissions: { contents: read }
                steps:
                  - run: echo hi
            """))

    def test_reusable_workflow_call_does_not_need_its_own_block(self):
        self.assertEqual([], rules("""
            on: push
            jobs:
              call:
                uses: ./.github/workflows/build.yml
            """))

    def test_broad_writes_at_workflow_level(self):
        self.assertEqual([("broad-write-permissions", 2)], rules("""
            on: push
            permissions:
              contents: write
              packages: write
              id-token: write
            jobs:
              a:
                runs-on: ubuntu-latest
                steps:
                  - run: echo
            """))


class PullRequestTargetTests(unittest.TestCase):
    def test_checkout_of_pr_head_is_critical(self):
        found = scan("""
            on:
              pull_request_target:
                types: [opened, synchronize]
            permissions:
              contents: read
            jobs:
              test:
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/checkout@v4
                    with:
                      ref: ${{ github.event.pull_request.head.sha }}
                  - run: npm test
            """)
        self.assertEqual([("pull-request-target-checkout", "critical", 12)], [(f.rule, f.severity, f.line) for f in found])

    def test_plain_checkout_under_pull_request_target_is_fine(self):
        self.assertEqual([], rules("""
            on: pull_request_target
            permissions:
              pull-requests: write
            jobs:
              label:
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/checkout@v4
                  - run: echo labeling
            """))

    def test_same_checkout_under_pull_request_is_fine(self):
        self.assertEqual([], rules("""
            on: pull_request
            permissions:
              contents: read
            jobs:
              t:
                runs-on: ubuntu-latest
                steps:
                  - name: Checkout
                    uses: actions/checkout@v4
                    with:
                      ref: ${{ github.event.pull_request.head.sha }}
            """))


class StepTests(unittest.TestCase):
    def test_script_injection_inline_and_block(self):
        self.assertEqual([("script-injection", 8), ("script-injection", 10)], rules("""
            on: issues
            permissions:
              issues: write
            jobs:
              triage:
                runs-on: ubuntu-latest
                steps:
                  - run: echo "${{ github.event.issue.title }}"
                  - run: |
                      echo "Branch: ${{ github.head_ref }}"
                      echo "Safe: ${{ github.event.issue.number }}"
            """))

    def test_env_indirection_is_fine(self):
        self.assertEqual([], rules("""
            on: issues
            permissions:
              issues: read
            jobs:
              triage:
                runs-on: ubuntu-latest
                steps:
                  - env:
                      TITLE: ${{ github.event.issue.title }}
                    run: echo "$TITLE"
            """))

    def test_unpinned_third_party_but_not_first_party_or_local(self):
        self.assertEqual([("unpinned-action", 9), ("unpinned-action", 10)], rules(f"""
            on: push
            permissions:
              contents: read
            jobs:
              b:
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/checkout@v4
                  - uses: tj-actions/changed-files@v45
                  - uses: "some-org/deploy@main"
                  - uses: other-org/tool@{PIN}
                  - uses: ./local-action
                  - uses: docker://alpine:3.20
                  - uses: github/codeql-action/init@v3
            """))

    def test_comments_and_allow_marker(self):
        self.assertEqual([], rules("""
            on: push
            # permissions: write-all
            permissions:
              contents: read
            jobs:
              b:
                runs-on: ubuntu-latest
                steps:
                  - uses: some-org/thing@v1 # corelink-scan:allow
            """))

    def test_quoted_on_key(self):
        found = scan("""
            "on":
              - push
              - pull_request_target
            permissions:
              contents: read
            jobs:
              t:
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/checkout@v4
                    with:
                      ref: refs/pull/${{ github.event.number }}/merge
            """)
        self.assertEqual(["pull-request-target-checkout"], [f.rule for f in found])


class EndToEndTests(unittest.TestCase):
    def test_github_mode(self):
        with tempfile.TemporaryDirectory() as repo:
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            os.makedirs(os.path.join(repo, ".github", "workflows"))
            with open(os.path.join(repo, ".github", "workflows", "ci.yml"), "w") as f:
                f.write("on: push\npermissions: write-all\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n")
            summary = os.path.join(repo, "..wf-summary.md")
            output = os.path.join(repo, "..wf-output")
            res = subprocess.run([sys.executable, os.path.join(ROOT, "workflow_scan.py"), "--github"], cwd=repo,
                                 capture_output=True, text=True,
                                 env={**os.environ, "GITHUB_STEP_SUMMARY": summary, "GITHUB_OUTPUT": output})
            self.assertEqual(1, res.returncode, res.stderr)
            self.assertIn("::error file=.github/workflows/ci.yml,line=2", res.stdout)
            with open(output) as f:
                self.assertIn("files=1\nfindings=1\nfailing=1", f.read())
            with open(summary) as f:
                self.assertIn("usecorelink.com", f.read())


if __name__ == "__main__":
    unittest.main()
