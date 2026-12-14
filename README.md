# CoreLink workflow scan

[![Marketplace](https://img.shields.io/badge/Marketplace-CoreLink%20workflow%20scan-blue?logo=github)](https://github.com/marketplace/actions/corelink-workflow-scan)
[![Release](https://img.shields.io/github/v/release/Tech-Blend-Consulting/corelink-workflow-scan)](https://github.com/Tech-Blend-Consulting/corelink-workflow-scan/releases)
[![Stars](https://img.shields.io/github/stars/Tech-Blend-Consulting/corelink-workflow-scan?style=social)](https://github.com/Tech-Blend-Consulting/corelink-workflow-scan/stargazers)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Flags the GitHub Actions settings that turn a workflow into a way in: tokens
that can write everything, `pull_request_target` workflows that run a
stranger's code with your secrets, issue titles and branch names pasted into
shell scripts, and third-party actions pinned to a tag their owner can move.

Free, open source, no account, no network calls. It reads your workflow files
line by line, so it needs nothing installed beyond Python 3 and reports the
exact line.

## What it checks

| Issue | Severity | Why it matters |
| --- | --- | --- |
| `pull_request_target` checks out the pull request's code | critical | That event runs with your secrets and a write token. Checking out and running the PR's code hands both to anyone who opens a PR. |
| Script injection | high | `${{ github.event.issue.title }}`, PR titles and bodies, comment bodies, commit messages and branch names (`github.head_ref`) are text anyone can set. Expanded straight into `run:`, they become shell commands. |
| `permissions: write-all` | high | Every scope of the job's token can write, so one compromised step can push code, publish packages or edit releases. |
| No `permissions` block | medium | The token gets the repository's default, which can be read and write. |
| Broad writes at the workflow level | medium | Three or more write scopes granted to every job instead of the one that needs them. |
| Third-party action not pinned to a commit SHA | medium | A tag like `@v45` can be moved to new code by its owner, or by whoever compromises the owner. Actions from `actions/` and `github/` are not flagged. |

## Use it in GitHub Actions

```yaml
# .github/workflows/workflow-scan.yml
name: workflow scan
on:
  pull_request:
    paths: ['.github/workflows/**']
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Tech-Blend-Consulting/corelink-workflow-scan@v1.0.0
```

| Input | Default | What it does |
| --- | --- | --- |
| `fail-on` | `high` | Lowest severity that fails the check: `critical`, `high`, `medium` or `none`. |
| `sarif-file` | | Also write SARIF, to upload with `github/codeql-action/upload-sarif`. |

Outputs: `files`, `findings` and `failing`.

Yes, this README pins the action to a tag. Following its own advice, pin it to
the commit SHA of the release instead.

## Use it as a pre-commit hook

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/Tech-Blend-Consulting/corelink-workflow-scan
    rev: v1.0.0
    hooks:
      - id: corelink-workflow-scan
```

Or run it from any repository: `python3 workflow_scan.py`.

## Fixes

```yaml
# Least privilege: read by default, grant writes per job.
permissions:
  contents: read

# Untrusted text goes through env, never straight into the script.
- env:
    TITLE: ${{ github.event.issue.title }}
  run: echo "$TITLE"

# Pin third-party actions to a full SHA, keep the version in a comment.
- uses: some-org/some-action@0123456789abcdef0123456789abcdef01234567 # v2.1.0
```

To accept a line on purpose, add a `# corelink-scan:allow` comment to it.

## More free checks

- [CoreLink secret scan](https://github.com/marketplace/actions/corelink-secret-scan): leaked keys in any file a pull request changes.
- [CoreLink MCP scan](https://github.com/marketplace/actions/corelink-mcp-scan): keys hardcoded in AI agent MCP configs.
- [CoreLink crypto scan](https://github.com/marketplace/actions/corelink-crypto-scan): weak crypto, plus a post-quantum inventory of RSA and ECC and a CBOM.

## Beyond one workflow

Every workflow token and CI secret is a non-human identity.
[CoreLink Identity](https://usecorelink.com/?utm_source=github&utm_medium=workflow-scan-readme)
inventories the service accounts, tokens and CI credentials across your
organization and replaces long-lived CI secrets with short-lived OIDC
credentials.
[Start a free trial](https://usecorelink.com/create-account?trial=1&utm_source=github&utm_medium=workflow-scan-readme).

## Useful?

If this caught something for you, star the repository so other teams can find it, and [open an issue](https://github.com/Tech-Blend-Consulting/corelink-workflow-scan/issues) with anything it missed or flagged wrongly. Using it in a public repository? Add the badge to your README:

```markdown
[![Scanned by CoreLink workflow scan](https://img.shields.io/badge/scanned%20by-CoreLink%20workflow%20scan-blue)](https://github.com/marketplace/actions/corelink-workflow-scan)
```

## License

MIT.
