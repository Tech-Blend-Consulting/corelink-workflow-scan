#!/usr/bin/env python3
"""CoreLink workflow scan: finds risky GitHub Actions workflow settings.

Checks every file in .github/workflows for:
  - write-all permissions, at the workflow or job level
  - no permissions block at all (the token gets the repository default)
  - pull_request_target workflows that check out the pull request's code
  - script injection: untrusted event text (issue titles, PR bodies, branch
    names) expanded straight into a run: step
  - third-party actions pinned to a tag or branch instead of a commit SHA

Runs as a GitHub Action (action.yml), a pre-commit hook or by hand:
  python3 workflow_scan.py [FILE ...]

Standard library only. It reads workflow files line by line, so it needs no
YAML library and reports exact line numbers.
"""

import argparse
import glob
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass

SEVERITIES = {"medium": 1, "high": 2, "critical": 3}
TRIAL_URL = ("https://usecorelink.com/create-account?trial=1"
             "&utm_source=github&utm_medium=workflow-scan-action")
ALLOW_MARKER = "corelink-scan:allow"
FIRST_PARTY_OWNERS = {"actions", "github"}
SHA = re.compile(r"^[0-9a-f]{40}$")
UNTRUSTED = re.compile(
    r"\$\{\{\s*(github\.head_ref|github\.event\.(issue\.(title|body)|pull_request\.(title|body|head\.ref|head\.label)|"
    r"comment\.body|review\.body|review_comment\.body|discussion\.(title|body)|pages\.[^}]*\.page_name|"
    r"commits\.[^}]*\.(message|author\.(email|name))|head_commit\.(message|author\.(email|name))|"
    r"workflow_run\.head_branch|workflow_run\.head_commit\.message))\b[^}]*\}\}")
PR_HEAD_REF = re.compile(r"github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref|refs/pull/")


@dataclass
class Finding:
    path: str
    line: int
    rule: str
    severity: str
    message: str


def strip_comment(line):
    """Drop a trailing # comment that is outside quotes."""
    quote = None
    for i, c in enumerate(line):
        if quote:
            if c == quote:
                quote = None
        elif c in "'\"":
            quote = c
        elif c == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i].rstrip()
    return line.rstrip()


def indent_of(line):
    return len(line) - len(line.lstrip(" "))


def key_value(text):
    """'key: value' -> (key, value) for a mapping line, else None. Handles '- key: value'."""
    t = text.strip()
    if t.startswith("- "):
        t = t[2:].lstrip()
    m = re.match(r"""^(["']?)([A-Za-z0-9_.\-]+)\1\s*:(\s+(.*)|$)""", t)
    if not m:
        return None
    return m.group(2), (m.group(4) or "").strip()


def block(lines, start):
    """Indices of the lines nested under lines[start] (more indented), skipping blanks."""
    base = indent_of(lines[start])
    out = []
    for j in range(start + 1, len(lines)):
        if not lines[j].strip():
            continue
        if indent_of(lines[j]) <= base:
            break
        out.append(j)
    return out


def triggers(lines, top):
    """Event names the workflow runs on."""
    if "on" not in top and "true" not in top:  # YAML 1.1 reads a bare on: as true
        return set()
    i = top.get("on", top.get("true"))
    _, value = key_value(lines[i])
    names = set()
    if value:
        names.update(re.findall(r"[a-z_]+", value))
    for j in block(lines, i):
        kv = key_value(lines[j])
        t = lines[j].strip()
        if kv and indent_of(lines[j]) == indent_of(lines[block(lines, i)[0]]):
            names.add(kv[0])
        elif t.startswith("- ") and not kv:
            names.add(t[2:].strip())
    return names


def permissions_value(lines, i):
    """'write-all', 'read-all', '{}' or a dict of scope -> level for a permissions: line."""
    _, value = key_value(lines[i])
    if value:
        if value.startswith("{"):
            return dict(re.findall(r"([\w-]+)\s*:\s*([\w-]+)", value)) or {}
        return value.strip("'\"")
    scopes = {}
    for j in block(lines, i):
        kv = key_value(lines[j])
        if kv:
            scopes[kv[0]] = kv[1].strip("'\"")
    return scopes


def scan_workflow(path, text):
    raw = text.splitlines()
    lines = [strip_comment(l.replace("\t", "  ")) for l in raw]
    findings = []

    def add(i, rule, sev, msg):
        if ALLOW_MARKER not in raw[i]:
            findings.append(Finding(path, i + 1, rule, sev, msg))

    top = {}
    for i, l in enumerate(lines):
        if l and indent_of(l) == 0:
            kv = key_value(l)
            if kv:
                top.setdefault(kv[0], i)

    events = triggers(lines, top)

    # Jobs and their permissions blocks.
    jobs = {}
    if "jobs" in top:
        body = block(lines, top["jobs"])
        if body:
            job_indent = indent_of(lines[body[0]])
            for j in body:
                if indent_of(lines[j]) == job_indent and key_value(lines[j]):
                    jobs[key_value(lines[j])[0]] = j

    def check_perms(i, scope):
        val = permissions_value(lines, i)
        if val == "write-all":
            add(i, "write-all-permissions", "high",
                f"{scope} grants write-all: every token scope can write. List only the scopes the job needs, "
                "for example permissions: contents: read.")
        elif isinstance(val, dict):
            writes = sorted(k for k, v in val.items() if v == "write")
            if scope == "The workflow" and len(writes) >= 3:
                add(i, "broad-write-permissions", "medium",
                    f"The workflow grants write on {', '.join(writes)} to every job. Grant writes per job instead.")

    job_has_perms = {}
    for name, j in jobs.items():
        job_has_perms[name] = False
        child = block(lines, j)
        if not child:
            continue
        child_indent = indent_of(lines[child[0]])
        for k in child:
            kv = key_value(lines[k])
            if kv and indent_of(lines[k]) == child_indent and kv[0] == "permissions":
                job_has_perms[name] = True
                check_perms(k, f"Job '{name}'")
            if kv and indent_of(lines[k]) == child_indent and kv[0] == "uses" and "/" in kv[1]:
                job_has_perms[name] = True  # reusable workflow call: permissions come from the caller

    if "permissions" in top:
        check_perms(top["permissions"], "The workflow")
    elif jobs and not all(job_has_perms.values()):
        missing = [n for n, ok in job_has_perms.items() if not ok]
        add(top.get("jobs", 0), "missing-permissions", "medium",
            f"No permissions block, so job(s) {', '.join(missing[:5])} get the repository's default token, which "
            "can be read and write. Add permissions: contents: read at the top and grant more per job.")

    # Steps: uses: pins, checkouts under pull_request_target, run: injection.
    for i, l in enumerate(lines):
        kv = key_value(l)
        if not kv:
            continue
        key, value = kv
        if key == "uses":
            ref = value.strip("'\"")
            if ref.startswith(("./", "docker://")) or "@" not in ref:
                continue
            action, _, version = ref.partition("@")
            owner = action.split("/")[0].lower()
            if owner not in FIRST_PARTY_OWNERS and not SHA.match(version):
                add(i, "unpinned-action", "medium",
                    f"{action}@{version} is a third-party action pinned to a tag or branch, which its owner can move. "
                    "Pin it to a full commit SHA, with the version in a comment.")
            if "pull_request_target" in events and action.lower() == "actions/checkout":
                step_indent = indent_of(l) if l.strip().startswith("- ") else indent_of(l) - 2
                for k in range(i + 1, len(lines)):
                    if not lines[k].strip():
                        continue
                    if indent_of(lines[k]) <= step_indent:
                        break
                    if PR_HEAD_REF.search(lines[k]):
                        add(k, "pull-request-target-checkout", "critical",
                            "pull_request_target runs with this repository's secrets and a write token, and this step "
                            "checks out the pull request's code. Anyone who opens a PR can run code with those "
                            "secrets. Use pull_request instead, or never build or run the checked-out code.")
                        break
        elif key == "run":
            run_lines = [i] + (block(lines, i) if value in ("|", ">", "|-", ">-", "|+", ">+") else [])
            for k in run_lines:
                for m in UNTRUSTED.finditer(raw[k]):
                    add(k, "script-injection", "high",
                        f"{m.group(0)} is text anyone can set, expanded straight into a shell script. Pass it "
                        "through env: and use \"$VAR\" in the script instead.")
    return findings


def workflow_files():
    try:
        root = subprocess.run(["git", "rev-parse", "--show-toplevel"], check=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout.decode().strip()
        os.chdir(root)
    except (OSError, subprocess.CalledProcessError):
        pass
    return sorted(glob.glob(".github/workflows/*.yml") + glob.glob(".github/workflows/*.yaml"))


def esc_data(s):
    return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def esc_prop(s):
    return esc_data(s).replace(":", "%3A").replace(",", "%2C")


RULE_TITLES = {
    "write-all-permissions": "Token can write everything",
    "broad-write-permissions": "Broad write permissions",
    "missing-permissions": "Token permissions not set",
    "pull-request-target-checkout": "pull_request_target runs PR code with secrets",
    "script-injection": "Script injection",
    "unpinned-action": "Third-party action not pinned",
}


def summary_markdown(findings, files):
    lines = ["## CoreLink workflow scan", ""]
    if not files:
        lines += ["No workflow files found in .github/workflows.", ""]
    elif not findings:
        lines += [f"Checked {len(files)} workflow file(s). Nothing risky found.", ""]
    else:
        lines += [f"Found {len(findings)} issue(s) in {len(files)} workflow file(s).", "",
                  "| Severity | Issue | Location | Fix |", "| --- | --- | --- | --- |"]
        for f in sorted(findings, key=lambda f: (-SEVERITIES[f.severity], f.path, f.line))[:200]:
            msg = f.message.replace("|", "\\|")
            lines.append(f"| {f.severity} | {RULE_TITLES[f.rule]} | `{f.path}:{f.line}` | {msg} |")
        lines.append("")
    lines += ["---", "",
              "Every workflow token and CI secret is a non-human identity. CoreLink Identity inventories the "
              "service accounts, tokens and CI credentials across your organization and replaces long-lived CI "
              f"secrets with short-lived OIDC credentials. [Start a free trial]({TRIAL_URL}).", ""]
    return "\n".join(lines)


def write_sarif(path, findings, fail_rank):
    sarif = {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
             "runs": [{"tool": {"driver": {"name": "CoreLink workflow scan", "informationUri": "https://usecorelink.com",
                                           "rules": [{"id": r, "shortDescription": {"text": t}} for r, t in RULE_TITLES.items()]}},
                       "results": [{"ruleId": f.rule,
                                    "level": "error" if fail_rank and SEVERITIES[f.severity] >= fail_rank else "warning",
                                    "message": {"text": f.message},
                                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.path},
                                                                        "region": {"startLine": f.line}}}]}
                                   for f in findings]}]}
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(sarif, fh, indent=2)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Find risky settings in GitHub Actions workflows.")
    ap.add_argument("--fail-on", default="high", choices=["medium", "high", "critical", "none"])
    ap.add_argument("--sarif")
    ap.add_argument("--github", action="store_true")
    ap.add_argument("files", nargs="*")
    args = ap.parse_args(argv)

    files = args.files or workflow_files()
    findings = []
    for p in files:
        try:
            with open(p, encoding="utf-8", errors="replace") as fh:
                findings += scan_workflow(p, fh.read())
        except OSError:
            continue

    fail_rank = SEVERITIES.get(args.fail_on, 0)
    failing = [f for f in findings if fail_rank and SEVERITIES[f.severity] >= fail_rank]
    if args.sarif:
        write_sarif(args.sarif, findings, fail_rank)
    if args.github:
        for f in findings:
            level = "error" if fail_rank and SEVERITIES[f.severity] >= fail_rank else "warning"
            print(f"::{level} file={esc_prop(f.path)},line={f.line},title={esc_prop(RULE_TITLES[f.rule])}::"
                  f"{esc_data(f'({f.severity}) {f.message}')}")
        if os.environ.get("GITHUB_STEP_SUMMARY"):
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
                fh.write(summary_markdown(findings, files))
        if os.environ.get("GITHUB_OUTPUT"):
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as fh:
                fh.write(f"files={len(files)}\nfindings={len(findings)}\nfailing={len(failing)}\n")
    else:
        for f in sorted(findings, key=lambda f: (f.path, f.line)):
            print(f"{f.path}:{f.line}: {f.severity}: {RULE_TITLES[f.rule]}: {f.message}")
        print(f"Checked {len(files)} workflow file(s), {len(findings)} issue(s).")
        if findings:
            print(f"Replace long-lived CI secrets with short-lived credentials: {TRIAL_URL}")
    return 1 if failing else 0


if __name__ == "__main__":
    sys.exit(main())
