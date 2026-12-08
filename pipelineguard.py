#!/usr/bin/env python3
"""PipelineGuard — audit and harden GitHub Actions workflows.

Usage:
    python pipelineguard.py audit workflow.yml
    python pipelineguard.py audit workflow.yml --json
    python pipelineguard.py audit workflow.yml --harden
    cat workflow.yml | python pipelineguard.py audit -
    python pipelineguard.py audit workflow.yml --fail-under 75

Exit codes: 0 = ok, 1 = score below --fail-under, 2 = usage/parse error.
"""

import argparse
import json
import re
import sys

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.stderr.write("PipelineGuard needs PyYAML: pip install -r requirements.txt\n")
    raise SystemExit(2)

SEVERITY_DEDUCTION = {"critical": 20, "high": 12, "medium": 7, "low": 3}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
TEST_RE = re.compile(
    r"(pytest|unittest|npm (run )?test|yarn test|pnpm test|go test|cargo test|"
    r"mvn test|gradle test|dotnet test|phpunit|rspec|jest|vitest|"
    r"ruff|flake8|eslint|golangci-lint|shellcheck|hadolint)",
    re.IGNORECASE,
)
DEPLOY_RE = re.compile(
    r"(deploy|release|publish|kubectl apply|helm upgrade|terraform apply|"
    r"aws s3 sync|gcloud .*deploy|az webapp|vercel deploy|netlify deploy|"
    r"docker push|gh release)",
    re.IGNORECASE,
)
CURL_PIPE_RE = re.compile(r"(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(bash|sh|zsh)\b")


class WorkflowError(ValueError):
    """Raised when the input is not a usable GitHub Actions workflow."""


def load_workflow(text):
    """Parse YAML text into a workflow dict, normalising the YAML 1.1
    boolean-key quirk where the trigger key ``on`` becomes ``True``."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise WorkflowError(f"Invalid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise WorkflowError("Not a workflow: top level must be a mapping.")
    if True in data:  # `on:` parsed as boolean True by YAML 1.1 loaders
        data["on"] = data.pop(True)
    if "on" not in data and "jobs" not in data and "runs" not in data:
        raise WorkflowError(
            "Not a GitHub Actions workflow: no 'on' trigger and no 'jobs' found."
        )
    return data


def triggers_of(workflow):
    """Return {trigger_name: config_or_None} for any `on` shape."""
    on = workflow.get("on")
    if isinstance(on, str):
        return {on: None}
    if isinstance(on, list):
        return {str(item): None for item in on}
    if isinstance(on, dict):
        return {str(k): v for k, v in on.items()}
    return {}


def jobs_of(workflow):
    jobs = workflow.get("jobs")
    if isinstance(jobs, dict):
        return {str(k): (v if isinstance(v, dict) else {})
                for k, v in jobs.items()}
    # Composite action (action.yml): audit its steps as a single job.
    runs = workflow.get("runs")
    if isinstance(runs, dict) and isinstance(runs.get("steps"), list):
        return {"composite-action": {"steps": runs["steps"]}}
    return {}


def steps_of(job):
    steps = job.get("steps")
    if not isinstance(steps, list):
        return []
    return [s for s in steps if isinstance(s, dict)]


def find_line(lines, needle):
    if not needle:
        return None
    for i, line in enumerate(lines, start=1):
        if needle in line:
            return i
    return None


def audit(text):
    """Audit workflow YAML text. Returns a report dict."""
    workflow = load_workflow(text)
    lines = text.splitlines()
    findings = []

    def add(check_id, severity, title, detail, fix, needle=None):
        findings.append(
            {
                "id": check_id,
                "severity": severity,
                "title": title,
                "detail": detail,
                "fix": fix,
                "line": find_line(lines, needle),
            }
        )

    triggers = triggers_of(workflow)
    jobs = jobs_of(workflow)
    all_steps = [(job_name, step) for job_name, job in jobs.items()
                 for step in steps_of(job)]

    # --- workflow name -----------------------------------------------------
    if not workflow.get("name"):
        add("missing-name", "low", "Workflow has no name",
            "Unnamed workflows are hard to identify in the Actions tab and in "
            "required status checks.",
            "Add a top-level name, e.g. `name: CI`.", "on:")

    # --- permissions -------------------------------------------------------
    permissions = workflow.get("permissions")
    if permissions is None:
        add("missing-permissions", "high", "No top-level permissions block",
            "Without an explicit permissions block the GITHUB_TOKEN gets the "
            "repository default, which is often write access to contents.",
            "Add:\npermissions:\n  contents: read", "jobs:")
    elif permissions == "write-all":
        add("write-all-permissions", "critical", "permissions: write-all",
            "write-all grants the GITHUB_TOKEN write access to every scope; a "
            "compromised step can push code, edit releases and change settings.",
            "Replace with least privilege:\npermissions:\n  contents: read",
            "write-all")
    elif isinstance(permissions, dict):
        write_scopes = [k for k, v in permissions.items() if v == "write"]
        if write_scopes:
            add("broad-write-permissions", "medium",
                "Top-level write permissions: " + ", ".join(write_scopes),
                "Write scopes granted at workflow level apply to every job, "
                "including jobs that only build or test.",
                "Move write scopes to the single job that needs them and keep "
                "the top level read-only.", "permissions:")
    for job_name, job in jobs.items():
        if job.get("permissions") == "write-all":
            add("write-all-permissions", "critical",
                f"Job '{job_name}' uses permissions: write-all",
                "write-all grants the GITHUB_TOKEN write access to every scope.",
                "Replace with the exact scopes this job needs, e.g. "
                "contents: read.", "write-all")

    # --- pull_request_target ----------------------------------------------
    if "pull_request_target" in triggers:
        head_checkout = any(
            "actions/checkout" in str(step.get("uses", ""))
            and "pull_request.head" in json.dumps(step.get("with") or {})
            for _, step in all_steps
        )
        if head_checkout:
            add("prt-checkout-head", "critical",
                "pull_request_target checks out the PR head",
                "pull_request_target runs with write permissions and secrets; "
                "checking out and running untrusted PR code there is the "
                "classic 'pwn request' takeover.",
                "Use pull_request for untrusted code, or check out only the "
                "base ref and never execute PR code in this workflow.",
                "pull_request_target")
        else:
            add("prt-trigger", "high", "pull_request_target trigger",
                "This trigger runs in the base-repo context with secrets and "
                "a write token. It is safe only if no PR code is executed.",
                "Prefer pull_request unless you specifically need base-repo "
                "secrets, and never check out the PR head here.",
                "pull_request_target")

    # --- concurrency --------------------------------------------------------
    has_concurrency = "concurrency" in workflow or any(
        "concurrency" in job for job in jobs.values()
    )
    if not has_concurrency:
        add("missing-concurrency", "low", "No concurrency control",
            "Rapid pushes queue redundant runs and can race deploys.",
            "Add:\nconcurrency:\n  group: ${{ github.workflow }}-"
            "${{ github.ref }}\n  cancel-in-progress: true", "jobs:")

    # --- per-job checks ------------------------------------------------------
    has_test_step = False
    deploy_jobs = []
    for job_name, job in jobs.items():
        if job.get("timeout-minutes") is None and "uses" not in job:
            add("missing-timeout", "medium",
                f"Job '{job_name}' has no timeout-minutes",
                "A hung step can burn runner minutes for up to 6 hours.",
                f"Add `timeout-minutes: 15` to job '{job_name}'.",
                f"{job_name}:")
        job_uses = str(job.get("uses", ""))
        if job_uses and not job_uses.startswith(("./", "../")):
            ref = job_uses.rsplit("@", 1)[-1] if "@" in job_uses else ""
            if not SHA_RE.match(ref):
                add("unpinned-reusable-workflow", "high",
                    f"Reusable workflow not pinned to a full SHA: {job_uses}",
                    "A mutable ref means the called workflow can change "
                    "between runs without review.",
                    "Pin the reusable workflow to its full commit SHA.",
                    job_uses)
        runs_on = str(job.get("runs-on", ""))
        if "self-hosted" in runs_on and (
            "pull_request" in triggers or "pull_request_target" in triggers
        ):
            add("self-hosted-pr", "high",
                f"Job '{job_name}' runs PR code on a self-hosted runner",
                "Fork PRs can execute arbitrary code on your own machine and "
                "network.",
                "Use GitHub-hosted runners for pull_request workflows, or "
                "require approval for outside collaborators.", "self-hosted")
        job_text = json.dumps(job)
        if TEST_RE.search(job_text):
            has_test_step = True
        if DEPLOY_RE.search(job_name) or any(
            DEPLOY_RE.search(str(step.get("name", "")))
            or DEPLOY_RE.search(str(step.get("run", "")))
            for step in steps_of(job)
        ):
            deploy_jobs.append(job_name)
            if not job.get("environment"):
                add("deploy-no-environment", "medium",
                    f"Deploy job '{job_name}' has no environment protection",
                    "Without an environment there is no required-reviewer gate "
                    "and no environment-scoped secrets for production.",
                    f"Add `environment: production` to job '{job_name}' and "
                    "configure required reviewers in repo settings.",
                    f"{job_name}:")

    if deploy_jobs and not has_test_step:
        add("deploy-without-tests", "high",
            "Deploy step with no test/lint step in the workflow",
            "Code can reach production without any automated check running "
            "in the same pipeline.",
            "Add a test job and make the deploy job `needs:` it.",
            deploy_jobs[0] + ":")
    if deploy_jobs:
        push_cfg = triggers.get("push")
        push_unfiltered = "push" in triggers and not (
            isinstance(push_cfg, dict)
            and (push_cfg.get("branches") or push_cfg.get("tags"))
        )
        if push_unfiltered:
            add("deploy-any-branch", "medium",
                "Deploy workflow triggers on push to any branch",
                "A push to any branch can trigger a production deploy.",
                "Restrict the push trigger, e.g. `branches: [main]`, or gate "
                "the deploy job with an if on github.ref.", "push:")

    # --- per-step checks -----------------------------------------------------
    for job_name, step in all_steps:
        uses = step.get("uses")
        run = str(step.get("run", ""))
        step_name = str(step.get("name", ""))
        if uses:
            uses = str(uses)
            if uses.startswith("docker://"):
                if "@sha256:" not in uses:
                    add("unpinned-docker", "medium",
                        f"Docker action not pinned by digest: {uses}",
                        "A mutable image tag can change under you between runs.",
                        "Pin by digest: docker://image@sha256:<digest>.", uses)
            elif not uses.startswith("./") and not uses.startswith("../"):
                ref = uses.rsplit("@", 1)[-1] if "@" in uses else ""
                if not SHA_RE.match(ref):
                    add("unpinned-action", "high",
                        f"Action not pinned to a full SHA: {uses}",
                        "Tags and branches are mutable; a compromised or "
                        "retagged action runs with your token and secrets.",
                        "Pin to the full commit SHA, e.g. "
                        f"{uses.split('@')[0]}@<40-char-sha> # {ref or 'vX'}",
                        uses)
            if "actions/checkout" in uses:
                with_cfg = step.get("with") or {}
                if str(with_cfg.get("persist-credentials", "")).lower() != "false":
                    add("checkout-persist-credentials", "medium",
                        "actions/checkout persists credentials",
                        "The token is written to .git/config where later steps "
                        "(including third-party actions) can read it.",
                        "Add `persist-credentials: false` under the checkout "
                        "step's with: block.", uses)
            if re.search(r"actions/setup-(node|python|java|go|ruby|dotnet)", uses):
                with_cfg = step.get("with") or {}
                if "cache" not in with_cfg:
                    add("no-cache", "low",
                        f"{uses.split('@')[0]} without dependency cache",
                        "Dependencies are re-downloaded every run, slowing "
                        "the pipeline and adding registry load.",
                        "Add the setup action's cache option, e.g. "
                        "`cache: pip` / `cache: npm`.", uses)
        if run:
            if "secrets." in run:
                if re.search(r"\becho\b[^\n]*secrets\.", run):
                    add("secret-echo", "critical",
                        "Secret echoed in a run step",
                        "Echoing secrets risks leaking them into logs despite "
                        "masking (transformed values are not masked).",
                        "Never echo secrets; pass them via env: to the tool "
                        "that needs them.", "secrets.")
                else:
                    add("secret-in-run", "high",
                        "Secret interpolated directly in a run script",
                        "Secrets in run: are expanded into the shell script; "
                        "prefer env: so they are not part of the command line "
                        "or script text.",
                        "Move it to env:\n  env:\n    TOKEN: "
                        "${{ secrets.TOKEN }}", "secrets.")
            if "${{ github.event." in run:
                add("script-injection", "high",
                    "Untrusted event data interpolated in run script",
                    "Values like issue/PR titles can break out of the shell "
                    "command (script injection).",
                    "Pass event data through env: and quote it as \"$VAR\".",
                    "github.event.")
            if CURL_PIPE_RE.search(run):
                add("curl-pipe-shell", "high",
                    "curl/wget piped directly into a shell",
                    "Unverified remote code executes immediately; a "
                    "compromised or MITM'd download owns the runner.",
                    "Download, verify a checksum/signature, then execute — "
                    "or use a pinned setup action.", "curl")
        if str(step.get("continue-on-error", "")).lower() == "true":
            add("continue-on-error", "low",
                f"Step '{step_name or uses or 'run'}' masks failures",
                "continue-on-error: true lets a failing step pass silently.",
                "Remove it, or gate downstream steps on the step outcome.",
                "continue-on-error")

    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["id"],
                                 f["line"] or 0))
    score = max(0, 100 - sum(SEVERITY_DEDUCTION[f["severity"]]
                             for f in findings))
    grade = ("A" if score >= 90 else "B" if score >= 75 else
             "C" if score >= 60 else "D" if score >= 40 else "F")
    counts = {sev: sum(1 for f in findings if f["severity"] == sev)
              for sev in SEVERITY_DEDUCTION}
    return {
        "score": score,
        "grade": grade,
        "counts": counts,
        "findings": findings,
        "jobs": list(jobs.keys()),
        "triggers": list(triggers.keys()),
    }


def harden(text):
    """Return a hardened version of the workflow as YAML text.

    Adds least-privilege permissions, concurrency, per-job timeouts and
    checkout persist-credentials: false. Unpinned actions get a clearly
    marked TODO placeholder — real SHAs are never invented.
    """
    workflow = load_workflow(text)
    if not workflow.get("name"):
        workflow["name"] = "CI"
    if workflow.get("permissions") in (None, "write-all"):
        workflow["permissions"] = {"contents": "read"}
    if "concurrency" not in workflow:
        workflow["concurrency"] = {
            "group": "${{ github.workflow }}-${{ github.ref }}",
            "cancel-in-progress": True,
        }
    for job_name, job in jobs_of(workflow).items():
        if job.get("permissions") == "write-all":
            job["permissions"] = {"contents": "read"}
        if job.get("timeout-minutes") is None and "uses" not in job:
            job["timeout-minutes"] = 15
        is_deploy = bool(DEPLOY_RE.search(job_name)) or any(
            DEPLOY_RE.search(str(s.get("name", "")))
            or DEPLOY_RE.search(str(s.get("run", "")))
            for s in steps_of(job)
        )
        if is_deploy and not job.get("environment"):
            job["environment"] = "production"
        for step in steps_of(job):
            uses = str(step.get("uses", ""))
            if "actions/checkout" in uses:
                step.setdefault("with", {})["persist-credentials"] = False
            cache_kind = {"actions/setup-node": "npm",
                          "actions/setup-python": "pip"}
            for prefix, kind in cache_kind.items():
                if prefix in uses:
                    step.setdefault("with", {}).setdefault("cache", kind)
            if uses and not uses.startswith(("./", "../", "docker://")):
                ref = uses.rsplit("@", 1)[-1] if "@" in uses else ""
                if not SHA_RE.match(ref):
                    step["uses"] = (
                        uses.split("@")[0]
                        + "@TODO_PIN_FULL_40_CHAR_SHA  # was: " + (ref or "unpinned")
                    )
    header = (
        "# Hardened by PipelineGuard — review before committing.\n"
        "# Replace every TODO_PIN_FULL_40_CHAR_SHA with the action's real\n"
        "# full commit SHA (check the action's releases page).\n"
    )
    return header + yaml.safe_dump(workflow, sort_keys=False,
                                   default_flow_style=False)


def format_report(report):
    lines = [
        f"PipelineGuard score: {report['score']}/100 (grade {report['grade']})",
        "Findings: " + ", ".join(
            f"{sev}={report['counts'][sev]}"
            for sev in ("critical", "high", "medium", "low")
        ),
        "",
    ]
    if not report["findings"]:
        lines.append("No findings. This workflow follows the checked "
                     "hardening practices.")
    for f in report["findings"]:
        where = f" (line {f['line']})" if f["line"] else ""
        lines.append(f"[{f['severity'].upper()}] {f['title']}{where}")
        lines.append(f"  {f['detail']}")
        lines.append("  Fix: " + f["fix"].replace("\n", "\n       "))
        lines.append("")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="pipelineguard", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    audit_cmd = sub.add_parser("audit", help="audit a workflow file (or - for stdin)")
    audit_cmd.add_argument("path")
    audit_cmd.add_argument("--json", action="store_true", help="JSON report")
    audit_cmd.add_argument("--harden", action="store_true",
                           help="also print a hardened workflow suggestion")
    audit_cmd.add_argument("--fail-under", type=int, default=None,
                           help="exit 1 if the score is below this value")
    args = parser.parse_args(argv)

    try:
        text = sys.stdin.read() if args.path == "-" else open(
            args.path, encoding="utf-8").read()
    except OSError as exc:
        sys.stderr.write(f"Cannot read {args.path}: {exc}\n")
        return 2
    try:
        report = audit(text)
    except WorkflowError as exc:
        sys.stderr.write(f"PipelineGuard: {exc}\n")
        return 2

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_report(report))
    if args.harden:
        print("\n--- hardened workflow suggestion ---\n")
        print(harden(text))
    if args.fail_under is not None and report["score"] < args.fail_under:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
