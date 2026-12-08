# PipelineGuard 🛡️

**Audit and harden GitHub Actions workflows — from the browser or the CLI.**

- Live demo: https://pipelineguard.vercel.app *(pending publish/deploy)*
- Code: https://github.com/vivekghodekar001/pipelineguard *(pending publish)*

Paste any workflow YAML and PipelineGuard scores it 0–100, groups findings by
severity with line references, and gives a copyable fix for every issue. The
same audit engine runs in the browser demo and in the Python CLI, so results
agree exactly (verified on the bundled samples).

## Why this matters / resume angle

CI/CD pipelines are a top supply-chain attack surface: a mutable action tag, an
over-privileged `GITHUB_TOKEN`, or a `pull_request_target` checkout of untrusted
PR code can hand an attacker your repository and secrets. PipelineGuard is a
DevOps security tool that demonstrates, in one project:

- **CI/CD security** — least-privilege token permissions, secret-handling rules,
  script-injection and "pwn request" detection.
- **Supply-chain hardening** — full-SHA action pinning, digest-pinned Docker
  actions, reusable-workflow pinning, Dependabot for action updates.
- **Reliability engineering** — job timeouts, concurrency control, dependency
  caching, test-before-deploy gates, environment protection for production.
- **Tooling craft** — one audit engine mirrored across Python (CLI/CI gate)
  and JavaScript (zero-install browser demo), with parity tests, a Docker
  image, and a self-hardened CI workflow that PipelineGuard itself audits.

For a DevOps role, this is the difference between "I write YAML" and "I can
review, secure, and gate a delivery pipeline."

## Features

- **22 checks** across security, reliability, and hygiene (table below)
- **Score + grade** (0–100, A–F) with severity-weighted deductions
- **Line references** for every finding; click a line pill in the demo to jump
  to it in your YAML
- **Copyable fix snippets** per finding, plus a generated hardening patch
- **Handles real workflows**: matrix jobs, reusable workflows, composite
  actions (`action.yml`), `env:`/secrets expressions, multiline `run: |`
  blocks, flow-style values, and the YAML 1.1 `on:` boolean-key quirk
- **CI gate mode**: `--fail-under 75` exits non-zero below your threshold
- **Hardened suggestion** (`--harden`): least-privilege permissions,
  concurrency, timeouts, `persist-credentials: false`, deploy environment,
  and clearly marked `TODO_PIN_FULL_40_CHAR_SHA` placeholders — real SHAs are
  never invented

## Checks

| Severity | Check | What it catches |
|---|---|---|
| critical | `write-all-permissions` | `permissions: write-all` at workflow or job level |
| critical | `prt-checkout-head` | `pull_request_target` checking out the PR head ("pwn request") |
| critical | `secret-echo` | Secrets echoed in a `run:` step |
| high | `missing-permissions` | No top-level `permissions:` block |
| high | `prt-trigger` | `pull_request_target` trigger (base-repo secrets context) |
| high | `unpinned-action` | Action referenced by tag/branch instead of full SHA |
| high | `unpinned-reusable-workflow` | Reusable workflow not pinned to a full SHA |
| high | `secret-in-run` | Secret interpolated directly in a shell script |
| high | `script-injection` | `${{ github.event.* }}` interpolated in `run:` |
| high | `curl-pipe-shell` | `curl … \| bash` style unverified installs |
| high | `deploy-without-tests` | Deploy step with no test/lint step in the workflow |
| high | `self-hosted-pr` | PR code running on a self-hosted runner |
| medium | `broad-write-permissions` | Write scopes granted workflow-wide |
| medium | `checkout-persist-credentials` | Token left in `.git/config` for later steps |
| medium | `missing-timeout` | Job without `timeout-minutes` |
| medium | `deploy-no-environment` | Deploy job without environment protection |
| medium | `deploy-any-branch` | Deploy triggered by push to any branch |
| medium | `unpinned-docker` | Docker action not pinned by digest |
| low | `missing-concurrency` | No concurrency control |
| low | `no-cache` | `setup-*` action without dependency cache |
| low | `missing-name` | Workflow has no name |
| low | `continue-on-error` | Step failures masked silently |

Scoring: start at 100, deduct critical −20 / high −12 / medium −7 / low −3
per finding, floor 0. Grades: A ≥90, B ≥75, C ≥60, D ≥40, F <40.

Measured on the bundled examples: `examples/risky.yml` scores **0/100 (F)**
with 14 findings; `examples/hardened.yml` scores **100/100 (A)** with none.
The browser and CLI engines produce identical scores, counts, and
finding/line lists on both samples.

## Usage

### Browser demo

Open `index.html` (or the live demo) and paste a workflow. Load the risky or
hardened sample, filter findings by severity, copy fixes, and copy the
hardening patch. Nothing leaves the page.

### CLI

```bash
pip install -r requirements.txt

python pipelineguard.py audit .github/workflows/ci.yml
python pipelineguard.py audit .github/workflows/ci.yml --json
python pipelineguard.py audit .github/workflows/ci.yml --harden
python pipelineguard.py audit .github/workflows/ci.yml --fail-under 75
cat workflow.yml | python pipelineguard.py audit -
```

Exit codes: `0` ok, `1` score below `--fail-under`, `2` usage/parse error.

### Docker

```bash
docker build -t pipelineguard .
docker run --rm -v "$PWD:/work" pipelineguard audit /work/ci.yml --fail-under 75
```

### As a CI gate

```yaml
- name: Audit workflows
  run: |
    pip install -r requirements.txt
    python pipelineguard.py audit .github/workflows/ci.yml --fail-under 75
```

## Architecture

```
index.html          Browser demo: YAML-subset parser + audit engine (JS)
pipelineguard.py    CLI + library: PyYAML parser + same audit engine (Python)
test_pipelineguard.py  28 unittest cases (checks, parsing, hardening, CLI)
examples/           risky.yml (0/100) and hardened.yml (100/100) samples
.github/workflows/ci.yml  Self-hardened CI: read-only token, concurrency,
                          timeouts, cached deps, tests on every push/PR
```

The two engines implement identical check IDs, severities, deductions, and
line-reference logic. The CLI uses full PyYAML; the browser uses a small
YAML-subset parser covering what real workflows use (maps, lists, flow
values, block scalars). Anchors and merge keys are rejected in the browser
with a clear error — use the CLI for those.

## Tests

```bash
python -m unittest -v   # 28 tests
```

Coverage includes every check, scoring order (hardened > risky),
changed-input-changes-output, invalid/non-workflow YAML, the `on:` boolean
quirk, matrix/reusable/composite shapes, multiline run blocks, env-secret
correct usage, hardening output re-auditing better, and CLI JSON/exit codes.

## Limitations

- Static analysis only: it cannot see repository settings (branch protection,
  default token permissions, environment reviewers) — some fixes point there.
- Pinning fixes are placeholders by design; look up each action's real SHA.
- Deploy/test detection is heuristic (names and commands), so exotic
  pipelines may need a human look.
- The browser YAML parser is a subset (no anchors/merge keys); the CLI is
  authoritative.

Built by [Vivek Ghodekar](https://github.com/vivekghodekar001).
