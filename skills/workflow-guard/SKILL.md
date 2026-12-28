---
name: workflow-guard
description: Audit and harden GitHub Actions workflow YAML files for expression shell injection, pull_request_target pwn-requests, missing or write-all permissions, mutable action tags (SHA pinning), remote pipe-to-shell scripts, deprecated Node runtimes, echoed secrets, and unpinned Docker images.
---

# GitHub Actions Security & CI Hardening Audit

Harden `.github/workflows/*.yml` files before merging CI/CD changes.

## Rules Covered

| Rule ID | Severity | CWE | Check |
| :--- | :--- | :--- | :--- |
| `GHA-001` | Critical | CWE-78 | Untrusted `${{ github.event.* }}` / `${{ inputs.* }}` / `head_ref` inside `run:` |
| `GHA-002` | Critical | CWE-829 | `pull_request_target` checking out untrusted PR head ref/SHA |
| `GHA-003` | High | CWE-269 | Missing top-level `permissions:` block or `permissions: write-all` |
| `GHA-004` | High | CWE-1357 | Action pinned to mutable tag/branch instead of 40-char commit SHA |
| `GHA-005` | High | CWE-94 | Remote download piped into a shell interpreter inside `run:` |
| `GHA-006` | Medium | CWE-1104 | Outdated major action version (`checkout@v3`, `setup-node@v3`, etc.) |
| `GHA-007` | High | CWE-532 | Secret expression echoed or printed in workflow commands |
| `GHA-008` | Medium | CWE-829 | Unpinned container image (`:latest` or missing digest) |

## Hardening Workflow

1. Scan locally: `npx github:mahdikarray/workflow-guard scan .github/workflows --fail-on high`
2. Add top-level `permissions: { contents: read }` and elevate only per job that needs `contents: write`, `pull-requests: write`, or `security-events: write`.
3. Move every `${{ inputs.* }}` and `${{ github.event.* }}` out of `run:` into `env:` and quote `"$VAR"`.
4. Pin third-party actions to full 40-character commit SHAs with a trailing version comment (`# v4.2.2`) so Dependabot/Renovate can keep them updated.
5. Never check out untrusted PR head code inside `pull_request_target`.
6. Use `# gha-ignore: GHA-004` only for documented internal/exception cases.
