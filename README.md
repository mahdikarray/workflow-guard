<p align="center">
  <img src="./assets/banner.svg" alt="workflow-guard banner" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/mahdikarray/workflow-guard/actions/workflows/ci.yml"><img src="https://github.com/mahdikarray/workflow-guard/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/marketplace/actions/workflow-guard"><img src="https://img.shields.io/badge/GitHub%20Marketplace-Action-2088FF?logo=githubactions&logoColor=white" alt="GitHub Marketplace" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-blue.svg" alt="Apache-2.0" /></a>
  <img src="https://img.shields.io/badge/Node-%3E%3D20-339933?logo=node.js&logoColor=white" alt="Node >= 20" />
  <img src="https://img.shields.io/badge/Dependencies-0-10b981" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/SARIF-2.1.0-0ea5e9" alt="SARIF 2.1.0" />
</p>

**Zero-dependency GitHub Actions workflow security auditor, `SKILL.md` Agent Skill, stdio MCP server, and reusable GitHub Action — no Go/Rust binary install required.**

## Quick Start

```bash
# Audit .github/workflows in any repo
npx github:mahdikarray/workflow-guard scan .github/workflows --fail-on high

# Install the Agent Skill
npx github:mahdikarray/workflow-guard install --target all
```

## GitHub Actions

```yaml
- uses: mahdikarray/workflow-guard@v1
  with:
    path: .github/workflows
    format: sarif
    output-file: workflow-guard.sarif
    fail-on: high
```

## Rules

| Rule | Severity | CWE | Check |
| :--- | :---: | :--- | :--- |
| `GHA-001` | Critical | `CWE-78` | Untrusted `${{ github.event.* }}` / `${{ inputs.* }}` interpolated in `run:` |
| `GHA-002` | Critical | `CWE-829` | `pull_request_target` checking out untrusted PR head ref/SHA |
| `GHA-003` | High | `CWE-269` | Missing top-level `permissions:` or `permissions: write-all` |
| `GHA-004` | High | `CWE-1357` | Action pinned to mutable tag/branch instead of 40-char commit SHA |
| `GHA-005` | High | `CWE-94` | Remote download piped directly into shell inside `run:` |
| `GHA-006` | Medium | `CWE-1104` | Outdated major action version (`checkout@v3`, `setup-node@v3`, etc.) |
| `GHA-007` | High | `CWE-532` | Secret expression echoed/printed in workflow log |
| `GHA-008` | Medium | `CWE-829` | Unpinned container image (`:latest` or missing digest) |

Suppress intentional exceptions inline with `# gha-ignore: GHA-004`.

## MCP Server

```json
{
  "mcpServers": {
    "workflow-guard": {
      "command": "npx",
      "args": ["-y", "github:mahdikarray/workflow-guard", "mcp"]
    }
  }
}
```

## License

[Apache-2.0](./LICENSE) © [Mahdi Karray](https://github.com/mahdikarray)
