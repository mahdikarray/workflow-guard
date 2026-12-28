import fs from 'node:fs';
import path from 'node:path';
import { RULE_META, scanWorkflowContent, SEVERITY_RANK } from './rules.mjs';

function collectYamlFiles(targetPath) {
  const resolved = path.resolve(targetPath);
  const stat = fs.lstatSync(resolved);
  if (stat.isSymbolicLink()) return [];
  if (stat.isFile()) return [resolved];
  const files = [];
  const stack = [resolved];
  while (stack.length > 0 && files.length < 500) {
    const dir = stack.pop();
    const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const e of entries) {
      if (e.isSymbolicLink()) continue;
      const full = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (e.name === 'node_modules' || e.name === '.git') continue;
        stack.push(full);
      } else if (e.isFile() && /\.(?:ya?ml)$/i.test(e.name)) {
        files.push(full);
      }
    }
  }
  return files;
}

export function scanPath(targetPath, options = {}) {
  const resolved = path.resolve(targetPath);
  const baseDir = fs.statSync(resolved).isDirectory() ? resolved : path.dirname(resolved);
  const files = collectYamlFiles(resolved);
  const minRank = SEVERITY_RANK[options.severity || 'medium'] || 1;
  const findings = [];
  for (const abs of files) {
    const rel = path.relative(baseDir, abs).split(path.sep).join('/') || path.basename(abs);
    const content = fs.readFileSync(abs, 'utf8');
    const hits = scanWorkflowContent(content, rel).filter((f) => (SEVERITY_RANK[f.severity] || 0) >= minRank);
    findings.push(...hits);
  }
  findings.sort((a, b) => (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0) || a.file.localeCompare(b.file) || a.line - b.line);
  return {
    target: targetPath,
    summary: {
      filesScanned: files.length,
      total: findings.length,
      critical: findings.filter((f) => f.severity === 'critical').length,
      high: findings.filter((f) => f.severity === 'high').length,
      medium: findings.filter((f) => f.severity === 'medium').length,
    },
    findings,
  };
}

export function shouldFail(findings, failOn = 'high') {
  if (!failOn || failOn === 'none') return false;
  const t = SEVERITY_RANK[failOn];
  return Boolean(t && findings.some((f) => (SEVERITY_RANK[f.severity] || 0) >= t));
}

export function formatTextReport(result) {
  const { summary, findings } = result;
  if (findings.length === 0) {
    return `PASS: Scanned ${summary.filesScanned} workflow(s), 0 findings.`;
  }
  const lines = [];
  for (const f of findings) {
    lines.push(`[${f.severity.toUpperCase()}] ${f.ruleId} (${f.cwe}) ${f.file}:${f.line}:${f.column}`);
    lines.push(`  ${f.title}`);
    if (f.snippet) lines.push(`  > ${f.snippet}`);
    lines.push(`  Fix: ${f.remediation}`);
    lines.push('');
  }
  lines.push(`Summary: ${summary.total} finding(s) in ${summary.filesScanned} workflow(s) (critical: ${summary.critical}, high: ${summary.high}, medium: ${summary.medium}).`);
  return lines.join('\n');
}

export function formatSarifReport(result, version = '1.0.0') {
  const used = new Map();
  for (const f of result.findings) {
    if (!used.has(f.ruleId)) {
      const m = RULE_META.find((r) => r.id === f.ruleId);
      used.set(f.ruleId, {
        id: f.ruleId,
        name: f.ruleId,
        shortDescription: { text: m?.title || f.title },
        help: { text: f.remediation },
        properties: { tags: ['security', 'github-actions', f.cwe] },
      });
    }
  }
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'workflow-guard',
            version,
            informationUri: 'https://github.com/mahdikarray/workflow-guard',
            rules: [...used.values()],
          },
        },
        results: result.findings.map((f) => ({
          ruleId: f.ruleId,
          level: f.severity === 'medium' ? 'warning' : 'error',
          message: { text: `${f.title}. Fix: ${f.remediation}` },
          locations: [{ physicalLocation: { artifactLocation: { uri: f.file }, region: { startLine: f.line, startColumn: f.column } } }],
        })),
      },
    ],
  };
}
