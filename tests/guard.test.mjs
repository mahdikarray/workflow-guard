import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { RULE_META, scanWorkflowContent } from '../src/rules.mjs';
import { scanPath } from '../src/scanner.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLI = path.join(ROOT, 'src', 'cli.mjs');

test('all 8 rules fire on vulnerable workflow fixture', () => {
  const res = scanPath(path.join(ROOT, 'fixtures', 'vulnerable'), { severity: 'medium' });
  const fired = new Set(res.findings.map((f) => f.ruleId));
  const missing = RULE_META.map((r) => r.id).filter((id) => !fired.has(id));
  assert.deepEqual(missing, []);
});

test('hardened workflow fixture produces zero findings', () => {
  const res = scanPath(path.join(ROOT, 'fixtures', 'patched'), { severity: 'medium' });
  assert.equal(res.findings.length, 0, JSON.stringify(res.findings, null, 2));
});

test('inline gha-ignore suppresses documented exception', () => {
  const yaml = [
    'permissions:',
    '  contents: read',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: actions/checkout@v4 # gha-ignore: GHA-004',
  ].join('\n');
  assert.equal(scanWorkflowContent(yaml, 'ci.yml').length, 0);
});

test('CLI outputs valid SARIF 2.1.0 and sets exit code 1 on critical findings', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'wg-sarif-'));
  try {
    const out = path.join(tmp, 'wg.sarif');
    const res = spawnSync(process.execPath, [CLI, 'scan', path.join(ROOT, 'fixtures', 'vulnerable'), '--format', 'sarif', '--fail-on', 'critical', '--out', out], { encoding: 'utf8' });
    assert.equal(res.status, 1);
    const sarif = JSON.parse(fs.readFileSync(out, 'utf8'));
    assert.equal(sarif.version, '2.1.0');
    assert.ok(sarif.runs[0].results.length >= 8);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('MCP stdio server handles scan_workflow_yaml', async () => {
  const child = spawn(process.execPath, [CLI, 'mcp'], { stdio: ['pipe', 'pipe', 'pipe'] });
  const rl = readline.createInterface({ input: child.stdout });
  const pending = new Map();
  rl.on('line', (line) => {
    const m = JSON.parse(line);
    pending.get(m.id)?.(m);
    pending.delete(m.id);
  });
  const rpc = (id, method, params = {}) =>
    new Promise((resolve) => {
      pending.set(id, resolve);
      child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
    });
  try {
    const init = await rpc(1, 'initialize');
    assert.equal(init.result.serverInfo.name, 'workflow-guard');
    const scan = await rpc(2, 'tools/call', {
      name: 'scan_workflow_yaml',
      arguments: { yaml: 'jobs:\n  x:\n    steps:\n      - run: echo "${{ inputs.msg }}"\n' },
    });
    const body = JSON.parse(scan.result.content[0].text);
    assert.ok(body.findings.some((f) => f.ruleId === 'GHA-001'));
    assert.ok(body.findings.some((f) => f.ruleId === 'GHA-003'));
  } finally {
    rl.close();
    child.stdin.end();
    await new Promise((resolve) => child.once('exit', resolve));
  }
});
