#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { formatSarifReport, formatTextReport, scanPath, shouldFail } from './scanner.mjs';
import { startMcpServer } from './mcp-server.mjs';

const VERSION = '1.0.0';
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SKILL_PATH = path.join(ROOT, 'skills', 'workflow-guard', 'SKILL.md');
const TARGETS = { claude: '.claude/skills', codex: '.codex/skills', cursor: '.cursor/skills', gemini: '.gemini/skills', antigravity: '.agent/skills' };

function parseFlags(args) {
  const positionals = [];
  const flags = {};
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      if (eq !== -1) flags[a.slice(2, eq)] = a.slice(eq + 1);
      else if (args[i + 1] && !args[i + 1].startsWith('--')) { flags[a.slice(2)] = args[++i]; }
      else flags[a.slice(2)] = true;
    } else positionals.push(a);
  }
  return { positionals, flags };
}

function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  if (!cmd || cmd === '--help' || cmd === '-h' || cmd === 'help') {
    console.log(`workflow-guard v${VERSION}\n\nUsage:\n  workflow-guard scan [path] [--format text|json|sarif] [--severity medium|high|critical] [--fail-on critical|high|medium|none] [--out <file>]\n  workflow-guard install [--target claude|codex|cursor|gemini|antigravity|all|<dir>] [--force]\n  workflow-guard show\n  workflow-guard mcp`);
    return;
  }
  if (cmd === '--version' || cmd === '-v') { console.log(VERSION); return; }
  const { positionals, flags } = parseFlags(rest);
  try {
    if (cmd === 'show') { process.stdout.write(fs.readFileSync(SKILL_PATH, 'utf8')); return; }
    if (cmd === 'install') {
      const target = typeof flags.target === 'string' ? flags.target : 'claude';
      const force = Boolean(flags.force);
      const dests = target === 'all' ? Object.values(TARGETS) : [TARGETS[target] || target];
      for (const dest of dests) {
        const outFile = path.resolve(process.cwd(), dest, 'workflow-guard', 'SKILL.md');
        if (fs.existsSync(outFile) && !force) { console.log(`skipped -> ${outFile}`); continue; }
        fs.mkdirSync(path.dirname(outFile), { recursive: true });
        fs.copyFileSync(SKILL_PATH, outFile);
        console.log(`installed -> ${outFile}`);
      }
      return;
    }
    if (cmd === 'scan') {
      const target = positionals[0] || '.github/workflows';
      const format = typeof flags.format === 'string' ? flags.format.toLowerCase() : 'text';
      const severity = typeof flags.severity === 'string' ? flags.severity.toLowerCase() : 'medium';
      const failOn = typeof flags['fail-on'] === 'string' ? flags['fail-on'].toLowerCase() : 'high';
      if (!['text', 'json', 'sarif'].includes(format)) throw new Error(`Unsupported format "${format}".`);
      const result = scanPath(target, { severity });
      const rendered = format === 'json' ? JSON.stringify(result, null, 2) : format === 'sarif' ? JSON.stringify(formatSarifReport(result, VERSION), null, 2) : formatTextReport(result);
      if (typeof flags.out === 'string') {
        const outPath = path.resolve(flags.out);
        fs.mkdirSync(path.dirname(outPath), { recursive: true });
        fs.writeFileSync(outPath, `${rendered}\n`, 'utf8');
        console.log(`Wrote ${format.toUpperCase()} report to ${outPath}`);
      } else console.log(rendered);
      if (shouldFail(result.findings, failOn)) process.exit(1);
      return;
    }
    if (cmd === 'mcp') { startMcpServer(); return; }
    throw new Error(`Unknown command "${cmd}".`);
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(2);
  }
}

main();
