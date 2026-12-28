export const SEVERITY_RANK = Object.freeze({
  medium: 1,
  high: 2,
  critical: 3,
});

export const RULE_META = [
  { id: 'GHA-001', severity: 'critical', cwe: 'CWE-78', title: 'Untrusted GitHub expression interpolated in run: script' },
  { id: 'GHA-002', severity: 'critical', cwe: 'CWE-829', title: 'pull_request_target checks out untrusted PR head ref/SHA' },
  { id: 'GHA-003', severity: 'high', cwe: 'CWE-269', title: 'Missing top-level permissions: or overly broad write-all' },
  { id: 'GHA-004', severity: 'high', cwe: 'CWE-1357', title: 'Action pinned to mutable tag or branch instead of commit SHA' },
  { id: 'GHA-005', severity: 'high', cwe: 'CWE-94', title: 'Remote script piped directly into shell inside workflow run:' },
  { id: 'GHA-006', severity: 'medium', cwe: 'CWE-1104', title: 'Outdated major action version running on deprecated Node runtime' },
  { id: 'GHA-007', severity: 'high', cwe: 'CWE-532', title: 'Secret expression echoed or printed in workflow log' },
  { id: 'GHA-008', severity: 'medium', cwe: 'CWE-829', title: 'Unpinned container image tag (:latest or missing digest/tag)' },
];

const SHA_REF_RE = /^[0-9a-f]{40}$/i;
const DEPRECATED_MAJORS = new Set([
  'actions/checkout@v1',
  'actions/checkout@v2',
  'actions/checkout@v3',
  'actions/setup-node@v1',
  'actions/setup-node@v2',
  'actions/setup-node@v3',
  'actions/upload-artifact@v1',
  'actions/upload-artifact@v2',
  'actions/upload-artifact@v3',
  'actions/download-artifact@v1',
  'actions/download-artifact@v2',
  'actions/download-artifact@v3',
  'actions/cache@v1',
  'actions/cache@v2',
  'actions/cache@v3',
]);

function isComment(line) {
  return /^\s*#/.test(line);
}

function isSuppressed(lines, idx, ruleId) {
  const cur = lines[idx] || '';
  const prev = lines[idx - 1] || '';
  const check = (txt, marker) => {
    const pos = txt.indexOf(marker);
    if (pos === -1) return false;
    const toks = txt
      .slice(pos + marker.length)
      .trim()
      .split(/[\s,;]+/)
      .map((s) => s.toUpperCase());
    return toks.includes(ruleId.toUpperCase()) || toks.includes('ALL');
  };
  return check(cur, 'gha-ignore:') || check(prev, 'gha-ignore-next-line:');
}

export function scanWorkflowContent(content, filePath) {
  const lines = content.split(/\r?\n/);
  const findings = [];

  const push = (ruleId, lineIdx, col, snippet, customRemediation) => {
    if (isSuppressed(lines, lineIdx, ruleId)) return;
    const meta = RULE_META.find((r) => r.id === ruleId);
    findings.push({
      ruleId,
      severity: meta.severity,
      cwe: meta.cwe,
      title: meta.title,
      remediation: customRemediation,
      file: filePath,
      line: lineIdx + 1,
      column: col,
      snippet: snippet.trim().slice(0, 160),
    });
  };

  let hasPermissions = false;
  let hasPullRequestTarget = false;
  let inRunBlock = false;
  let runIndent = 0;

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    if (isComment(rawLine)) continue;
    const trimmed = rawLine.trim();
    if (!trimmed) continue;

    const indent = rawLine.length - rawLine.trimStart().length;

    if (inRunBlock && indent <= runIndent && !trimmed.startsWith('-')) {
      inRunBlock = false;
    }

    if (/^permissions\s*:/.test(trimmed)) {
      hasPermissions = true;
      if (/write-all\b/i.test(trimmed)) {
        push(
          'GHA-003',
          i,
          1,
          rawLine,
          'Replace permissions: write-all with explicit least-privilege scopes (e.g., contents: read).'
        );
      }
    }

    if (/\bpull_request_target\b/.test(trimmed) && !/^\s*#/.test(rawLine)) {
      hasPullRequestTarget = true;
    }

    // Track `run:` single-line and multi-line blocks
    const runMatch = rawLine.match(/^(\s*)(?:-\s+)?run:\s*(.*)$/);
    if (runMatch) {
      const val = runMatch[2].trim();
      if (val === '|' || val === '|-' || val === '>' || val === '>-') {
        inRunBlock = true;
        runIndent = runMatch[1].length;
        continue;
      }
      checkRunLine(val, i, rawLine, push);
      continue;
    }

    if (inRunBlock && indent > runIndent) {
      checkRunLine(rawLine, i, rawLine, push);
      continue;
    }

    // Check `uses:` lines
    const usesMatch = rawLine.match(/^\s*(?:-\s+)?uses:\s*['"]?([^'"\s#]+)['"]?/);
    if (usesMatch) {
      const ref = usesMatch[1];
      if (ref.startsWith('docker://')) {
        const img = ref.slice('docker://'.length);
        if (!/@sha256:[0-9a-f]{64}$/i.test(img) && (/:latest$/i.test(img) || !/:[^/]+$/.test(img))) {
          push(
            'GHA-008',
            i,
            rawLine.indexOf(ref) + 1,
            rawLine,
            'Pin Docker images to an immutable @sha256:<digest> instead of :latest or untagged references.'
          );
        }
        continue;
      }
      if (!ref.startsWith('./') && ref.includes('@')) {
        const [actionName, actionRef] = ref.split('@');
        const lowerFull = `${actionName.toLowerCase()}@${actionRef.toLowerCase()}`;
        if (DEPRECATED_MAJORS.has(lowerFull)) {
          push(
            'GHA-006',
            i,
            rawLine.indexOf(ref) + 1,
            rawLine,
            `Upgrade ${actionName} to a current major version (v4+ / Node 20–24 supported) and pin to its commit SHA.`
          );
        }
        if (!SHA_REF_RE.test(actionRef)) {
          push(
            'GHA-004',
            i,
            rawLine.indexOf(actionRef) + 1,
            rawLine,
            `Pin ${actionName} to a full 40-character commit SHA with a version comment (e.g., uses: ${actionName}@<sha> # ${actionRef}).`
          );
        }
      }
      continue;
    }

    // Check container/service `image:` references
    const imgMatch = rawLine.match(/^\s*(?:-\s+)?image:\s*['"]?([^'"\s#]+)['"]?/);
    if (imgMatch) {
      const img = imgMatch[1];
      if (!/@sha256:[0-9a-f]{64}$/i.test(img) && (/:latest$/i.test(img) || !/:[^/]+$/.test(img))) {
        push(
          'GHA-008',
          i,
          rawLine.indexOf(img) + 1,
          rawLine,
          'Pin container images by immutable @sha256:<digest> (or at minimum avoid :latest).'
        );
      }
    }

    // Detect pull_request_target + untrusted PR head checkout
    if (
      hasPullRequestTarget &&
      /\bref:\s*['"]?\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)\s*\}\}['"]?/i.test(rawLine)
    ) {
      push(
        'GHA-002',
        i,
        1,
        rawLine,
        'Avoid checking out PR head code under pull_request_target (it grants write tokens & secrets to untrusted forks). Use pull_request instead or isolate artifacts.'
      );
    }
  }

  // Missing top-level permissions block
  if (!hasPermissions) {
    push(
      'GHA-003',
      0,
      1,
      lines[0] || '',
      'Add a top-level permissions block with minimal scopes, e.g.:\npermissions:\n  contents: read'
    );
  }

  return findings;
}

function checkRunLine(text, lineIdx, rawLine, push) {
  if (
    /\$\{\{\s*(?:inputs\.[a-zA-Z0-9_-]+|github\.event\.(?:issue|pull_request|comment|discussion|review|head_commit|commits|workflow_run)\.[a-zA-Z0-9_.\[\]'"]+|github\.(?:head_ref|base_ref))\s*\}\}/.test(
      text
    )
  ) {
    push(
      'GHA-001',
      lineIdx,
      text.indexOf('${{') + 1,
      rawLine,
      'Pass untrusted ${{ ... }} values through a step env: variable and quote "$VAR" inside run: to prevent shell injection.'
    );
  }
  if (
    /(?:\b(?:curl|wget)\b[^\r\n|]{0,160}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?|node)\b|\b(?:iwr|irm|Invoke-WebRequest)\b[^\r\n|]{0,160}\|\s*(?:iex|Invoke-Expression)\b)/i.test(
      text
    )
  ) {
    push(
      'GHA-005',
      lineIdx,
      1,
      rawLine,
      'Download pinned release artifacts and verify SHA-256 checksums instead of piping remote scripts directly into a shell.'
    );
  }
  if (/\b(?:echo|printf|printenv)\b[^\r\n]*\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}/i.test(text)) {
    push(
      'GHA-007',
      lineIdx,
      1,
      rawLine,
      'Never print or echo secrets in workflow commands or logs; pass them strictly to the tool via env:.'
    );
  }
}
