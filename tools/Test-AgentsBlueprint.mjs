// STATUS: DIAMANT VGT SUPREME
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  AGENT_DEFAULT_VERSION,
  buildAgentStarterPrompt,
  buildWindowsAgentsMarkdown,
  sanitizeAgentLines,
} from '../src/GeDefense/windows/internal/server/web/agents-blueprint.js';
import {
  validateApiPath,
  validateLeaseDocument,
} from '../extensions/antigravity/scripts/gedefense_client.mjs';

test('sanitizeAgentLines strips control chars, backticks, duplicates and caps length', () => {
  const dirty = [
    '  C:\\Users\\Dev\\Projects`rm -rf`\r\n',
    'C:\\Users\\Dev\\Projects`rm -rf`',
    '',
    'D:\\Workspaces\\Go\x00Bin',
  ];
  const out = sanitizeAgentLines(dirty);
  assert.deepEqual(out, ['C:\\Users\\Dev\\Projectsrm -rf', 'D:\\Workspaces\\Go Bin']);
});

test('buildWindowsAgentsMarkdown generates tailored Windows 7.0.0 blueprint without external AI APIs or MCP', () => {
  const md = buildWindowsAgentsMarkdown({
    profile: 'developer',
    profileLabel: 'ENTWICKLER / BUILD',
    targetProfile: 'EnterpriseBalanced',
    titanMode: 'STRICT',
    autoQuarantine: false,
    devRoots: ['C:\\Dev\\RepoA'],
    ownerProcesses: ['C:\\Program Files\\Go\\bin\\go.exe'],
    version: AGENT_DEFAULT_VERSION,
    platform: 'Windows 11 Pro',
    posture: {
      protectionMode: 'guarded',
      protectionHealth: 'VERIFIED',
      defender: true,
      cfa: true,
    },
  });

  assert.equal(AGENT_DEFAULT_VERSION, '7.0.0');
  assert.match(md, /GeDefense Windows 7\.0\.0/);
  assert.match(md, /Zero Remote AI API/);
  assert.match(md, /ML-DSA-87/);
  assert.match(md, /X-VGT-Agent-Lease/);
  assert.match(md, /http:\/\/127\.0\.0\.1:17831/);
  assert.match(md, /C:\\Dev\\RepoA/);
  assert.match(md, /C:\\Program Files\\Go\\bin\\go\.exe/);
  assert.match(md, /"autoQuarantine": false/);
  assert.match(md, /GET \/api\/v1\/mhx\/symbiosis/);
  assert.match(md, /RESUME CONTAINED PROCESS/);
  assert.match(md, /ADD DEVELOPMENT ROOT/);
  assert.doesNotMatch(md, /https?:\/\/(?!127\.0\.0\.1)/i);
  assert.doesNotMatch(md, /openai\.com|anthropic\.com|generativelanguage\.googleapis\.com/i);
});

test('buildWindowsAgentsMarkdown warns before Isolation RDP/USB lockouts on server profile', () => {
  const md = buildWindowsAgentsMarkdown({
    profile: 'server',
    profileLabel: 'SERVER / HOCHRISIKO',
    targetProfile: 'Isolation',
    titanMode: 'STRICT',
    autoQuarantine: true,
  });
  assert.match(md, /"profile": "Isolation"/);
  assert.match(md, /"autoQuarantine": true/);
  assert.match(md, /USB-Massenspeicher und RDP/);
});

test('buildAgentStarterPrompt avoids hardcoded secrets and mentions 12h lease', () => {
  const prompt = buildAgentStarterPrompt({profile: 'gamer', profileTitle: 'GAMING / WORKSTATION', version: '7.0.0'});
  assert.match(prompt, /AGENTS\.md/);
  assert.match(prompt, /7\.0\.0/);
  assert.match(prompt, /12h-Agent-Lease/);
  assert.match(prompt, /http:\/\/127\.0\.0\.1:17831/);
  assert.doesNotMatch(prompt, /dashboard\.token=[A-Za-z0-9]/);
});

test('agent lease client enforces loopback, 12h cap, expiry, and safe API paths', () => {
  const now = Date.parse('2026-12-25T16:00:00Z');
  const valid = {
    schema: 'vgt-agent-lease-v1',
    product: 'gedefense-windows',
    endpoint: 'http://127.0.0.1:17831',
    token: 'vgtal1.0123456789abcdef.abcdefghijklmnopqrstuvwxyz0123456789ABCDEF',
    issued_at: '2026-12-25T15:00:00Z',
    expires_at: '2026-12-26T03:00:00Z',
    client: 'antigravity',
    scopes: ['read'],
  };
  assert.equal(validateLeaseDocument(valid, now).client, 'antigravity');
  assert.throws(() => validateLeaseDocument({...valid, endpoint: 'https://example.com:17831'}, now), /non-loopback/);
  assert.throws(() => validateLeaseDocument({...valid, expires_at: '2026-12-26T03:01:00Z'}, now), /12-hour maximum/);
  assert.throws(() => validateLeaseDocument(valid, Date.parse('2026-12-26T03:00:00Z')), /expired/);
  assert.equal(validateApiPath('/api/v1/status'), '/api/v1/status');
  assert.throws(() => validateApiPath('/api/v1/../admin'), /invalid API path/);
  assert.throws(() => validateApiPath('http://evil.local/api/v1/status'), /must start with/);
});
