// STATUS: DIAMANT VGT SUPREME
// Zero-dependency loopback client for GeDefense Windows V7 Agent Leases (max 12h, zero MCP).
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const ALLOWED_ORIGINS = new Set(['http://127.0.0.1:17831', 'http://localhost:17831']);
const LEASE_SCHEMA = 'vgt-agent-lease-v1';
const TOKEN_PREFIX = 'vgtal1.';
const MAX_TTL_MS = 12 * 60 * 60 * 1000;

function fail(message, code = 1) {
  process.stderr.write(`gedefense-client: ${message}\n`);
  process.exit(code);
}

function parseArgs(argv) {
  let leasePath = process.env.VGT_AGENT_LEASE_FILE || '';
  const positional = [];
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--lease') {
      leasePath = argv[i + 1] || '';
      i += 1;
      continue;
    }
    positional.push(argv[i]);
  }
  return {leasePath, positional};
}

export function validateLeaseDocument(doc, nowMs = Date.now()) {
  if (!doc || typeof doc !== 'object') throw new Error('lease document must be JSON object');
  if (doc.schema !== LEASE_SCHEMA) throw new Error(`unsupported lease schema: ${String(doc.schema)}`);
  if (doc.product !== 'gedefense-windows') throw new Error(`unexpected product: ${String(doc.product)}`);
  const endpoint = String(doc.endpoint || 'http://127.0.0.1:17831').replace(/\/+$/, '');
  if (!ALLOWED_ORIGINS.has(endpoint)) {
    throw new Error(`refusing non-loopback endpoint: ${endpoint}`);
  }
  const token = String(doc.token || '');
  if (!token.startsWith(TOKEN_PREFIX)) throw new Error('invalid agent lease token format');
  const issuedMs = Date.parse(String(doc.issued_at || ''));
  const expiresMs = Date.parse(String(doc.expires_at || ''));
  if (!Number.isFinite(issuedMs) || !Number.isFinite(expiresMs)) {
    throw new Error('invalid issued_at / expires_at timestamp');
  }
  if (expiresMs - issuedMs > MAX_TTL_MS || expiresMs <= issuedMs) {
    throw new Error('lease lifetime violates 12-hour maximum');
  }
  if (nowMs >= expiresMs) {
    throw new Error('agent lease has expired (12h window ended) — grant a new lease in GeDefense V7');
  }
  return {endpoint, token, expiresMs, client: String(doc.client || ''), scopes: Array.isArray(doc.scopes) ? doc.scopes : []};
}

export function validateApiPath(apiPath) {
  if (typeof apiPath !== 'string' || !apiPath.startsWith('/api/v1/')) {
    throw new Error('API path must start with /api/v1/');
  }
  if (apiPath.includes('..') || apiPath.includes('://') || apiPath.startsWith('//')) {
    throw new Error('invalid API path');
  }
  return apiPath;
}

export async function sendLeaseRequest(lease, method, apiPath, bodyText) {
  const safePath = validateApiPath(apiPath);
  const url = `${lease.endpoint}${safePath}`;
  const headers = {
    Accept: 'application/json',
    'X-VGT-Agent-Lease': lease.token,
  };
  const upper = String(method || 'GET').toUpperCase();
  if (upper !== 'GET' && upper !== 'HEAD') {
    headers['Content-Type'] = 'application/json';
    headers['X-VGT-Request-ID'] = crypto.randomUUID();
  }
  const response = await fetch(url, {
    method: upper,
    headers,
    body: upper === 'GET' || upper === 'HEAD' ? undefined : (bodyText ?? '{}'),
    redirect: 'error',
    signal: AbortSignal.timeout(30_000),
  });
  const text = await response.text();
  return {status: response.status, ok: response.ok, body: text};
}

async function main() {
  const {leasePath, positional} = parseArgs(process.argv.slice(2));
  const [command, apiPath, rawBody] = positional;
  if (!command || !['status', 'get', 'post'].includes(command)) {
    fail('usage: node gedefense_client.mjs <status|get|post> [api-path] [json-body] --lease <file.vgt-agent.json>');
  }
  if (!leasePath) {
    fail('missing lease file (--lease <file.vgt-agent.json> or VGT_AGENT_LEASE_FILE)');
  }
  const resolved = path.resolve(leasePath);
  let doc;
  try {
    doc = JSON.parse(fs.readFileSync(resolved, 'utf8'));
  } catch (err) {
    fail(`cannot read lease file: ${err.message}`);
  }
  let lease;
  try {
    lease = validateLeaseDocument(doc);
  } catch (err) {
    fail(err.message, 2);
  }

  let res;
  try {
    if (command === 'status') {
      res = await sendLeaseRequest(lease, 'GET', '/api/v1/session/state');
    } else if (command === 'get') {
      res = await sendLeaseRequest(lease, 'GET', apiPath);
    } else {
      if (rawBody !== undefined) JSON.parse(rawBody);
      res = await sendLeaseRequest(lease, 'POST', apiPath, rawBody ?? '{}');
    }
  } catch (err) {
    fail(`request failed: ${err.message}`, 3);
  }
  process.stdout.write(`${res.body}\n`);
  if (!res.ok) process.exit(res.status === 401 || res.status === 403 ? 4 : 5);
}

const isEntrypoint = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'));
if (isEntrypoint) {
  await main();
}
