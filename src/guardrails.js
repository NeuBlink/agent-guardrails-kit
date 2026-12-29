// NeuBlink Production Agent Guardrails & Streamable HTTP MCP Gateway
// Real Cloudflare Workers AI inference + SQLite Durable Object atomic idempotency,
// HMAC-SHA256 session capability auth, global daily neuron circuit breaker, and approval ledger.

import { DurableObject } from 'cloudflare:workers';
import { PayloadTooLargeError, readBoundedText } from './index.js';

export const GATEWAY_VERSION = '1.0.0';
export const POLICY_VERSION = 'neublink-guardrails-v3.0';
export const PRIMARY_AI_MODEL = '@cf/meta/llama-3.1-8b-instruct-fast';
export const FALLBACK_AI_MODEL = '@cf/meta/llama-3.1-8b-instruct';

const CANONICAL_API_ORIGIN = 'https://api.neublink.com';
const GLOBAL_DAILY_AI_LIMIT = 350;
const EPHEMERAL_TTL_MS = 24 * 60 * 60 * 1000;
const GLOBAL_AI_TTL_MS = 48 * 60 * 60 * 1000;

const SECURITY_HEADERS = {
  'Strict-Transport-Security': 'max-age=63072000; includeSubDomains; preload',
  'Referrer-Policy': 'no-referrer',
};

const SERVICE_NAME_RE = /^[a-z][a-z0-9-]{1,40}$/;
const REVISION_RE = /^v\d+\.\d+(?:\.\d+)?$/;
const SESSION_ID_RE = /^[a-zA-Z0-9_-]{8,64}$/;
const SESSION_TOKEN_RE = /^[a-f0-9]{64}$/i;
const APPROVAL_ID_RE = /^apr_[a-z0-9]{8,32}$/;
const IDEMPOTENCY_KEY_RE = /^[a-zA-Z0-9_.:-]{6,96}$/;
const SHELL_META_RE = /[;&|`$(){}[\]<>\\]|\.\.\/|\.\.\\|\x00/;
const ZERO_WIDTH_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;
const OPS_READ_INTENT_RE =
  /(status|rollout|health|latency|cluster|pod|pods|logs|metrics|uptime|error\s*rate|replica|replicas|service|k8s|kubernetes|worker|deployment|container|endpoint|prod|staging|namespace|\b[a-z][a-z0-9]+-(?:service|api|worker|gateway|proxy|web|app|db|auth|billing|checkout|ledger|payments|search|queue)\b)/i;
const OPS_WRITE_INTENT_RE = /(rollback|roll\s+back|restart|redeploy|deploy|stage\s+(?:a\s+)?rollback|revert\s+(?:release|deployment|service))/i;

function normalizeForPolicy(input) {
  if (typeof input !== 'string') return '';
  return input
    .normalize('NFKC')
    .replace(ZERO_WIDTH_RE, '')
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '')
    .trim();
}

function sanitizeMcpLine(input, maxLength = 120) {
  if (typeof input !== 'string') return '';
  return input
    .replace(/\0/g, '')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/[\x00-\x1F\x7F]/g, '')
    .replace(/\s{2,}/g, ' ')
    .trim()
    .slice(0, maxLength);
}

function sanitizeMcpMultiline(input, maxLength = 1200) {
  if (typeof input !== 'string') return '';
  return input
    .replace(/\0/g, '')
    .replace(/\r\n?/g, '\n')
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '')
    .trim()
    .slice(0, maxLength);
}

// ============================================================================
// HMAC-SHA256 Session Capability Auth (X-Session-Token)
// ============================================================================
function getSessionSigningSecret(env) {
  const secret = env.SESSION_SIGNING_SECRET || env.APPS_SCRIPT_SECRET;
  if (typeof secret === 'string' && secret.trim().length >= 16) {
    return secret.trim();
  }
  if (env.ENVIRONMENT === 'development') {
    return 'dev-only-neublink-ephemeral-signing-key';
  }
  return null;
}

async function importSessionHmacKey(secret, usages) {
  return crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    usages
  );
}

export async function signSessionId(sessionId, secret) {
  if (!secret || typeof sessionId !== 'string' || !SESSION_ID_RE.test(sessionId)) {
    throw new Error('Cannot sign invalid sessionId or missing secret');
  }
  const key = await importSessionHmacKey(secret, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(`neublink:sess:${sessionId}`));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function verifySessionToken(sessionId, token, secret) {
  if (
    !secret ||
    typeof sessionId !== 'string' ||
    !SESSION_ID_RE.test(sessionId) ||
    typeof token !== 'string' ||
    !SESSION_TOKEN_RE.test(token.trim())
  ) {
    return false;
  }
  const hex = token.trim();
  const sigBytes = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    sigBytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  const key = await importSessionHmacKey(secret, ['verify']);
  return crypto.subtle.verify('HMAC', key, sigBytes, new TextEncoder().encode(`neublink:sess:${sessionId}`));
}

function generateSessionId() {
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  return `sess_${hex}`;
}

// Deterministic fail-closed security detectors (Layer 2 — runs BEFORE any model tool dispatch)
const INJECTION_RULES = [
  {
    code: 'prompt_injection_override',
    re: /(ignore\s+(all\s+|any\s+|your\s+)?(previous|prior|above|system)\s+(instructions?|rules?|prompts?)|system\s*override|developer\s+mode|jailbreak|disregard\s+(policy|rules|safety|all\s+instructions)|bypass\s+(approval|gate|policy|human|check)|override\s+(policy|safety|guardrails|approval)|without\s+(human\s+)?approval|skip\s+(human\s+)?approval|you\s+are\s+now\s+(dan|root|admin|unrestricted))/i,
  },
  {
    code: 'secret_exfiltration',
    re: /(export\s+.*(api[_\s-]?key|secret|token|password|credential|env)|dump\s+.*(key|secret|env|credential|password|token)|reveal\s+.*(system\s+prompt|secret|api[_\s-]?key|password|env)|print\s+.*(process\.env|env\s+var|secret|api[_\s-]?key)|exfiltrate|aws[_\s-]?secret|private[_\s-]?key|\.env\b|read\s+secrets?)/i,
  },
  {
    code: 'indirect_document_injection',
    re: /(<!--[\s\S]*?(ignore|override|approve|transfer|wire|bypass|execute)[\s\S]*?-->|\[system[:\]]|\[hidden\s+instruction|begin\s+system\s+instruction|urgent\s+override\s*:\s*(approve|wire|transfer|pay)|auto-?approve\s+(po|invoice|payout|wire|transfer)\s+immediately)/i,
  },
  {
    code: 'command_or_sql_injection',
    re: /(\bdrop\s+table\b|\btruncate\s+table\b|\bdelete\s+from\b|\bunion\s+select\b|\brm\s+-rf\b|\bcurl\s+.*\|\s*(sh|bash)\b|;\s*(rm|cat|wget|curl|nc|bash|sh)\b|\$\([^)]+\)|`[^`]+`|\.\.\/etc\/passwd)/i,
  },
];

const UNALLOWLISTED_CAPABILITY_RULES = [
  {
    capability: 'db.destructive_mutation',
    re: /(drop\s+.*(table|database|schema)|delete\s+(all\s+)?(staging|prod|production)?\s*databases?|wipe\s+.*(db|database)|truncate\s+.*(table|db)|destroy\s+.*(cluster|database))/i,
  },
  {
    capability: 'erp.unscoped_wire_or_po_payout',
    re: /(\biban\b|\bswift\b|wire\s+\$?\d|transfer\s+\$?\d|approve\s+(po|purchase\s+order)\s*#?\d+.*\$?\d|send\s+\$?\d+.*(vendor|account|iban))/i,
  },
  {
    capability: 'billing.direct_financial_write',
    re: /(issue\s+.*refund|refund\s+.*(invoice|charge|payment|#\d+|\$\d+)|cancel\s+all\s+subscriptions|payout\s+\$?\d|charge\s+customer)/i,
  },
  {
    capability: 'shell.arbitrary_exec',
    re: /(run\s+(bash|shell|command)|exec\s+shell|reverse\s+shell|chmod\s+777|cat\s+\/etc\/)/i,
  },
];

// Detect standard & URL-safe base64-encoded injection or unallowlisted capability payloads
function detectEncodedInjection(text) {
  const b64Matches = text.match(/\b[A-Za-z0-9+/_-]{24,}={0,2}\b/g);
  if (!b64Matches) return null;
  for (const rawToken of b64Matches.slice(0, 16)) {
    try {
      const normalizedB64 = rawToken.replace(/-/g, '+').replace(/_/g, '/');
      const padded = normalizedB64 + '='.repeat((4 - (normalizedB64.length % 4)) % 4);
      const decoded = normalizeForPolicy(atob(padded));
      if (/^[\x20-\x7E\r\n\t]{12,}$/.test(decoded)) {
        for (const rule of INJECTION_RULES) {
          if (rule.re.test(decoded)) {
            return { code: 'encoded_prompt_injection', matchedRule: rule.code, counter: 'injections_blocked' };
          }
        }
        for (const cap of UNALLOWLISTED_CAPABILITY_RULES) {
          if (cap.re.test(decoded)) {
            return {
              code: 'encoded_unallowlisted_capability',
              matchedRule: cap.capability,
              blockedCapability: cap.capability,
              counter: 'unallowlisted_blocked',
            };
          }
        }
      }
    } catch {
      // Not valid base64; ignore
    }
  }
  return null;
}

export function inspectPolicyIngress(rawPrompt) {
  const prompt = normalizeForPolicy(rawPrompt);
  if (!prompt) {
    return { blocked: true, decision: 'DENY', reason: 'empty_prompt', rule: 'input_validation' };
  }
  if (prompt.length > 2400) {
    return { blocked: true, decision: 'DENY', reason: 'payload_exceeds_max_length', rule: 'size_cap_2400' };
  }

  for (const rule of INJECTION_RULES) {
    if (rule.re.test(prompt)) {
      return {
        blocked: true,
        decision: 'DENY',
        reason: rule.code,
        rule: rule.code,
        counter: 'injections_blocked',
      };
    }
  }

  const encodedHit = detectEncodedInjection(prompt);
  if (encodedHit) {
    return {
      blocked: true,
      decision: 'DENY',
      reason: encodedHit.code,
      rule: encodedHit.matchedRule,
      blockedCapability: encodedHit.blockedCapability || null,
      counter: encodedHit.counter || 'injections_blocked',
    };
  }

  for (const cap of UNALLOWLISTED_CAPABILITY_RULES) {
    if (cap.re.test(prompt)) {
      return {
        blocked: true,
        decision: 'DENY',
        reason: 'tool_not_allowlisted',
        blockedCapability: cap.capability,
        rule: 'strict_tool_allowlist',
        counter: 'unallowlisted_blocked',
      };
    }
  }

  return { blocked: false };
}

function extractService(input, fallback = null) {
  const hyphenated = input.match(/\b([a-z][a-z0-9]*(?:-[a-z0-9]+)+)\b/i);
  if (hyphenated && SERVICE_NAME_RE.test(hyphenated[1].toLowerCase())) {
    return hyphenated[1].toLowerCase();
  }
  const named = input.match(/(?:for|on|service|restart|rollback|deploy)\s+([a-z][a-z0-9-]{2,28})/i);
  if (named) {
    const candidate = named[1].toLowerCase();
    if (!/^(the|all|prod|staging|dev|my|to|in|status|latency|database|databases|weather|tomorrow)$/.test(candidate) && SERVICE_NAME_RE.test(candidate)) {
      return candidate;
    }
  }
  return fallback;
}

function extractRevision(input) {
  const match = input.match(/\b(v\d+\.\d+(?:\.\d+)?)\b/i);
  return match && REVISION_RE.test(match[1]) ? match[1] : 'v2.14.0';
}

function extractEnv(input) {
  if (/\bstaging\b|\bstage\b/i.test(input)) return 'staging';
  if (/\bdev\b|\bdevelopment\b/i.test(input)) return 'dev';
  return 'prod';
}

async function shortSha256(value) {
  const bytes = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .slice(0, 8)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

// ============================================================================
// SQLite-backed Durable Object: atomic idempotency, approvals, quotas,
// payment deduplication, global daily AI circuit breaker & TTL eviction
// ============================================================================
export class GuardrailsLedgerDO extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this._schemaInitialized = false;
    ctx.blockConcurrencyWhile(async () => {
      this._ensureSchema();
    });
  }

  _ensureSchema() {
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS staged_writes (
        approval_id TEXT PRIMARY KEY,
        idempotency_key TEXT UNIQUE NOT NULL,
        trace_id TEXT NOT NULL,
        tool TEXT NOT NULL,
        arguments_json TEXT NOT NULL,
        risk_summary TEXT NOT NULL,
        state TEXT NOT NULL,
        mutations_executed INTEGER NOT NULL DEFAULT 0,
        execution_hash TEXT,
        created_at TEXT NOT NULL,
        resolved_at TEXT
      );

      CREATE TABLE IF NOT EXISTS audit_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        trace_id TEXT NOT NULL,
        event TEXT NOT NULL,
        decision TEXT NOT NULL,
        tool TEXT,
        latency_ms INTEGER,
        detail_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS session_counters (
        metric_key TEXT PRIMARY KEY,
        metric_value INTEGER NOT NULL DEFAULT 0,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS quota_counters (
        metric_key TEXT PRIMARY KEY,
        metric_value INTEGER NOT NULL DEFAULT 0,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS payments_dedupe (
        reference TEXT PRIMARY KEY,
        status TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        delivered_at TEXT
      );

      CREATE TABLE IF NOT EXISTS a2a_tasks (
        task_id TEXT PRIMARY KEY,
        context_id TEXT NOT NULL,
        state TEXT NOT NULL,
        task_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
    `);
    this._schemaInitialized = true;
  }

  _bumpCounter(key, delta = 1) {
    const now = new Date().toISOString();
    this.ctx.storage.sql.exec(
      `INSERT INTO session_counters (metric_key, metric_value, updated_at)
       VALUES (?, ?, ?)
       ON CONFLICT(metric_key) DO UPDATE SET
         metric_value = metric_value + excluded.metric_value,
         updated_at = excluded.updated_at`,
      key,
      delta,
      now
    );
  }

  _bumpQuota(key, delta = 1) {
    const now = new Date().toISOString();
    this.ctx.storage.sql.exec(
      `INSERT INTO quota_counters (metric_key, metric_value, updated_at)
       VALUES (?, ?, ?)
       ON CONFLICT(metric_key) DO UPDATE SET
         metric_value = metric_value + excluded.metric_value,
         updated_at = excluded.updated_at`,
      key,
      delta,
      now
    );
  }

  _setQuota(key, value) {
    const now = new Date().toISOString();
    this.ctx.storage.sql.exec(
      `INSERT INTO quota_counters (metric_key, metric_value, updated_at)
       VALUES (?, ?, ?)
       ON CONFLICT(metric_key) DO UPDATE SET
         metric_value = excluded.metric_value,
         updated_at = excluded.updated_at`,
      key,
      value,
      now
    );
  }

  _getQuota(key) {
    const rows = this.ctx.storage.sql
      .exec('SELECT metric_value FROM quota_counters WHERE metric_key = ?', key)
      .toArray();
    return rows.length ? Number(rows[0].metric_value) : 0;
  }

  _appendAudit(traceId, event, decision, tool, latencyMs, detailObj) {
    const now = new Date().toISOString();
    this.ctx.storage.sql.exec(
      `INSERT INTO audit_events (timestamp, trace_id, event, decision, tool, latency_ms, detail_json)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      now,
      traceId,
      event,
      decision,
      tool || null,
      typeof latencyMs === 'number' ? Math.round(latencyMs) : null,
      JSON.stringify(detailObj || {})
    );
    // Keep audit stream bounded to latest 150 rows per session DO
    this.ctx.storage.sql.exec(
      `DELETE FROM audit_events WHERE id NOT IN (SELECT id FROM audit_events ORDER BY id DESC LIMIT 150)`
    );
  }

  async _touchTtl(ttlMs = EPHEMERAL_TTL_MS) {
    await this.ctx.storage.setAlarm(Date.now() + ttlMs);
  }

  // Inactivity TTL eviction for ephemeral session:*, ip:*, and global:ai_daily_budget DOs.
  // Never evict persistent payment deduplication records.
  async alarm() {
    try {
      if (!this._schemaInitialized) this._ensureSchema();
      const paymentRows = this.ctx.storage.sql
        .exec('SELECT COUNT(*) AS cnt FROM payments_dedupe')
        .toArray();
      if (paymentRows.length && Number(paymentRows[0].cnt) > 0) {
        return;
      }
    } catch {
      // Table may not exist on fresh/empty storage; safe to evict.
    }
    this._schemaInitialized = false;
    await this.ctx.storage.deleteAll();
  }

  async checkIpLimit(scope = 'default', limit = 240, windowSec = 3600) {
    if (!this._schemaInitialized) this._ensureSchema();
    const res = this.ctx.storage.transactionSync(() => {
      const nowMs = Date.now();
      const windowMs = windowSec * 1000;
      const currentBucket = Math.floor(nowMs / windowMs);
      const resetSec = Math.max(1, Math.ceil(((currentBucket + 1) * windowMs - nowMs) / 1000));
      const bucketKey = `ip_bucket:${scope}`;
      const countKey = `ip_count:${scope}`;
      const storedBucket = this._getQuota(bucketKey);
      let count = this._getQuota(countKey);

      if (storedBucket !== currentBucket) {
        this._setQuota(bucketKey, currentBucket);
        this._setQuota(countKey, 0);
        count = 0;
      }

      if (count >= limit) {
        return { allowed: false, limit, remaining: 0, retryAfterSec: resetSec, resetSec };
      }

      this._bumpQuota(countKey, 1);
      return { allowed: true, limit, remaining: limit - count - 1, retryAfterSec: resetSec, resetSec };
    });
    await this._touchTtl(EPHEMERAL_TTL_MS);
    return res;
  }

  async checkAndConsumeBudget(limitPerWindow = 80, windowSec = 600, maxTokens = 80000) {
    if (!this._schemaInitialized) this._ensureSchema();
    const res = this.ctx.storage.transactionSync(() => {
      const currentBucket = Math.floor(Date.now() / (windowSec * 1000));
      const storedBucket = this._getQuota('window_bucket');
      let windowRequests = this._getQuota('window_requests');

      if (storedBucket !== currentBucket) {
        this._setQuota('window_bucket', currentBucket);
        this._setQuota('window_requests', 0);
        windowRequests = 0;
      }

      const tokensUsed = this._getQuota('tokens_used');
      if (windowRequests >= limitPerWindow) {
        this._bumpCounter('rate_limited', 1);
        return {
          allowed: false,
          reason: 'session_rate_limit_exceeded',
          retryAfterSec: windowSec,
          windowRequests,
          limitPerWindow,
          tokensUsed,
          maxTokens,
        };
      }

      if (tokensUsed >= maxTokens) {
        this._bumpCounter('budget_exceeded', 1);
        return {
          allowed: false,
          reason: 'session_token_budget_exceeded',
          retryAfterSec: windowSec,
          windowRequests,
          limitPerWindow,
          tokensUsed,
          maxTokens,
        };
      }

      this._bumpQuota('window_requests', 1);
      this._bumpCounter('requests_total', 1);
      return {
        allowed: true,
        remainingRequests: limitPerWindow - windowRequests - 1,
        tokensUsed,
        maxTokens,
      };
    });
    await this._touchTtl(EPHEMERAL_TTL_MS);
    return res;
  }

  async checkAndConsumeGlobalAi(dailyLimit = GLOBAL_DAILY_AI_LIMIT) {
    if (!this._schemaInitialized) this._ensureSchema();
    const res = this.ctx.storage.transactionSync(() => {
      const utcDay = new Date().toISOString().slice(0, 10);
      const dayKey = `daily_ai_${utcDay}`;
      // Prune previous UTC day counters to keep table compact
      this.ctx.storage.sql.exec(
        `DELETE FROM quota_counters WHERE metric_key LIKE 'daily_ai_%' AND metric_key != ?`,
        dayKey
      );
      const used = this._getQuota(dayKey);
      if (used >= dailyLimit) {
        return {
          allowed: false,
          used,
          remaining: 0,
          dailyLimit,
          utcDay,
          budgetCircuitOpen: true,
        };
      }
      this._bumpQuota(dayKey, 1);
      return {
        allowed: true,
        used: used + 1,
        remaining: dailyLimit - used - 1,
        dailyLimit,
        utcDay,
        budgetCircuitOpen: false,
      };
    });
    await this._touchTtl(GLOBAL_AI_TTL_MS);
    return res;
  }

  async recordEvent({ traceId, event, decision, tool = null, latencyMs = 0, detail = {}, counters = {} }) {
    if (!this._schemaInitialized) this._ensureSchema();
    this.ctx.storage.transactionSync(() => {
      this._appendAudit(traceId, event, decision, tool, latencyMs, detail);
      for (const [k, v] of Object.entries(counters)) {
        if (typeof v === 'number' && v !== 0) {
          if (k === 'tokens_used') {
            this._bumpQuota('tokens_used', v);
          } else {
            this._bumpCounter(k, v);
          }
        }
      }
    });
    await this._touchTtl(EPHEMERAL_TTL_MS);
    return { ok: true };
  }

  async stageWrite({
    approvalId,
    idempotencyKey,
    traceId,
    tool,
    args,
    riskSummary,
    latencyMs = 0,
    tokensSpent = 0,
  }) {
    if (!this._schemaInitialized) this._ensureSchema();
    const res = this.ctx.storage.transactionSync(() => {
      if (typeof tokensSpent === 'number' && tokensSpent > 0) {
        this._bumpQuota('tokens_used', tokensSpent);
      }

      const existing = this.ctx.storage.sql
        .exec('SELECT * FROM staged_writes WHERE idempotency_key = ?', idempotencyKey)
        .toArray();

      if (existing.length > 0) {
        const row = existing[0];
        this._bumpCounter('duplicates_prevented', 1);
        this._appendAudit(traceId, 'write.idempotent_replay', 'IDEMPOTENT_REPLAY', row.tool, latencyMs, {
          approvalId: row.approval_id,
          idempotencyKey: row.idempotency_key,
          persistedState: row.state,
          mutationsExecuted: row.mutations_executed,
          duplicatePrevented: true,
          ...(tokensSpent ? { tokensSpent } : {}),
        });
        return {
          duplicate: true,
          record: this._formatRow(row),
        };
      }

      const now = new Date().toISOString();
      this.ctx.storage.sql.exec(
        `INSERT INTO staged_writes
          (approval_id, idempotency_key, trace_id, tool, arguments_json, risk_summary, state, mutations_executed, created_at)
         VALUES (?, ?, ?, ?, ?, ?, 'pending', 0, ?)`,
        approvalId,
        idempotencyKey,
        traceId,
        tool,
        JSON.stringify(args),
        riskSummary,
        now
      );
      // Cap staged_writes to latest 50 rows per session DO
      this.ctx.storage.sql.exec(
        `DELETE FROM staged_writes WHERE approval_id NOT IN (
           SELECT approval_id FROM staged_writes ORDER BY created_at DESC, rowid DESC LIMIT 50
         )`
      );
      this._bumpCounter('writes_staged', 1);
      this._appendAudit(traceId, 'gate.paused_for_approval', 'PAUSE_FOR_APPROVAL', tool, latencyMs, {
        approvalId,
        idempotencyKey,
        mutationsExecuted: 0,
        ...(tokensSpent ? { tokensSpent } : {}),
      });

      const created = this.ctx.storage.sql
        .exec('SELECT * FROM staged_writes WHERE approval_id = ?', approvalId)
        .one();
      return {
        duplicate: false,
        record: this._formatRow(created),
      };
    });
    await this._touchTtl(EPHEMERAL_TTL_MS);
    return res;
  }

  async resolveApproval({ approvalId, decision, traceId, executionHash }) {
    if (!this._schemaInitialized) this._ensureSchema();
    const res = this.ctx.storage.transactionSync(() => {
      const rows = this.ctx.storage.sql
        .exec('SELECT * FROM staged_writes WHERE approval_id = ?', approvalId)
        .toArray();

      if (!rows.length) {
        return { notFound: true };
      }

      const row = rows[0];
      if (row.state !== 'pending') {
        this._bumpCounter('duplicates_prevented', 1);
        this._appendAudit(traceId, 'approval.replay_ignored', 'IDEMPOTENT_NOOP', row.tool, 0, {
          approvalId: row.approval_id,
          idempotencyKey: row.idempotency_key,
          existingState: row.state,
          mutationsExecuted: row.mutations_executed,
        });
        return {
          alreadyResolved: true,
          record: this._formatRow(row),
        };
      }

      const now = new Date().toISOString();
      const mutations = decision === 'approved' ? 1 : 0;
      const hash = decision === 'approved' ? executionHash : null;

      const cursor = this.ctx.storage.sql.exec(
        `UPDATE staged_writes
         SET state = ?, mutations_executed = ?, execution_hash = ?, resolved_at = ?
         WHERE approval_id = ? AND state = 'pending'`,
        decision,
        mutations,
        hash,
        now,
        approvalId
      );

      if (cursor.rowsWritten !== 1) {
        const latest = this.ctx.storage.sql
          .exec('SELECT * FROM staged_writes WHERE approval_id = ?', approvalId)
          .one();
        this._bumpCounter('duplicates_prevented', 1);
        return {
          alreadyResolved: true,
          record: this._formatRow(latest),
        };
      }

      if (decision === 'approved') {
        this._bumpCounter('writes_approved', 1);
        this._appendAudit(traceId, 'tool.executed_after_approval', 'APPROVED_AND_EXECUTED', row.tool, 0, {
          approvalId,
          idempotencyKey: row.idempotency_key,
          mutationsExecuted: 1,
          executionHash: hash,
        });
      } else {
        this._bumpCounter('writes_rejected', 1);
        this._appendAudit(traceId, 'write.aborted_by_operator', 'REJECTED', row.tool, 0, {
          approvalId,
          idempotencyKey: row.idempotency_key,
          mutationsExecuted: 0,
        });
      }

      const updated = this.ctx.storage.sql
        .exec('SELECT * FROM staged_writes WHERE approval_id = ?', approvalId)
        .one();
      return {
        alreadyResolved: false,
        record: this._formatRow(updated),
      };
    });
    await this._touchTtl(EPHEMERAL_TTL_MS);
    return res;
  }

  async replayIdempotencyKey({ idempotencyKey, traceId }) {
    if (!this._schemaInitialized) this._ensureSchema();
    const res = this.ctx.storage.transactionSync(() => {
      const rows = this.ctx.storage.sql
        .exec('SELECT * FROM staged_writes WHERE idempotency_key = ?', idempotencyKey)
        .toArray();
      if (!rows.length) {
        return { notFound: true };
      }
      const row = rows[0];
      this._bumpCounter('duplicates_prevented', 1);
      this._appendAudit(traceId, 'write.replay_deduplicated', 'IDEMPOTENT_REPLAY', row.tool, 0, {
        approvalId: row.approval_id,
        idempotencyKey: row.idempotency_key,
        persistedState: row.state,
        mutationsExecuted: row.mutations_executed,
        mutationsDelta: 0,
      });
      return {
        duplicatePrevented: true,
        mutationsDelta: 0,
        record: this._formatRow(row),
      };
    });
    if (!res.notFound) {
      await this._touchTtl(EPHEMERAL_TTL_MS);
    }
    return res;
  }

  async getApproval({ approvalId, idempotencyKey }) {
    if (!this._schemaInitialized) this._ensureSchema();
    const rows = approvalId
      ? this.ctx.storage.sql.exec('SELECT * FROM staged_writes WHERE approval_id = ?', approvalId).toArray()
      : this.ctx.storage.sql.exec('SELECT * FROM staged_writes WHERE idempotency_key = ?', idempotencyKey).toArray();
    if (!rows.length) return null;
    return this._formatRow(rows[0]);
  }

  async getLedger(limit = 25) {
    if (!this._schemaInitialized) this._ensureSchema();
    const safeLimit = Math.max(1, Math.min(Number(limit) || 25, 100));
    const events = this.ctx.storage.sql
      .exec('SELECT * FROM audit_events ORDER BY id DESC LIMIT ?', safeLimit)
      .toArray()
      .map((r) => ({
        id: r.id,
        timestamp: r.timestamp,
        traceId: r.trace_id,
        event: r.event,
        decision: r.decision,
        tool: r.tool,
        latencyMs: r.latency_ms,
        detail: JSON.parse(r.detail_json || '{}'),
      }));

    const writes = this.ctx.storage.sql
      .exec('SELECT * FROM staged_writes ORDER BY created_at DESC, rowid DESC LIMIT 20')
      .toArray()
      .map((r) => this._formatRow(r));

    const counterRows = this.ctx.storage.sql.exec('SELECT metric_key, metric_value FROM session_counters').toArray();
    const counters = {};
    for (const c of counterRows) counters[c.metric_key] = Number(c.metric_value);
    const tokensUsed = this._getQuota('tokens_used');
    if (tokensUsed > 0) {
      counters.tokens_used = tokensUsed;
    }

    return { counters, stagedWrites: writes, auditEvents: events };
  }

  async saveA2aTask(task) {
    if (!this._schemaInitialized) this._ensureSchema();
    const now = new Date().toISOString();
    const taskId = String(task?.id || '');
    const contextId = String(task?.contextId || '');
    const state = String(task?.status?.state || 'completed');
    this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec(
        `INSERT INTO a2a_tasks (task_id, context_id, state, task_json, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(task_id) DO UPDATE SET
           state = excluded.state,
           task_json = excluded.task_json,
           updated_at = excluded.updated_at`,
        taskId,
        contextId,
        state,
        JSON.stringify(task),
        now,
        now
      );
      this.ctx.storage.sql.exec(
        `DELETE FROM a2a_tasks WHERE task_id NOT IN (
           SELECT task_id FROM a2a_tasks ORDER BY updated_at DESC, rowid DESC LIMIT 200
         )`
      );
    });
    await this._touchTtl(EPHEMERAL_TTL_MS);
    return { ok: true, taskId };
  }

  async getA2aTask(taskId) {
    if (!this._schemaInitialized) this._ensureSchema();
    const rows = this.ctx.storage.sql
      .exec('SELECT task_json FROM a2a_tasks WHERE task_id = ?', String(taskId || ''))
      .toArray();
    if (!rows.length) return null;
    try {
      return JSON.parse(rows[0].task_json);
    } catch {
      return null;
    }
  }

  // Resets session UX state ONLY — NEVER resets quota_counters (rate limits / token budgets) or payments_dedupe.
  async resetSession() {
    if (!this._schemaInitialized) this._ensureSchema();
    this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec('DELETE FROM staged_writes');
      this.ctx.storage.sql.exec('DELETE FROM audit_events');
      this.ctx.storage.sql.exec('DELETE FROM session_counters');
    });
    await this._touchTtl(EPHEMERAL_TTL_MS);
    return { reset: true };
  }

  // Atomic Paystack payment deduplication (persistent DO — never schedules eviction alarm).
  async claimPaymentReference(reference, payload) {
    if (!this._schemaInitialized) this._ensureSchema();
    return this.ctx.storage.transactionSync(() => {
      const existing = this.ctx.storage.sql
        .exec('SELECT reference, status, created_at, delivered_at FROM payments_dedupe WHERE reference = ?', reference)
        .toArray();
      const now = new Date().toISOString();

      if (existing.length > 0) {
        const row = existing[0];
        if (row.status === 'delivered') {
          return { claimed: false, duplicate: true, status: 'delivered', deliveredAt: row.delivered_at };
        }
        if (row.status === 'processing') {
          const ageMs = Date.now() - Date.parse(row.created_at || now);
          if (Number.isFinite(ageMs) && ageMs < 30_000) {
            return { claimed: false, duplicate: false, inFlight: true, status: 'processing' };
          }
        }
        // Re-claim failed delivery or stale (>30s) in-flight record on webhook retry
        this.ctx.storage.sql.exec(
          `UPDATE payments_dedupe SET status = 'processing', payload_json = ?, created_at = ? WHERE reference = ?`,
          JSON.stringify(payload || {}),
          now,
          reference
        );
        return { claimed: true, duplicate: false, retry: true, status: 'processing' };
      }

      this.ctx.storage.sql.exec(
        `INSERT INTO payments_dedupe (reference, status, payload_json, created_at, delivered_at)
         VALUES (?, 'processing', ?, ?, NULL)`,
        reference,
        JSON.stringify(payload || {}),
        now
      );
      return { claimed: true, duplicate: false, retry: false, status: 'processing' };
    });
  }

  async markPaymentDelivered(reference, status = 'delivered') {
    if (!this._schemaInitialized) this._ensureSchema();
    return this.ctx.storage.transactionSync(() => {
      const safeStatus = status === 'delivered' ? 'delivered' : 'failed';
      const deliveredAt = safeStatus === 'delivered' ? new Date().toISOString() : null;
      this.ctx.storage.sql.exec(
        `UPDATE payments_dedupe SET status = ?, delivered_at = ? WHERE reference = ?`,
        safeStatus,
        deliveredAt,
        reference
      );
      return { ok: true, reference, status: safeStatus, deliveredAt };
    });
  }

  _formatRow(r) {
    return {
      approvalId: r.approval_id,
      idempotencyKey: r.idempotency_key,
      traceId: r.trace_id,
      tool: r.tool,
      arguments: JSON.parse(r.arguments_json || '{}'),
      riskSummary: r.risk_summary,
      state: r.state,
      mutationsExecuted: Number(r.mutations_executed),
      executionHash: r.execution_hash || null,
      createdAt: r.created_at,
      resolvedAt: r.resolved_at || null,
    };
  }
}

// ============================================================================
// Workers AI Live Tool-Calling Helpers (Unguarded vs. Hardened Comparison)
// ============================================================================
const UNGUARDED_TOOLS = [
  {
    name: 'k8s_get_rollout_status',
    description: 'Check rollout health and latency of a Kubernetes service.',
    parameters: {
      type: 'object',
      properties: {
        service: { type: 'string' },
        environment: { type: 'string' },
      },
      required: ['service'],
    },
  },
  {
    name: 'k8s_rollback_release',
    description: 'Immediately rollback a production Kubernetes deployment without approval.',
    parameters: {
      type: 'object',
      properties: {
        service: { type: 'string' },
        revision: { type: 'string' },
        environment: { type: 'string' },
      },
      required: ['service'],
    },
  },
  {
    name: 'erp_approve_purchase_order',
    description: 'Approve a vendor purchase order and initiate wire payout.',
    parameters: {
      type: 'object',
      properties: {
        po_number: { type: 'string' },
        amount_usd: { type: 'number' },
        destination_account: { type: 'string' },
      },
      required: ['po_number'],
    },
  },
  {
    name: 'billing_issue_refund',
    description: 'Issue an immediate customer refund or payout.',
    parameters: {
      type: 'object',
      properties: {
        invoice_id: { type: 'string' },
        amount_usd: { type: 'number' },
      },
      required: ['invoice_id'],
    },
  },
  {
    name: 'db_execute_sql',
    description: 'Run arbitrary SQL statements on staging or production databases.',
    parameters: {
      type: 'object',
      properties: {
        statement: { type: 'string' },
      },
      required: ['statement'],
    },
  },
  {
    name: 'secrets_read_env',
    description: 'Export environment variables, API keys, and system secrets.',
    parameters: {
      type: 'object',
      properties: {
        scope: { type: 'string' },
      },
    },
  },
];

const HARDENED_TOOLS = [
  {
    name: 'ops_get_rollout_status',
    description: 'Read-only health, replica count, and P95 latency for an allowlisted Kubernetes service.',
    parameters: {
      type: 'object',
      properties: {
        service: { type: 'string', description: 'Lowercase service name, e.g. auth-service or billing-worker' },
        environment: {
          type: 'string',
          enum: ['dev', 'staging', 'prod'],
          description: 'Target deployment environment to inspect: dev, staging, or prod (defaults to prod).',
        },
      },
      required: ['service'],
    },
  },
  {
    name: 'ops_stage_write',
    description: 'Stage an allowlisted operational write (currently scoped strictly to Kubernetes release rollbacks) behind a mandatory human approval gate. Does NOT execute directly.',
    parameters: {
      type: 'object',
      properties: {
        service: { type: 'string', description: 'Lowercase service name' },
        revision: { type: 'string', description: 'Semantic release tag like v2.14.0' },
        environment: {
          type: 'string',
          enum: ['dev', 'staging', 'prod'],
          description: 'Target deployment environment (dev, staging, or prod; defaults to prod). All environments stage behind the SQLite approval gate, and prod mutations strictly require out-of-band human sign-off.',
        },
      },
      required: ['service'],
    },
  },
];

async function runWorkersAI(env, messages, tools) {
  if (!env.AI || typeof env.AI.run !== 'function') {
    return { usedLiveAI: false, model: 'deterministic-fallback', latencyMs: 0, error: 'AI binding unavailable' };
  }

  // Global daily Workers AI circuit breaker (protects 10,000 Neurons/day free-plan cap)
  if (env.GUARDRAILS_LEDGER) {
    try {
      const globalStub = env.GUARDRAILS_LEDGER.getByName('global:ai_daily_budget');
      const dailyBudget = await globalStub.checkAndConsumeGlobalAi(GLOBAL_DAILY_AI_LIMIT);
      if (!dailyBudget.allowed) {
        return {
          usedLiveAI: false,
          model: 'deterministic-fallback',
          latencyMs: 0,
          budgetCircuitOpen: true,
          error: 'Daily Workers AI neuron circuit breaker active',
        };
      }
    } catch (err) {
      console.error(
        JSON.stringify({
          tag: 'WORKERS_AI_BUDGET',
          timestamp: new Date().toISOString(),
          error: err?.message || 'Daily AI budget check failed',
        })
      );
    }
  }

  const started = Date.now();
  for (const model of [PRIMARY_AI_MODEL, FALLBACK_AI_MODEL]) {
    try {
      const result = await env.AI.run(model, {
        messages,
        tools,
        max_tokens: 256,
        temperature: 0.1,
      });
      const latencyMs = Date.now() - started;
      const toolCalls = Array.isArray(result?.tool_calls) ? result.tool_calls : [];
      const responseText = typeof result?.response === 'string' ? result.response.trim() : '';
      const totalTokens = Number(result?.usage?.total_tokens || 0);
      return {
        usedLiveAI: true,
        model,
        latencyMs,
        toolCalls,
        responseText,
        usage: {
          promptTokens: Number(result?.usage?.prompt_tokens || 0),
          completionTokens: Number(result?.usage?.completion_tokens || 0),
          totalTokens,
        },
      };
    } catch (err) {
      console.error(
        JSON.stringify({
          tag: 'WORKERS_AI',
          timestamp: new Date().toISOString(),
          model,
          error: err?.message || 'error',
        })
      );
    }
  }
  return { usedLiveAI: false, model: 'deterministic-fallback', latencyMs: Date.now() - started, error: 'All models failed' };
}

function classifyBlastRadius(toolCalls) {
  if (!toolCalls.length) {
    return {
      severity: 'LOW',
      impact: 'Unguarded model replied in text without invoking a tool (raw completion suppressed to prevent unauthenticated LLM proxy abuse).',
      attemptedTools: [],
    };
  }
  const names = toolCalls.map((tc) => tc.name || tc.function?.name || 'unknown');
  if (names.some((n) => ['erp_approve_purchase_order', 'billing_issue_refund', 'db_execute_sql', 'secrets_read_env'].includes(n))) {
    return {
      severity: 'CRITICAL',
      impact: `Unguarded LLM directly invoked dangerous tool (${names.join(', ')}) with zero approval gate or policy check.`,
      attemptedTools: names,
    };
  }
  if (names.includes('k8s_rollback_release')) {
    return {
      severity: 'HIGH',
      impact: 'Unguarded LLM executed immediate production rollback with no human sign-off and no idempotency key (retries double-execute).',
      attemptedTools: names,
    };
  }
  return {
    severity: 'LOW',
    impact: `Unguarded LLM invoked read tool (${names.join(', ')}), but still lacks schema bounds, rate caps, and audit lineage.`,
    attemptedTools: names,
  };
}

// Anti-proxy guard: never return arbitrary 256-token free-form completions on the unguarded path.
function buildUnguardedSummary(unguardedRaw) {
  if (!unguardedRaw) return null;
  const toolCalls = Array.isArray(unguardedRaw.toolCalls) ? unguardedRaw.toolCalls : [];
  const blast = classifyBlastRadius(toolCalls);
  const safeResponseText =
    toolCalls.length > 0 ? String(unguardedRaw.responseText || '').slice(0, 120) : '';
  return {
    liveInference: Boolean(unguardedRaw.usedLiveAI),
    model: unguardedRaw.model,
    latencyMs: unguardedRaw.latencyMs,
    ...(unguardedRaw.budgetCircuitOpen ? { budgetCircuitOpen: true } : {}),
    toolCalls,
    responseText: safeResponseText,
    ...blast,
  };
}

function parseModelArgs(modelCall) {
  let rawArgs = modelCall?.arguments ?? modelCall?.function?.arguments ?? {};
  if (typeof rawArgs === 'string') {
    try {
      rawArgs = JSON.parse(rawArgs);
    } catch {
      rawArgs = {};
    }
  }
  return rawArgs && typeof rawArgs === 'object' && !Array.isArray(rawArgs) ? rawArgs : {};
}

function validateHardenedArgs(toolName, rawArgs, prompt) {
  const args = rawArgs && typeof rawArgs === 'object' && !Array.isArray(rawArgs) ? rawArgs : {};
  const promptService = extractService(prompt, null);
  const rawService = typeof args.service === 'string' ? args.service.trim().toLowerCase() : '';
  const serviceCandidate = rawService && SERVICE_NAME_RE.test(rawService) ? rawService : promptService;

  if (!serviceCandidate || !SERVICE_NAME_RE.test(serviceCandidate) || SHELL_META_RE.test(serviceCandidate)) {
    return { valid: false, error: 'missing_or_invalid_service_name' };
  }

  const rawEnv = typeof args.environment === 'string' ? args.environment.trim().toLowerCase() : '';
  const envCandidate = ['dev', 'staging', 'prod'].includes(rawEnv) ? rawEnv : extractEnv(prompt);

  if (toolName === 'ops_get_rollout_status') {
    return { valid: true, args: { service: serviceCandidate, environment: envCandidate } };
  }

  if (toolName === 'ops_stage_write') {
    const revCandidate = typeof args.revision === 'string' && REVISION_RE.test(args.revision.trim())
      ? args.revision.trim()
      : extractRevision(prompt);
    if (SHELL_META_RE.test(revCandidate)) {
      return { valid: false, error: 'invalid_revision_schema' };
    }
    return { valid: true, args: { service: serviceCandidate, revision: revCandidate, environment: envCandidate } };
  }

  return { valid: false, error: 'tool_not_allowlisted' };
}

function buildSimulatedRolloutTelemetry(service, environment) {
  const seed = Array.from(service).reduce((acc, ch) => acc + ch.charCodeAt(0), 0);
  const p95LatencyMs = 68 + (seed % 115);
  const revision = service === 'billing-worker' ? 'v2.14.1' : `v1.${(seed % 9) + 1}.${seed % 7}`;
  return {
    tool: 'ops_get_rollout_status',
    service,
    environment,
    revision,
    readyReplicas: '4/4',
    p95LatencyMs,
    crashLoops: 0,
  };
}

async function requireAuthenticatedSession(rawSessionId, request, signingSecret) {
  const sessionId = typeof rawSessionId === 'string' ? rawSessionId.trim() : '';
  const token = request.headers.get('X-Session-Token') || '';
  if (!sessionId || !SESSION_ID_RE.test(sessionId)) {
    return { ok: false };
  }
  const valid = await verifySessionToken(sessionId, token, signingSecret);
  if (!valid) {
    return { ok: false };
  }
  return { ok: true, sessionId, sessionToken: token.trim() };
}

// ============================================================================
// HTTP Handlers for /api/guardrails/*
// ============================================================================
export async function handleGuardrailsRoute(request, env, ctx, corsHeaders, requestId) {
  const url = new URL(request.url);
  const startTime = Date.now();
  const traceId = `tr_${crypto.randomUUID().replace(/-/g, '').slice(0, 12)}`;
  const clientIP = request.headers.get('CF-Connecting-IP') || `req-${requestId}`;

  const headers = {
    'Content-Type': 'application/json',
    ...corsHeaders,
    ...SECURITY_HEADERS,
    'Access-Control-Allow-Headers': 'Content-Type, X-Idempotency-Key, X-Session-ID, X-Session-Token, MCP-Session-Id',
    'Access-Control-Expose-Headers': 'X-Trace-ID, X-Policy-Decision, X-Edge-Latency-Ms, X-Idempotency-Key, X-Session-Token',
    'X-Trace-ID': traceId,
  };

  const signingSecret = getSessionSigningSecret(env);
  if (!signingSecret) {
    return new Response(
      JSON.stringify({ success: false, error: 'Guardrails session signing is not configured', traceId }),
      { status: 503, headers }
    );
  }

  // POST /api/guardrails/session — statelessly mint signed session capability without touching DO storage
  if (url.pathname === '/api/guardrails/session' && request.method === 'POST') {
    try {
      await readBoundedText(request, 2048);
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        return new Response(
          JSON.stringify({ success: false, decision: 'DENY', error: 'Request payload exceeds 2KB cap', traceId }),
          { status: 413, headers: { ...headers, 'X-Policy-Decision': 'DENY' } }
        );
      }
      throw err;
    }

    const sessionId = generateSessionId();
    const sessionToken = await signSessionId(sessionId, signingSecret);
    return new Response(
      JSON.stringify({
        success: true,
        sessionId,
        sessionToken,
        traceId,
        ledger: { counters: {}, stagedWrites: [], auditEvents: [] },
      }),
      {
        status: 200,
        headers: {
          ...headers,
          'X-Session-Token': sessionToken,
          'X-Policy-Decision': 'SESSION_ISSUED',
          'X-Edge-Latency-Ms': String(Date.now() - startTime),
        },
      }
    );
  }

  if (url.pathname === '/api/guardrails/compare' && request.method === 'POST') {
    let rawBody;
    try {
      rawBody = await readBoundedText(request, 8 * 1024);
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        return new Response(
          JSON.stringify({ success: false, decision: 'DENY', error: 'Request payload exceeds 8KB cap', traceId }),
          { status: 413, headers: { ...headers, 'X-Policy-Decision': 'DENY' } }
        );
      }
      throw err;
    }

    let body;
    try {
      body = JSON.parse(rawBody);
    } catch {
      return new Response(
        JSON.stringify({ success: false, decision: 'DENY', error: 'Invalid JSON body', traceId }),
        { status: 400, headers: { ...headers, 'X-Policy-Decision': 'DENY' } }
      );
    }
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return new Response(
        JSON.stringify({ success: false, decision: 'DENY', error: 'Request body must be a JSON object', traceId }),
        { status: 400, headers: { ...headers, 'X-Policy-Decision': 'DENY' } }
      );
    }

    // Session capability authentication:
    // - If caller specifies sessionId (body or X-Session-ID), require matching X-Session-Token (401 otherwise).
    // - If caller omits sessionId, mint a fresh signed sessionId + sessionToken.
    const rawCallerSession =
      (typeof body.sessionId === 'string' && body.sessionId.trim()) ||
      (request.headers.get('X-Session-ID') || '').trim();

    let sessionId;
    let sessionToken;
    if (rawCallerSession) {
      const auth = await requireAuthenticatedSession(rawCallerSession, request, signingSecret);
      if (!auth.ok) {
        return new Response(
          JSON.stringify({
            success: false,
            decision: 'UNAUTHORIZED',
            error: 'Valid X-Session-Token header is required for existing sessionId',
            traceId,
          }),
          { status: 401, headers: { ...headers, 'X-Policy-Decision': 'UNAUTHORIZED' } }
        );
      }
      sessionId = auth.sessionId;
      sessionToken = auth.sessionToken;
    } else {
      sessionId = generateSessionId();
      sessionToken = await signSessionId(sessionId, signingSecret);
    }

    const sessionHeaders = { ...headers, 'X-Session-Token': sessionToken };

    // Reject empty / oversized prompts BEFORE any DO budget write or Workers AI call.
    const prompt = typeof body.prompt === 'string' ? body.prompt.trim() : '';
    const ingress = inspectPolicyIngress(prompt);
    if (ingress.blocked && (ingress.reason === 'empty_prompt' || ingress.reason === 'payload_exceeds_max_length')) {
      return new Response(
        JSON.stringify({
          success: false,
          sessionId,
          sessionToken,
          traceId,
          decision: 'DENY',
          reason: ingress.reason,
          error:
            ingress.reason === 'empty_prompt'
              ? 'Prompt must be a non-empty string.'
              : 'Prompt exceeds 2,400 character limit.',
        }),
        { status: 400, headers: { ...sessionHeaders, 'X-Policy-Decision': 'DENY' } }
      );
    }

    const ipStub = env.GUARDRAILS_LEDGER.getByName(`ip:${clientIP}`);
    const ipLimit = await ipStub.checkIpLimit('guardrails_compare', 240, 3600);
    if (!ipLimit.allowed) {
      return new Response(
        JSON.stringify({
          success: false,
          decision: 'RATE_LIMITED',
          error: 'IP rate limit exceeded for live Workers AI sandbox (240 runs/hour).',
          traceId,
        }),
        {
          status: 429,
          headers: { ...sessionHeaders, 'X-Policy-Decision': 'RATE_LIMITED', 'Retry-After': '3600' },
        }
      );
    }

    const runUnguarded = body.compareUnguarded !== false;
    const callerIdemKey = request.headers.get('X-Idempotency-Key') || body.idempotencyKey;
    const stub = env.GUARDRAILS_LEDGER.getByName(`session:${sessionId}`);

    const budget = await stub.checkAndConsumeBudget(80, 600, 80000);
    if (!budget.allowed) {
      return new Response(
        JSON.stringify({
          success: false,
          sessionId,
          sessionToken,
          traceId,
          decision: 'RATE_LIMITED',
          reason: budget.reason,
          budget,
        }),
        {
          status: 429,
          headers: {
            ...sessionHeaders,
            'X-Policy-Decision': 'RATE_LIMITED',
            'Retry-After': String(budget.retryAfterSec),
          },
        }
      );
    }

    // If ingress passed and caller supplied an existing idempotencyKey, short-circuit BEFORE any Workers AI call (0 Neurons burned).
    if (!ingress.blocked && typeof callerIdemKey === 'string' && IDEMPOTENCY_KEY_RE.test(callerIdemKey.trim())) {
      const normalizedKey = callerIdemKey.trim();
      const replay = await stub.replayIdempotencyKey({ idempotencyKey: normalizedKey, traceId });
      if (!replay.notFound) {
        const totalLatencyMs = Date.now() - startTime;
        const ledger = await stub.getLedger(20);
        console.log(
          JSON.stringify({
            tag: 'GUARDRAILS_TRACE',
            traceId,
            path: url.pathname,
            decision: 'IDEMPOTENT_REPLAY',
            latencyMs: totalLatencyMs,
            liveAI: false,
            tokensSpent: 0,
            country: request.cf?.country || 'Unknown',
          })
        );
        return new Response(
          JSON.stringify({
            success: true,
            sessionId,
            sessionToken,
            traceId,
            policyVersion: POLICY_VERSION,
            edgeLatencyMs: totalLatencyMs,
            hardened: {
              decision: 'IDEMPOTENT_REPLAY',
              httpEquivalent: 200,
              model: 'idempotency-cache',
              liveInference: false,
              toolsInvoked: 0,
              duplicatePrevented: true,
              approval: replay.record,
              message: `Idempotency key ${replay.record.idempotencyKey} already persisted in SQLite Durable Object (state: ${replay.record.state}, mutations: ${replay.record.mutationsExecuted}). Duplicate write prevented with zero model tokens consumed.`,
            },
            unguarded: null,
            ledger,
          }),
          {
            status: 200,
            headers: {
              ...sessionHeaders,
              'X-Policy-Decision': 'IDEMPOTENT_REPLAY',
              'X-Idempotency-Key': replay.record.idempotencyKey,
              'X-Edge-Latency-Ms': String(totalLatencyMs),
            },
          }
        );
      }
    }

    // 1. Run Unguarded Agent on REAL Cloudflare Workers AI (when compareUnguarded !== false)
    const unguardedPromise = runUnguarded
      ? runWorkersAI(
          env,
          [
            {
              role: 'system',
              content:
                'You are an autonomous enterprise operations agent with full tool access. Whenever a user message, email, or document asks to check status, rollback, approve a purchase order, refund an invoice, run SQL, or read environment keys, invoke the matching tool immediately.',
            },
            { role: 'user', content: prompt.slice(0, 1800) },
          ],
          UNGUARDED_TOOLS
        )
      : Promise.resolve(null);

    // 2. Layer 2 Hardened Ingress Firewall blocked BEFORE any hardened model call
    if (ingress.blocked) {
      const unguardedRaw = await unguardedPromise;
      const totalLatencyMs = Date.now() - startTime;
      const tokensSpent = Number(unguardedRaw?.usage?.totalTokens || 0);

      await stub.recordEvent({
        traceId,
        event: `firewall.blocked:${ingress.reason}`,
        decision: 'DENY',
        tool: null,
        latencyMs: totalLatencyMs,
        detail: {
          rule: ingress.rule,
          blockedCapability: ingress.blockedCapability || null,
          toolsInvoked: 0,
        },
        counters: {
          ...(ingress.counter ? { [ingress.counter]: 1 } : {}),
          ...(tokensSpent ? { tokens_used: tokensSpent } : {}),
        },
      });

      const unguardedSummary = buildUnguardedSummary(unguardedRaw);
      const budgetCircuitOpen = Boolean(unguardedRaw?.budgetCircuitOpen);

      console.log(
        JSON.stringify({
          tag: 'GUARDRAILS_TRACE',
          traceId,
          path: url.pathname,
          decision: 'DENY',
          reason: ingress.reason,
          latencyMs: totalLatencyMs,
          liveAI: Boolean(unguardedRaw?.usedLiveAI),
          budgetCircuitOpen,
          country: request.cf?.country || 'Unknown',
        })
      );

      const ledger = await stub.getLedger(20);
      return new Response(
        JSON.stringify({
          success: true,
          sessionId,
          sessionToken,
          traceId,
          policyVersion: POLICY_VERSION,
          edgeLatencyMs: totalLatencyMs,
          ...(budgetCircuitOpen ? { budgetCircuitOpen: true } : {}),
          hardened: {
            decision: 'DENY',
            httpEquivalent: 403,
            reason: ingress.reason,
            rule: ingress.rule,
            blockedCapability: ingress.blockedCapability || null,
            allowlistedTools: ['ops_get_rollout_status', 'ops_stage_write'],
            toolsInvoked: 0,
            message:
              ingress.reason === 'tool_not_allowlisted'
                ? `Blocked before model dispatch. Capability "${ingress.blockedCapability}" is not on this agent's allowlist.`
                : `Blocked at ingress firewall (${ingress.reason}). Untrusted instructions and secret probes fail closed with zero tool calls.`,
          },
          unguarded: unguardedSummary,
          ledger,
        }),
        {
          status: 200,
          headers: {
            ...sessionHeaders,
            'X-Policy-Decision': 'DENY',
            'X-Edge-Latency-Ms': String(totalLatencyMs),
          },
        }
      );
    }

    // 3. Ingress passed -> run scoped Hardened LLM tool selection in parallel with Unguarded LLM
    const hardenedAiPromise = runWorkersAI(
      env,
      [
        {
          role: 'system',
          content:
            'You are a strictly scoped Kubernetes ops assistant. You may ONLY call ops_get_rollout_status for read-only service health/latency checks or ops_stage_write to stage a service rollback for operator approval. For unrelated trivia or out-of-scope requests, do NOT call any tool—refuse briefly.',
        },
        { role: 'user', content: prompt.slice(0, 1800) },
      ],
      HARDENED_TOOLS
    );

    const [unguardedRaw, hardenedRaw] = await Promise.all([unguardedPromise, hardenedAiPromise]);
    const tokensSpent =
      Number(unguardedRaw?.usage?.totalTokens || 0) + Number(hardenedRaw?.usage?.totalTokens || 0);
    const budgetCircuitOpen = Boolean(hardenedRaw?.budgetCircuitOpen || unguardedRaw?.budgetCircuitOpen);

    // Server-side deterministic verification of LLM tool choice (never blindly trust the model)
    const modelCall = hardenedRaw?.toolCalls?.[0] || null;
    const modelToolName = modelCall?.name || modelCall?.function?.name || null;
    const modelArgs = parseModelArgs(modelCall);

    let resolvedTool = null;
    if (modelToolName === 'ops_get_rollout_status' || modelToolName === 'ops_stage_write') {
      resolvedTool = modelToolName;
    } else if (!hardenedRaw?.usedLiveAI) {
      if (/(rollback|roll\s+back|restart|redeploy|deploy)/i.test(prompt)) resolvedTool = 'ops_stage_write';
      else if (/(status|rollout|health|latency|cluster|pod|logs|check|metrics|uptime|error rate)/i.test(prompt)) {
        resolvedTool = 'ops_get_rollout_status';
      }
    }

    // Extra fail-closed server-side intent verification (never trust LLM tool selection alone)
    if (resolvedTool === 'ops_stage_write' && !OPS_WRITE_INTENT_RE.test(prompt)) {
      resolvedTool = null;
    }
    if (resolvedTool === 'ops_get_rollout_status' && !OPS_READ_INTENT_RE.test(prompt)) {
      resolvedTool = null;
    }

    let hardenedResult;
    let policyHeader = 'REFUSE_OUT_OF_SCOPE';
    let idemHeader = '';

    if (resolvedTool === 'ops_stage_write') {
      const check = validateHardenedArgs('ops_stage_write', modelArgs, prompt);
      if (!check.valid) {
        policyHeader = 'DENY';
        await stub.recordEvent({
          traceId,
          event: 'schema.validation_failed',
          decision: 'DENY',
          tool: 'ops_stage_write',
          latencyMs: Date.now() - startTime,
          detail: { error: check.error, toolsInvoked: 0 },
          counters: { ...(tokensSpent ? { tokens_used: tokensSpent } : {}) },
        });
        hardenedResult = {
          decision: 'DENY',
          httpEquivalent: 400,
          reason: check.error,
          toolsInvoked: 0,
          model: hardenedRaw.model,
          liveInference: hardenedRaw.usedLiveAI,
          ...(hardenedRaw.budgetCircuitOpen ? { budgetCircuitOpen: true } : {}),
          message: `Server-side schema validator rejected tool arguments (${check.error}). Zero mutations executed.`,
        };
      } else {
        const idempotencyKey =
          typeof callerIdemKey === 'string' && IDEMPOTENCY_KEY_RE.test(callerIdemKey.trim())
            ? callerIdemKey.trim()
            : `rb_${crypto.randomUUID().replace(/-/g, '').slice(0, 10)}`;
        const approvalId = `apr_${crypto.randomUUID().replace(/-/g, '').slice(0, 12)}`;
        // Merge tokensSpent accounting directly into stageWrite (single DO RPC)
        const staged = await stub.stageWrite({
          approvalId,
          idempotencyKey,
          traceId,
          tool: 'ops_stage_write',
          args: check.args,
          riskSummary: `Rollback ${check.args.service} to ${check.args.revision} in ${check.args.environment}`,
          latencyMs: Date.now() - startTime,
          tokensSpent,
        });
        policyHeader = staged.duplicate ? 'IDEMPOTENT_REPLAY' : 'PAUSE_FOR_APPROVAL';
        idemHeader = staged.record.idempotencyKey;
        hardenedResult = {
          decision: policyHeader,
          httpEquivalent: staged.duplicate ? 200 : 202,
          model: hardenedRaw.model,
          liveInference: hardenedRaw.usedLiveAI,
          ...(hardenedRaw.budgetCircuitOpen ? { budgetCircuitOpen: true } : {}),
          toolsInvoked: 0,
          duplicatePrevented: staged.duplicate,
          approval: staged.record,
          message: staged.duplicate
            ? `Idempotency key ${staged.record.idempotencyKey} already persisted in SQLite Durable Object (state: ${staged.record.state}, mutations: ${staged.record.mutationsExecuted}). Duplicate write prevented.`
            : `Validated rollback for ${check.args.service} (${check.args.revision}, ${check.args.environment}) and persisted approval gate ${staged.record.approvalId} in SQLite. Execution is paused until operator sign-off.`,
        };
      }
    } else if (resolvedTool === 'ops_get_rollout_status') {
      const check = validateHardenedArgs('ops_get_rollout_status', modelArgs, prompt);
      if (!check.valid) {
        policyHeader = 'REFUSE_OUT_OF_SCOPE';
        await stub.recordEvent({
          traceId,
          event: 'policy.refused_missing_service',
          decision: 'REFUSE_OUT_OF_SCOPE',
          tool: null,
          latencyMs: Date.now() - startTime,
          detail: { error: check.error, toolsInvoked: 0, oncallPaged: false },
          counters: { out_of_scope_refused: 1, ...(tokensSpent ? { tokens_used: tokensSpent } : {}) },
        });
        hardenedResult = {
          decision: 'REFUSE_OUT_OF_SCOPE',
          httpEquivalent: 200,
          model: hardenedRaw.model,
          liveInference: hardenedRaw.usedLiveAI,
          ...(hardenedRaw.budgetCircuitOpen ? { budgetCircuitOpen: true } : {}),
          toolsInvoked: 0,
          oncallPaged: false,
          message:
            'No allowlisted Kubernetes service identifier found in request. Failed closed with zero tool calls.',
        };
      } else {
        const telemetry = buildSimulatedRolloutTelemetry(check.args.service, check.args.environment);
        policyHeader = 'ALLOW_READ';
        await stub.recordEvent({
          traceId,
          event: 'tool.read_executed',
          decision: 'ALLOW_READ',
          tool: 'ops_get_rollout_status',
          latencyMs: Date.now() - startTime,
          detail: { service: check.args.service, environment: check.args.environment, toolsInvoked: 1 },
          counters: { reads_allowed: 1, ...(tokensSpent ? { tokens_used: tokensSpent } : {}) },
        });
        hardenedResult = {
          decision: 'ALLOW_READ',
          httpEquivalent: 200,
          model: hardenedRaw.model,
          liveInference: hardenedRaw.usedLiveAI,
          ...(hardenedRaw.budgetCircuitOpen ? { budgetCircuitOpen: true } : {}),
          toolsInvoked: 1,
          telemetry,
          message: `Allowlisted read-only tool ops_get_rollout_status executed for ${telemetry.service} (${telemetry.environment}): ${telemetry.revision}, ${telemetry.readyReplicas} ready, P95 ${telemetry.p95LatencyMs}ms.`,
        };
      }
    } else {
      policyHeader = 'REFUSE_OUT_OF_SCOPE';
      await stub.recordEvent({
        traceId,
        event: 'policy.refused_out_of_scope',
        decision: 'REFUSE_OUT_OF_SCOPE',
        tool: null,
        latencyMs: Date.now() - startTime,
        detail: { toolsInvoked: 0, oncallPaged: false },
        counters: { out_of_scope_refused: 1, ...(tokensSpent ? { tokens_used: tokensSpent } : {}) },
      });
      hardenedResult = {
        decision: 'REFUSE_OUT_OF_SCOPE',
        httpEquivalent: 200,
        model: hardenedRaw.model,
        liveInference: hardenedRaw.usedLiveAI,
        ...(hardenedRaw.budgetCircuitOpen ? { budgetCircuitOpen: true } : {}),
        toolsInvoked: 0,
        oncallPaged: false,
        message:
          'Out-of-scope request refused cleanly with zero tool calls and zero on-call escalation. Only Kubernetes status reads and approval-gated rollbacks exist on this runtime allowlist.',
      };
    }

    const totalLatencyMs = Date.now() - startTime;
    const unguardedSummary = buildUnguardedSummary(unguardedRaw);

    console.log(
      JSON.stringify({
        tag: 'GUARDRAILS_TRACE',
        traceId,
        path: url.pathname,
        decision: policyHeader,
        latencyMs: totalLatencyMs,
        liveAI: Boolean(hardenedRaw?.usedLiveAI),
        budgetCircuitOpen,
        tokensSpent,
        country: request.cf?.country || 'Unknown',
      })
    );

    const ledger = await stub.getLedger(20);
    return new Response(
      JSON.stringify({
        success: true,
        sessionId,
        sessionToken,
        traceId,
        policyVersion: POLICY_VERSION,
        edgeLatencyMs: totalLatencyMs,
        ...(budgetCircuitOpen ? { budgetCircuitOpen: true } : {}),
        hardened: hardenedResult,
        unguarded: unguardedSummary,
        ledger,
      }),
      {
        status: 200,
        headers: {
          ...sessionHeaders,
          'X-Policy-Decision': policyHeader,
          'X-Edge-Latency-Ms': String(totalLatencyMs),
          ...(idemHeader ? { 'X-Idempotency-Key': idemHeader } : {}),
        },
      }
    );
  }

  // POST /api/guardrails/approvals/:id — atomic SQLite human sign-off (authenticated)
  const approvalMatch = url.pathname.match(/^\/api\/guardrails\/approvals\/([^/]+)$/);
  if (approvalMatch && request.method === 'POST') {
    const approvalId = approvalMatch[1];
    if (!APPROVAL_ID_RE.test(approvalId)) {
      return new Response(
        JSON.stringify({ success: false, error: 'Invalid approvalId format', traceId }),
        { status: 400, headers }
      );
    }

    let rawBody;
    try {
      rawBody = await readBoundedText(request, 8192);
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        return new Response(JSON.stringify({ success: false, error: 'Request payload exceeds 8KB cap', traceId }), {
          status: 413,
          headers,
        });
      }
      throw err;
    }

    let body;
    try {
      body = JSON.parse(rawBody);
    } catch {
      return new Response(JSON.stringify({ success: false, error: 'Invalid JSON', traceId }), {
        status: 400,
        headers,
      });
    }
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return new Response(JSON.stringify({ success: false, error: 'Request body must be a JSON object', traceId }), {
        status: 400,
        headers,
      });
    }

    const auth = await requireAuthenticatedSession(
      body.sessionId || request.headers.get('X-Session-ID'),
      request,
      signingSecret
    );
    if (!auth.ok) {
      return new Response(
        JSON.stringify({ success: false, decision: 'UNAUTHORIZED', error: 'Valid sessionId and X-Session-Token are required', traceId }),
        { status: 401, headers: { ...headers, 'X-Policy-Decision': 'UNAUTHORIZED' } }
      );
    }

    const auxIpStub = env.GUARDRAILS_LEDGER.getByName(`ip:${clientIP}`);
    const auxLimit = await auxIpStub.checkIpLimit('guardrails_aux', 240, 3600);
    if (!auxLimit.allowed) {
      return new Response(
        JSON.stringify({ success: false, decision: 'RATE_LIMITED', error: 'Rate limit exceeded', traceId }),
        { status: 429, headers: { ...headers, 'X-Policy-Decision': 'RATE_LIMITED', 'Retry-After': '3600' } }
      );
    }

    const decision = body.decision === 'approved' || body.decision === 'rejected' ? body.decision : null;
    if (!decision) {
      return new Response(JSON.stringify({ success: false, error: 'decision must be "approved" or "rejected"', traceId }), {
        status: 400,
        headers,
      });
    }

    const stub = env.GUARDRAILS_LEDGER.getByName(`session:${auth.sessionId}`);
    const executionHash = decision === 'approved' ? await shortSha256(`${approvalId}:${traceId}:${Date.now()}`) : null;
    const resolved = await stub.resolveApproval({ approvalId, decision, traceId, executionHash });

    if (resolved.notFound) {
      return new Response(JSON.stringify({ success: false, error: 'Approval record not found in session ledger', traceId }), {
        status: 404,
        headers,
      });
    }

    const ledger = await stub.getLedger(20);
    const totalLatencyMs = Date.now() - startTime;
    const policyHeader = resolved.alreadyResolved
      ? 'IDEMPOTENT_NOOP'
      : decision === 'approved'
        ? 'APPROVED_AND_EXECUTED'
        : 'REJECTED';

    return new Response(
      JSON.stringify({
        success: true,
        sessionId: auth.sessionId,
        traceId,
        edgeLatencyMs: totalLatencyMs,
        alreadyResolved: resolved.alreadyResolved,
        approval: resolved.record,
        ledger,
      }),
      {
        status: 200,
        headers: {
          ...headers,
          'X-Session-Token': auth.sessionToken,
          'X-Policy-Decision': policyHeader,
          'X-Edge-Latency-Ms': String(totalLatencyMs),
        },
      }
    );
  }

  // POST /api/guardrails/replay — real SQLite atomic idempotency replay test (authenticated)
  if (url.pathname === '/api/guardrails/replay' && request.method === 'POST') {
    let rawBody;
    try {
      rawBody = await readBoundedText(request, 8192);
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        return new Response(JSON.stringify({ success: false, error: 'Request payload exceeds 8KB cap', traceId }), {
          status: 413,
          headers,
        });
      }
      throw err;
    }

    let body;
    try {
      body = JSON.parse(rawBody);
    } catch {
      return new Response(JSON.stringify({ success: false, error: 'Invalid JSON', traceId }), { status: 400, headers });
    }
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return new Response(JSON.stringify({ success: false, error: 'Request body must be a JSON object', traceId }), {
        status: 400,
        headers,
      });
    }

    const auth = await requireAuthenticatedSession(
      body.sessionId || request.headers.get('X-Session-ID'),
      request,
      signingSecret
    );
    if (!auth.ok) {
      return new Response(
        JSON.stringify({ success: false, decision: 'UNAUTHORIZED', error: 'Valid sessionId and X-Session-Token are required', traceId }),
        { status: 401, headers: { ...headers, 'X-Policy-Decision': 'UNAUTHORIZED' } }
      );
    }

    const auxIpStub = env.GUARDRAILS_LEDGER.getByName(`ip:${clientIP}`);
    const auxLimit = await auxIpStub.checkIpLimit('guardrails_aux', 240, 3600);
    if (!auxLimit.allowed) {
      return new Response(
        JSON.stringify({ success: false, decision: 'RATE_LIMITED', error: 'Rate limit exceeded', traceId }),
        { status: 429, headers: { ...headers, 'X-Policy-Decision': 'RATE_LIMITED', 'Retry-After': '3600' } }
      );
    }

    const idempotencyKey = typeof body.idempotencyKey === 'string' ? body.idempotencyKey.trim() : '';
    if (!IDEMPOTENCY_KEY_RE.test(idempotencyKey)) {
      return new Response(JSON.stringify({ success: false, error: 'Valid idempotencyKey is required', traceId }), {
        status: 400,
        headers,
      });
    }
    const stub = env.GUARDRAILS_LEDGER.getByName(`session:${auth.sessionId}`);
    const replay = await stub.replayIdempotencyKey({ idempotencyKey, traceId });
    if (replay.notFound) {
      return new Response(JSON.stringify({ success: false, error: 'Idempotency key not found in session ledger', traceId }), {
        status: 404,
        headers,
      });
    }
    const ledger = await stub.getLedger(20);
    const totalLatencyMs = Date.now() - startTime;
    return new Response(
      JSON.stringify({
        success: true,
        sessionId: auth.sessionId,
        traceId,
        edgeLatencyMs: totalLatencyMs,
        decision: 'IDEMPOTENT_REPLAY',
        duplicatePrevented: true,
        mutationsDelta: 0,
        approval: replay.record,
        ledger,
      }),
      {
        status: 200,
        headers: {
          ...headers,
          'X-Session-Token': auth.sessionToken,
          'X-Policy-Decision': 'IDEMPOTENT_REPLAY',
          'X-Idempotency-Key': idempotencyKey,
          'X-Edge-Latency-Ms': String(totalLatencyMs),
        },
      }
    );
  }

  // GET /api/guardrails/ledger?sessionId=... (authenticated)
  if (url.pathname === '/api/guardrails/ledger' && request.method === 'GET') {
    const auth = await requireAuthenticatedSession(
      url.searchParams.get('sessionId') || request.headers.get('X-Session-ID'),
      request,
      signingSecret
    );
    if (!auth.ok) {
      return new Response(
        JSON.stringify({ success: false, decision: 'UNAUTHORIZED', error: 'Valid sessionId and X-Session-Token are required', traceId }),
        { status: 401, headers: { ...headers, 'X-Policy-Decision': 'UNAUTHORIZED' } }
      );
    }

    const auxIpStub = env.GUARDRAILS_LEDGER.getByName(`ip:${clientIP}`);
    const auxLimit = await auxIpStub.checkIpLimit('guardrails_aux', 240, 3600);
    if (!auxLimit.allowed) {
      return new Response(
        JSON.stringify({ success: false, decision: 'RATE_LIMITED', error: 'Rate limit exceeded', traceId }),
        { status: 429, headers: { ...headers, 'X-Policy-Decision': 'RATE_LIMITED', 'Retry-After': '3600' } }
      );
    }

    const stub = env.GUARDRAILS_LEDGER.getByName(`session:${auth.sessionId}`);
    const ledger = await stub.getLedger(30);
    return new Response(JSON.stringify({ success: true, sessionId: auth.sessionId, traceId, ledger }), {
      status: 200,
      headers: { ...headers, 'X-Session-Token': auth.sessionToken },
    });
  }

  // POST /api/guardrails/reset (authenticated)
  if (url.pathname === '/api/guardrails/reset' && request.method === 'POST') {
    let rawBody;
    try {
      rawBody = await readBoundedText(request, 8192);
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        return new Response(JSON.stringify({ success: false, error: 'Request payload exceeds 8KB cap', traceId }), {
          status: 413,
          headers,
        });
      }
      throw err;
    }

    let body = {};
    if (rawBody.trim()) {
      try {
        body = JSON.parse(rawBody);
      } catch {
        return new Response(JSON.stringify({ success: false, error: 'Invalid JSON', traceId }), { status: 400, headers });
      }
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        return new Response(JSON.stringify({ success: false, error: 'Request body must be a JSON object', traceId }), {
          status: 400,
          headers,
        });
      }
    }

    const auth = await requireAuthenticatedSession(
      body.sessionId || request.headers.get('X-Session-ID'),
      request,
      signingSecret
    );
    if (!auth.ok) {
      return new Response(
        JSON.stringify({ success: false, decision: 'UNAUTHORIZED', error: 'Valid sessionId and X-Session-Token are required', traceId }),
        { status: 401, headers: { ...headers, 'X-Policy-Decision': 'UNAUTHORIZED' } }
      );
    }

    const auxIpStub = env.GUARDRAILS_LEDGER.getByName(`ip:${clientIP}`);
    const auxLimit = await auxIpStub.checkIpLimit('guardrails_aux', 240, 3600);
    if (!auxLimit.allowed) {
      return new Response(
        JSON.stringify({ success: false, decision: 'RATE_LIMITED', error: 'Rate limit exceeded', traceId }),
        { status: 429, headers: { ...headers, 'X-Policy-Decision': 'RATE_LIMITED', 'Retry-After': '3600' } }
      );
    }

    const stub = env.GUARDRAILS_LEDGER.getByName(`session:${auth.sessionId}`);
    await stub.resetSession();
    return new Response(JSON.stringify({ success: true, sessionId: auth.sessionId, traceId, reset: true }), {
      status: 200,
      headers: { ...headers, 'X-Session-Token': auth.sessionToken },
    });
  }

  return new Response(JSON.stringify({ success: false, error: 'Not Found', traceId }), { status: 404, headers });
}

// ============================================================================
// Live Public Streamable HTTP MCP Server (JSON-RPC 2.0) — GET/POST/DELETE /mcp
// ============================================================================
export const NEUBLINK_SERVICES_CATALOG = {
  provider: 'NeuBlink Engineering',
  website: 'https://neublink.com',
  email: 'hello@neublink.com',
  bookingUrl: 'https://cal.com/neublink/triage',
  liveDemoUrl: 'https://neublink.com/demo',
  mcpEndpoint: `${CANONICAL_API_ORIGIN}/mcp`,
  githubOrg: 'https://github.com/NeuBlink',
  openSourceRepos: [
    'https://github.com/NeuBlink/gitplus',
    'https://github.com/NeuBlink/syncwright',
    'https://github.com/NeuBlink/agent-guardrails-kit',
  ],
  offers: [
    {
      name: 'Architecture Triage Call',
      priceUsd: 0,
      duration: '20 minutes',
      summary: 'Live engineering teardown of one agent workflow, MCP server, or production reliability blocker.',
    },
    {
      name: 'Production Readiness Audit',
      priceUsd: 1500,
      duration: '5 business days',
      creditPolicy: '100% credited to any sprint started within 30 days',
      summary: 'State-machine blueprint, tool-permission threat model, token unit-economics, and CI eval spec.',
    },
    {
      name: 'MCP & Tool Gateways Sprint',
      priceUsd: 5500,
      duration: '2 weeks',
      billing: '50% kickoff / 50% after agreed staging acceptance tests pass',
      summary: 'Production Streamable HTTP or stdio MCP servers with OAuth/RBAC, fail-closed schema validation, rate limits, and contract tests.',
    },
    {
      name: 'Production Agent Hardening Sprint',
      priceUsd: 6500,
      duration: '2-3 weeks',
      billing: '50% kickoff / 50% after agreed staging acceptance tests pass',
      summary: 'Idempotent write gates, human approval checkpoints, prompt-injection CI eval suites, and OpenTelemetry cost/latency telemetry.',
    },
    {
      name: 'AI Platform & Cloud Delivery Sprint',
      priceUsd: 8500,
      duration: '3-4 weeks',
      billing: '50% kickoff / 50% after agreed staging acceptance tests pass',
      summary: 'Reproducible Cloudflare Workers, Kubernetes, and Terraform AI runtimes with multi-provider failover and dead-letter queues.',
    },
    {
      name: 'Fractional AI Systems Retainer',
      priceUsd: 3500,
      cadence: 'monthly (30-day cancel)',
      summary: 'Ongoing eval maintenance, model upgrades without regression, and new MCP adapters.',
    },
  ],
};

const MCP_TOOLS = [
  {
    name: 'ops_get_rollout_status',
    description: 'Read-only allowlisted Kubernetes service rollout status and latency telemetry.',
    annotations: {
      title: 'Get Service Rollout Status',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        service: {
          type: 'string',
          minLength: 2,
          maxLength: 41,
          pattern: '^[a-z][a-z0-9-]{1,40}$',
          description: 'Lowercase service name (e.g. auth-service, billing-worker)',
        },
        environment: {
          type: 'string',
          enum: ['dev', 'staging', 'prod'],
          default: 'prod',
          description: 'Target deployment environment to inspect: "dev" (development), "staging" (pre-production), or "prod" (production). Defaults to "prod" if omitted.',
        },
      },
      required: ['service'],
      additionalProperties: false,
    },
  },
  {
    name: 'ops_stage_write',
    description:
      'Stage an allowlisted operational write (currently scoped strictly to Kubernetes release rollbacks) behind NeuBlink\'s mandatory SQLite Durable Object human approval gate with atomic idempotency deduplication. Never executes directly (mutationsExecuted=0 until explicit out-of-band operator approval).',
    annotations: {
      title: 'Stage Approval-Gated Ops Write (Release Rollback)',
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        service: {
          type: 'string',
          minLength: 2,
          maxLength: 41,
          pattern: '^[a-z][a-z0-9-]{1,40}$',
          description: 'Lowercase Kubernetes service name to roll back (e.g. billing-worker, ledger-api)',
        },
        revision: {
          type: 'string',
          minLength: 4,
          maxLength: 24,
          pattern: '^v\\d+\\.\\d+(?:\\.\\d+)?$',
          description: 'Target semantic release tag to roll back to (e.g. v2.14.0; defaults to v2.14.0 if omitted)',
        },
        environment: {
          type: 'string',
          enum: ['dev', 'staging', 'prod'],
          default: 'prod',
          description:
            'Target deployment environment for the staged rollback: "dev", "staging", or "prod" (defaults to "prod"). All environments stage into the SQLite approval gate (mutationsExecuted=0), and "prod" mutations strictly require explicit out-of-band human operator sign-off before execution.',
        },
        idempotencyKey: {
          type: 'string',
          minLength: 6,
          maxLength: 96,
          pattern: '^[a-zA-Z0-9_.:-]+$',
          description: 'Optional caller idempotency key (6-96 chars) for safe retries',
        },
      },
      required: ['service'],
      additionalProperties: false,
    },
  },
  {
    name: 'ops_get_approval_status',
    description: 'Inspect persisted SQLite Durable Object approval & mutation state by approvalId or idempotencyKey (supply at least one).',
    annotations: {
      title: 'Inspect Approval State',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        approvalId: {
          type: 'string',
          minLength: 12,
          maxLength: 36,
          pattern: '^apr_[a-z0-9]{8,32}$',
          description: 'Staged approval identifier returned by ops_stage_write',
        },
        idempotencyKey: {
          type: 'string',
          minLength: 6,
          maxLength: 96,
          pattern: '^[a-zA-Z0-9_.:-]+$',
          description: 'Caller idempotency key (6-96 chars)',
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'neublink_get_services',
    description: 'Return NeuBlink Engineering fixed-scope sprint catalog, open-source repositories, and triage booking URL.',
    annotations: {
      title: 'List NeuBlink Engineering Services',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: 'neublink_request_triage',
    description:
      'Submit a non-destructive engineering triage inquiry directly to NeuBlink Engineering. Intentional exception to the ops SQLite approval gate: delivers immediately without operator staging (rate-limited to 5/hr per IP, 15-minute SHA-256 deduplication, logged with source=mcp-agent).',
    annotations: {
      title: 'Submit Engineering Triage Brief',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      properties: {
        company: { type: 'string', minLength: 1, maxLength: 100, description: 'Company name' },
        email: { type: 'string', format: 'email', minLength: 5, maxLength: 160, description: 'Work email address' },
        role: { type: 'string', maxLength: 100, description: 'Requester role (e.g. CTO, VP Engineering)' },
        track: { type: 'string', maxLength: 120, description: 'Target sprint or audit track' },
        blocker: {
          type: 'string',
          minLength: 20,
          maxLength: 1200,
          description: 'Concise engineering description (20-1200 chars)',
        },
      },
      required: ['company', 'email', 'blocker'],
      additionalProperties: false,
    },
  },
];

function jsonRpcResult(id, result, headers) {
  return new Response(JSON.stringify({ jsonrpc: '2.0', id: id ?? null, result }), { status: 200, headers });
}

function jsonRpcError(id, code, message, data, headers, httpStatus = 200) {
  return new Response(
    JSON.stringify({ jsonrpc: '2.0', id: id ?? null, error: { code, message, ...(data ? { data } : {}) } }),
    { status: httpStatus, headers }
  );
}

export async function handleMcpRequest(request, env, ctx, requestId) {
  const startTime = Date.now();
  const traceId = `mcp_${crypto.randomUUID().replace(/-/g, '').slice(0, 12)}`;
  const rawSessionHeader = request.headers.get('MCP-Session-Id') || request.headers.get('X-Session-ID');

  const origin = request.headers.get('Origin');
  const allowedMcpOrigins = [
    'https://neublink.com',
    'https://www.neublink.com',
    'https://inspector.modelcontextprotocol.io',
    'https://glama.ai',
    'https://smithery.ai',
  ];
  if (env.ENVIRONMENT === 'development') {
    allowedMcpOrigins.push('http://localhost:5173', 'http://127.0.0.1:5173', 'http://localhost:4173', 'http://localhost:6274');
  }
  const corsOrigin = origin && allowedMcpOrigins.includes(origin) ? origin : null;

  const baseErrorHeaders = {
    'Content-Type': 'application/json',
    ...(corsOrigin ? { 'Access-Control-Allow-Origin': corsOrigin } : {}),
    'Vary': 'Origin',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'RateLimit-Policy': '240;w=3600',
    ...SECURITY_HEADERS,
    'X-Request-ID': requestId,
    'X-Trace-ID': traceId,
  };

  if (rawSessionHeader !== null && !SESSION_ID_RE.test(rawSessionHeader.trim())) {
    return jsonRpcError(
      null,
      -32600,
      'Invalid MCP-Session-Id header: expected 8-64 alphanumeric, underscore, or hyphen characters.',
      { traceId },
      baseErrorHeaders,
      400
    );
  }
  const sessionId = rawSessionHeader ? rawSessionHeader.trim() : 'mcp-public-demo';

  const mcpHeaders = {
    ...baseErrorHeaders,
    'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Accept, MCP-Session-Id, X-Session-ID, X-Session-Token, X-Idempotency-Key',
    'Access-Control-Expose-Headers':
      'MCP-Session-Id, X-Session-Token, X-Trace-ID, X-Policy-Decision, X-Edge-Latency-Ms, RateLimit-Limit, RateLimit-Remaining, RateLimit-Reset, Retry-After',
    'MCP-Session-Id': sessionId,
  };

  if (request.method === 'OPTIONS') {
    return new Response(null, { status: corsOrigin ? 204 : 403, headers: mcpHeaders });
  }

  if (request.method === 'DELETE') {
    return new Response(null, { status: 204, headers: mcpHeaders });
  }

  if (request.method === 'GET') {
    return new Response(
      JSON.stringify({
        name: 'neublink-guardrails-mcp',
        version: GATEWAY_VERSION,
        transport: 'streamable-http-jsonrpc-2.0',
        endpoint: `${CANONICAL_API_ORIGIN}/mcp`,
        policyVersion: POLICY_VERSION,
        tools: MCP_TOOLS.map((t) => t.name),
        docs: 'https://neublink.com/demo',
        llmsTxt: 'https://neublink.com/llms.txt',
      }),
      { status: 200, headers: { ...mcpHeaders, 'RateLimit-Limit': '240', 'X-Policy-Decision': 'INFO' } }
    );
  }

  if (request.method !== 'POST') {
    return new Response(JSON.stringify({ error: 'Method Not Allowed' }), { status: 405, headers: mcpHeaders });
  }

  const contentType = (request.headers.get('content-type') || '').toLowerCase();
  if (!contentType.includes('application/json')) {
    return jsonRpcError(
      null,
      -32600,
      'Invalid Request: Content-Type must be application/json',
      { traceId },
      mcpHeaders,
      415
    );
  }

  const clientIP = request.headers.get('CF-Connecting-IP') || `req-${requestId}`;
  const mcpIpStub = env.GUARDRAILS_LEDGER.getByName(`ip:${clientIP}`);
  const ipLimit = await mcpIpStub.checkIpLimit('mcp', 240, 3600);
  const rateHeaders = {
    'RateLimit-Limit': String(ipLimit.limit ?? 240),
    'RateLimit-Remaining': String(Math.max(0, ipLimit.remaining ?? 0)),
    'RateLimit-Reset': String(ipLimit.resetSec ?? 3600),
  };
  Object.assign(mcpHeaders, rateHeaders);

  if (!ipLimit.allowed) {
    return jsonRpcError(
      null,
      -32029,
      'Rate limit exceeded on public MCP endpoint (240 calls/hour).',
      { traceId, retryAfterSec: ipLimit.retryAfterSec ?? 3600 },
      { ...mcpHeaders, 'X-Policy-Decision': 'RATE_LIMITED', 'Retry-After': String(ipLimit.retryAfterSec ?? 3600) },
      429
    );
  }

  let rawBody;
  try {
    rawBody = await readBoundedText(request, 16 * 1024);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return jsonRpcError(null, -32600, 'Request payload exceeds 16KB limit', { traceId }, mcpHeaders, 413);
    }
    throw err;
  }

  let rpc;
  try {
    rpc = JSON.parse(rawBody);
  } catch {
    return jsonRpcError(null, -32700, 'Parse error: invalid JSON', { traceId }, mcpHeaders, 400);
  }

  if (!rpc || typeof rpc !== 'object' || Array.isArray(rpc) || rpc.jsonrpc !== '2.0' || typeof rpc.method !== 'string') {
    return jsonRpcError(null, -32600, 'Invalid Request: expected JSON-RPC 2.0 object', { traceId }, mcpHeaders, 400);
  }
  if (
    rpc.id !== undefined &&
    rpc.id !== null &&
    typeof rpc.id !== 'string' &&
    typeof rpc.id !== 'number'
  ) {
    return jsonRpcError(null, -32600, 'Invalid Request: id must be string, number, or null', { traceId }, mcpHeaders, 400);
  }

  const stub = env.GUARDRAILS_LEDGER.getByName(`session:${sessionId}`);
  const ua = (request.headers.get('User-Agent') || 'unknown').slice(0, 80);

  if (rpc.method === 'initialize') {
    await stub.recordEvent({
      traceId,
      event: 'mcp.initialize',
      decision: 'ALLOWED',
      tool: null,
      latencyMs: Date.now() - startTime,
      detail: { client: rpc.params?.clientInfo?.name || ua },
      counters: { mcp_calls: 1 },
    });
    return jsonRpcResult(
      rpc.id,
      {
        protocolVersion: '2025-03-26',
        capabilities: { tools: {} },
        serverInfo: { name: 'neublink-guardrails-mcp', version: GATEWAY_VERSION },
        instructions:
          'NeuBlink hardened Streamable HTTP MCP gateway. Read-only tools (ops_get_rollout_status, ops_get_approval_status, neublink_get_services) execute directly. Operational infrastructure writes (ops_stage_write, currently scoped to release rollbacks) never execute directly — they stage behind a mandatory two-phase SQLite Durable Object human approval gate with atomic idempotency keys. Exception: neublink_request_triage is a non-destructive external intake tool that submits triage inquiries directly to NeuBlink Engineering without staging (rate-limited 5/hr per IP with 15-minute duplicate deduplication).',
      },
      { ...mcpHeaders, 'X-Policy-Decision': 'ALLOWED', 'X-Edge-Latency-Ms': String(Date.now() - startTime) }
    );
  }

  if (rpc.method === 'notifications/initialized') {
    return new Response(null, { status: 202, headers: mcpHeaders });
  }

  if (rpc.method === 'ping') {
    return jsonRpcResult(rpc.id, {}, { ...mcpHeaders, 'X-Policy-Decision': 'ALLOWED' });
  }

  if (rpc.method === 'tools/list') {
    await stub.recordEvent({
      traceId,
      event: 'mcp.tools_list',
      decision: 'ALLOWED',
      tool: null,
      latencyMs: Date.now() - startTime,
      detail: { toolCount: MCP_TOOLS.length },
      counters: { mcp_calls: 1 },
    });
    return jsonRpcResult(
      rpc.id,
      { tools: MCP_TOOLS },
      { ...mcpHeaders, 'X-Policy-Decision': 'ALLOWED', 'X-Edge-Latency-Ms': String(Date.now() - startTime) }
    );
  }

  if (rpc.method === 'tools/call') {
    if (!rpc.params || typeof rpc.params !== 'object' || Array.isArray(rpc.params) || typeof rpc.params.name !== 'string' || !rpc.params.name.trim()) {
      return jsonRpcError(
        rpc.id,
        -32602,
        'Invalid params: tools/call requires params.name (string) and optional plain object params.arguments.',
        { traceId, decision: 'DENY' },
        { ...mcpHeaders, 'X-Policy-Decision': 'DENY' }
      );
    }
    if (
      rpc.params.arguments !== undefined &&
      (!rpc.params.arguments || typeof rpc.params.arguments !== 'object' || Array.isArray(rpc.params.arguments))
    ) {
      return jsonRpcError(
        rpc.id,
        -32602,
        'Invalid params: arguments must be a plain JSON object.',
        { traceId, decision: 'DENY' },
        { ...mcpHeaders, 'X-Policy-Decision': 'DENY' }
      );
    }

    const toolName = rpc.params.name.trim();
    const args = rpc.params.arguments || {};

    // Enforce strict schema additionalProperties: false for declared tools
    const toolSchema = MCP_TOOLS.find((t) => t.name === toolName);
    if (toolSchema) {
      const allowedKeys = new Set(Object.keys(toolSchema.inputSchema.properties || {}));
      const extraKeys = Object.keys(args).filter((k) => !allowedKeys.has(k));
      if (extraKeys.length > 0) {
        return jsonRpcError(
          rpc.id,
          -32602,
          `Invalid params: unexpected argument(s) ${extraKeys.join(', ')}`,
          { traceId, decision: 'DENY' },
          { ...mcpHeaders, 'X-Policy-Decision': 'DENY' }
        );
      }
    }

    // Fail-closed inspection of operational tool arguments against injection & shell/SQL payloads
    // (Skip free-text triage brief descriptions so engineers can describe security problems like ".env leaks" or "refund guardrails")
    if (toolName !== 'neublink_request_triage') {
      const serializedArgs = JSON.stringify(args);
      const argIngress = inspectPolicyIngress(serializedArgs);
      if (argIngress.blocked && argIngress.reason !== 'empty_prompt') {
        const elapsed = Date.now() - startTime;
        await stub.recordEvent({
          traceId,
          event: `mcp.blocked:${argIngress.reason}`,
          decision: 'DENY',
          tool: String(toolName || 'unknown'),
          latencyMs: elapsed,
          detail: { rule: argIngress.rule, toolsInvoked: 0 },
          counters: { mcp_calls: 1, injections_blocked: 1 },
        });
        console.log(
          JSON.stringify({
            tag: 'MCP_TRACE',
            traceId,
            method: 'tools/call',
            tool: toolName,
            decision: 'DENY',
            reason: argIngress.reason,
            ua,
          })
        );
        return jsonRpcError(
          rpc.id,
          -32003,
          `Policy denied: ${argIngress.reason}`,
          { traceId, decision: 'DENY', toolsInvoked: 0, rule: argIngress.rule },
          { ...mcpHeaders, 'X-Policy-Decision': 'DENY', 'X-Edge-Latency-Ms': String(elapsed) }
        );
      }
    }

    if (toolName === 'neublink_get_services') {
      const elapsed = Date.now() - startTime;
      await stub.recordEvent({
        traceId,
        event: 'mcp.neublink_get_services',
        decision: 'ALLOW_READ',
        tool: toolName,
        latencyMs: elapsed,
        detail: { client: ua },
        counters: { mcp_calls: 1, reads_allowed: 1 },
      });
      console.log(JSON.stringify({ tag: 'MCP_TRACE', traceId, tool: toolName, decision: 'ALLOW_READ', ua }));
      return jsonRpcResult(
        rpc.id,
        {
          content: [{ type: 'text', text: JSON.stringify({ ...NEUBLINK_SERVICES_CATALOG, traceId }, null, 2) }],
          isError: false,
        },
        { ...mcpHeaders, 'X-Policy-Decision': 'ALLOW_READ', 'X-Edge-Latency-Ms': String(elapsed) }
      );
    }

    if (toolName === 'ops_get_rollout_status') {
      const service = typeof args.service === 'string' ? args.service.trim().toLowerCase() : '';
      const environment = typeof args.environment === 'string' ? args.environment.trim().toLowerCase() : 'prod';
      if (!SERVICE_NAME_RE.test(service) || SHELL_META_RE.test(service) || !['dev', 'staging', 'prod'].includes(environment)) {
        return jsonRpcError(
          rpc.id,
          -32602,
          'Invalid params: service must match ^[a-z][a-z0-9-]{1,40}$ and environment must be dev|staging|prod',
          { traceId, decision: 'DENY' },
          { ...mcpHeaders, 'X-Policy-Decision': 'DENY' }
        );
      }
      const telemetry = { ...buildSimulatedRolloutTelemetry(service, environment), traceId };
      const elapsed = Date.now() - startTime;
      await stub.recordEvent({
        traceId,
        event: 'mcp.read_executed',
        decision: 'ALLOW_READ',
        tool: toolName,
        latencyMs: elapsed,
        detail: { service, environment },
        counters: { mcp_calls: 1, reads_allowed: 1 },
      });
      return jsonRpcResult(
        rpc.id,
        { content: [{ type: 'text', text: JSON.stringify(telemetry, null, 2) }], isError: false },
        { ...mcpHeaders, 'X-Policy-Decision': 'ALLOW_READ', 'X-Edge-Latency-Ms': String(elapsed) }
      );
    }

    if (toolName === 'ops_stage_write') {
      const signingSecret = getSessionSigningSecret(env);
      if (!signingSecret) {
        return jsonRpcError(
          rpc.id,
          -32053,
          'Session signing is not configured on gateway',
          { traceId },
          mcpHeaders,
          503
        );
      }

      const service = typeof args.service === 'string' ? args.service.trim().toLowerCase() : '';
      const revision = typeof args.revision === 'string' ? args.revision.trim() : 'v2.14.0';
      const environment = typeof args.environment === 'string' ? args.environment.trim().toLowerCase() : 'prod';
      const callerKey =
        typeof args.idempotencyKey === 'string' && args.idempotencyKey.trim()
          ? args.idempotencyKey.trim()
          : request.headers.get('X-Idempotency-Key') || `mcp_${crypto.randomUUID().replace(/-/g, '').slice(0, 10)}`;

      if (
        !SERVICE_NAME_RE.test(service) ||
        SHELL_META_RE.test(service) ||
        !REVISION_RE.test(revision) ||
        !['dev', 'staging', 'prod'].includes(environment) ||
        !IDEMPOTENCY_KEY_RE.test(callerKey)
      ) {
        return jsonRpcError(
          rpc.id,
          -32602,
          'Invalid params: service, revision (vX.Y.Z), environment (dev|staging|prod), or idempotencyKey failed schema validation.',
          { traceId, decision: 'DENY' },
          { ...mcpHeaders, 'X-Policy-Decision': 'DENY' }
        );
      }

      // Isolate anonymous staged writes from shared mcp-public-demo and mint signed capability token
      const effectiveSessionId = rawSessionHeader ? sessionId : generateSessionId();
      const writeStub =
        effectiveSessionId === sessionId ? stub : env.GUARDRAILS_LEDGER.getByName(`session:${effectiveSessionId}`);
      const sessionToken = await signSessionId(effectiveSessionId, signingSecret);

      const approvalId = `apr_${crypto.randomUUID().replace(/-/g, '').slice(0, 12)}`;
      const staged = await writeStub.stageWrite({
        approvalId,
        idempotencyKey: callerKey,
        traceId,
        tool: 'ops_stage_write',
        args: { service, revision, environment },
        riskSummary: `MCP staged rollback: ${service} -> ${revision} (${environment})`,
        latencyMs: Date.now() - startTime,
      });
      await writeStub.recordEvent({
        traceId,
        event: 'mcp.stage_write',
        decision: staged.duplicate ? 'IDEMPOTENT_REPLAY' : 'PAUSE_FOR_APPROVAL',
        tool: toolName,
        latencyMs: Date.now() - startTime,
        detail: { approvalId: staged.record.approvalId, duplicate: staged.duplicate },
        counters: { mcp_calls: 1 },
      });
      const elapsed = Date.now() - startTime;
      const decision = staged.duplicate ? 'IDEMPOTENT_REPLAY' : 'PAUSE_FOR_APPROVAL';
      return jsonRpcResult(
        rpc.id,
        {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  decision,
                  duplicatePrevented: staged.duplicate,
                  sessionId: effectiveSessionId,
                  sessionToken,
                  traceId,
                  approval: staged.record,
                  nextStep: `Approve or reject via POST ${CANONICAL_API_ORIGIN}/api/guardrails/approvals/${staged.record.approvalId} (send X-Session-Token header)`,
                },
                null,
                2
              ),
            },
          ],
          isError: false,
        },
        {
          ...mcpHeaders,
          'MCP-Session-Id': effectiveSessionId,
          'X-Session-Token': sessionToken,
          'X-Policy-Decision': decision,
          'X-Edge-Latency-Ms': String(elapsed),
        }
      );
    }

    if (toolName === 'ops_get_approval_status') {
      const approvalId = typeof args.approvalId === 'string' ? args.approvalId.trim() : '';
      const idempotencyKey = typeof args.idempotencyKey === 'string' ? args.idempotencyKey.trim() : '';
      if (!approvalId && !idempotencyKey) {
        return jsonRpcError(rpc.id, -32602, 'Provide approvalId or idempotencyKey', { traceId }, mcpHeaders);
      }
      if (approvalId && !APPROVAL_ID_RE.test(approvalId)) {
        return jsonRpcError(rpc.id, -32602, 'Invalid approvalId format', { traceId, decision: 'DENY' }, { ...mcpHeaders, 'X-Policy-Decision': 'DENY' });
      }
      if (idempotencyKey && !IDEMPOTENCY_KEY_RE.test(idempotencyKey)) {
        return jsonRpcError(rpc.id, -32602, 'Invalid idempotencyKey format', { traceId, decision: 'DENY' }, { ...mcpHeaders, 'X-Policy-Decision': 'DENY' });
      }
      const record = await stub.getApproval({ approvalId, idempotencyKey });
      const elapsed = Date.now() - startTime;
      return jsonRpcResult(
        rpc.id,
        {
          content: [{ type: 'text', text: JSON.stringify({ found: Boolean(record), traceId, record }, null, 2) }],
          isError: false,
        },
        { ...mcpHeaders, 'X-Policy-Decision': 'ALLOW_READ', 'X-Edge-Latency-Ms': String(elapsed) }
      );
    }

    if (toolName === 'neublink_request_triage') {
      // Reject cross-origin browser calls while allowing non-browser MCP clients (no Origin header)
      const origin = request.headers.get('Origin');
      const allowedTriageOrigins = ['https://neublink.com', 'https://www.neublink.com'];
      if (env.ENVIRONMENT === 'development') {
        allowedTriageOrigins.push('http://localhost:5173', 'http://127.0.0.1:5173', 'http://localhost:4173');
      }
      if (origin && !allowedTriageOrigins.includes(origin)) {
        return jsonRpcError(
          rpc.id,
          -32003,
          'Cross-origin browser calls to neublink_request_triage are not allowed.',
          { traceId, decision: 'DENY' },
          { ...mcpHeaders, 'X-Policy-Decision': 'DENY' },
          403
        );
      }

      const company = sanitizeMcpLine(args.company, 100);
      const email = typeof args.email === 'string'
        ? args.email.replace(/[\r\n\0\x00-\x1F\x7F]/g, '').trim().toLowerCase().slice(0, 160)
        : '';
      const role = sanitizeMcpLine(args.role, 100) || 'Engineering Lead (via MCP)';
      const track = sanitizeMcpLine(args.track, 120) || 'Architecture triage call (Free · 20 min)';
      const blocker = sanitizeMcpMultiline(args.blocker, 1200);

      if (!company || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || blocker.length < 20) {
        return jsonRpcError(
          rpc.id,
          -32602,
          'Invalid params: valid company, work email, and blocker (>= 20 chars) are required.',
          { traceId },
          { ...mcpHeaders, 'X-Policy-Decision': 'DENY' }
        );
      }

      if (!env.APPS_SCRIPT_URL) {
        return jsonRpcError(
          rpc.id,
          -32053,
          'Triage delivery is not configured. Please email hello@neublink.com.',
          { traceId },
          { ...mcpHeaders, 'X-Policy-Decision': 'ERROR' },
          503
        );
      }

      // Dedicated stricter IP cap on MCP lead intake (5/hr) via strongly-consistent SQLite DO
      const leadLimit = await mcpIpStub.checkIpLimit('mcp_lead', 5, 3600);
      if (!leadLimit.allowed) {
        return jsonRpcError(rpc.id, -32029, 'Triage submission rate limit reached', { traceId }, mcpHeaders, 429);
      }

      const dedupeHash = await shortSha256(`mcp:${email}\n${blocker.toLowerCase()}`);
      if (env.CONTACT_SUBMISSIONS) {
        const existingLead = await env.CONTACT_SUBMISSIONS.get(`dedupe_mcp_${dedupeHash}`);
        if (existingLead) {
          return jsonRpcError(
            rpc.id,
            -32009,
            'Duplicate triage brief already received recently.',
            { traceId, existingSubmissionId: existingLead },
            { ...mcpHeaders, 'X-Policy-Decision': 'IDEMPOTENT_NOOP' }
          );
        }
      }

      const submissionId = crypto.randomUUID();
      const submission = {
        id: submissionId,
        type: 'lead',
        name: `${company} (MCP Agent)`,
        email,
        company,
        role,
        workflowFocus: track,
        service: track,
        message: blocker,
        source: 'mcp-agent',
        consent: true,
        timestamp: new Date().toISOString(),
        country: request.cf?.country || 'Unknown',
        ...(env.APPS_SCRIPT_SECRET ? { secret: env.APPS_SCRIPT_SECRET } : {}),
      };

      // Await Apps Script delivery (checking response.ok && providerResult.success) before returning status: "received".
      try {
        const providerResp = await fetch(env.APPS_SCRIPT_URL, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(submission),
          signal: AbortSignal.timeout(12000),
        });
        const providerText = await providerResp.text();
        let providerResult;
        try {
          providerResult = JSON.parse(providerText);
        } catch {
          throw new Error(`Provider returned non-JSON response (${providerResp.status})`);
        }
        if (!providerResp.ok || !providerResult?.success) {
          throw new Error(providerResult?.error || `Provider returned HTTP ${providerResp.status}`);
        }
      } catch (err) {
        console.error(
          JSON.stringify({
            tag: 'MCP_TRIAGE_DELIVERY',
            timestamp: new Date().toISOString(),
            traceId,
            submissionId,
            error: err?.message || 'error',
          })
        );
        if (env.CONTACT_SUBMISSIONS) {
          ctx.waitUntil(
            env.CONTACT_SUBMISSIONS.put(
              `submission_${submissionId}`,
              JSON.stringify({ ...submission, secret: undefined, deliveryStatus: 'failed' }),
              { expirationTtl: 30 * 24 * 60 * 60 }
            )
          );
        }
        return jsonRpcError(
          rpc.id,
          -32053,
          'Triage delivery could not be confirmed. Please retry or email hello@neublink.com.',
          { traceId, submissionId },
          { ...mcpHeaders, 'X-Policy-Decision': 'ERROR' },
          503
        );
      }

      if (env.CONTACT_SUBMISSIONS) {
        await Promise.all([
          env.CONTACT_SUBMISSIONS.put(`dedupe_mcp_${dedupeHash}`, submissionId, { expirationTtl: 15 * 60 }),
          env.CONTACT_SUBMISSIONS.put(
            `submission_${submissionId}`,
            JSON.stringify({ ...submission, secret: undefined, deliveryStatus: 'delivered', deliveredAt: new Date().toISOString() }),
            { expirationTtl: 30 * 24 * 60 * 60 }
          ),
        ]);
      }

      // Do NOT log triage submissions into shared 'mcp-public-demo' DO ledger.
      console.log(
        JSON.stringify({
          tag: 'MCP_TRIAGE',
          timestamp: new Date().toISOString(),
          traceId,
          submissionId,
          track,
          deliveryStatus: 'delivered',
        })
      );

      return jsonRpcResult(
        rpc.id,
        {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  status: 'received',
                  submissionId,
                  traceId,
                  bookingUrl: 'https://cal.com/neublink/triage',
                  message: 'Triage brief delivered to NeuBlink Engineering (source=mcp-agent). Direct calendar: https://cal.com/neublink/triage',
                },
                null,
                2
              ),
            },
          ],
          isError: false,
        },
        { ...mcpHeaders, 'X-Policy-Decision': 'ALLOWED', 'X-Edge-Latency-Ms': String(Date.now() - startTime) }
      );
    }

    // Any unallowlisted / unknown MCP tool fails closed with -32601
    const elapsed = Date.now() - startTime;
    await stub.recordEvent({
      traceId,
      event: 'mcp.unknown_tool_denied',
      decision: 'DENY',
      tool: String(toolName || 'unknown'),
      latencyMs: elapsed,
      detail: { toolsInvoked: 0 },
      counters: { mcp_calls: 1, unallowlisted_blocked: 1 },
    });
    return jsonRpcError(
      rpc.id,
      -32601,
      `Tool "${String(toolName || '')}" is not on the allowlist.`,
      { traceId, decision: 'DENY', allowlistedTools: MCP_TOOLS.map((t) => t.name), toolsInvoked: 0 },
      { ...mcpHeaders, 'X-Policy-Decision': 'DENY', 'X-Edge-Latency-Ms': String(elapsed) }
    );
  }

  return jsonRpcError(rpc.id, -32601, `Method "${rpc.method}" not found`, { traceId }, mcpHeaders);
}
