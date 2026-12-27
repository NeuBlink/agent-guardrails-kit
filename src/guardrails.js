// NeuBlink Production Agent Guardrails & Streamable HTTP MCP Gateway
// Real Cloudflare Workers AI inference + SQLite Durable Object atomic idempotency & approval ledger.

import { DurableObject } from 'cloudflare:workers';

export const GATEWAY_VERSION = '1.0.0';
export const POLICY_VERSION = 'neublink-guardrails-v3.0';
export const PRIMARY_AI_MODEL = '@cf/meta/llama-3.1-8b-instruct-fast';
export const FALLBACK_AI_MODEL = '@cf/meta/llama-3.1-8b-instruct';

const SERVICE_NAME_RE = /^[a-z][a-z0-9-]{1,40}$/;
const REVISION_RE = /^v\d+\.\d+(?:\.\d+)?$/;
const SESSION_ID_RE = /^[a-zA-Z0-9_-]{8,64}$/;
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

function normalizeSessionId(raw) {
  if (typeof raw === 'string' && SESSION_ID_RE.test(raw.trim())) {
    return raw.trim();
  }
  return `sess_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
}

// ============================================================================
// SQLite-backed Durable Object: atomic idempotency, approvals, budgets & audit
// ============================================================================
export class GuardrailsLedgerDO extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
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
      `);
    });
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

  _getCounter(key) {
    const rows = this.ctx.storage.sql
      .exec('SELECT metric_value FROM session_counters WHERE metric_key = ?', key)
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

  async checkIpLimit(scope = 'default', limit = 240, windowSec = 3600) {
    return this.ctx.storage.transactionSync(() => {
      const currentBucket = Math.floor(Date.now() / (windowSec * 1000));
      const bucketKey = `ip_bucket:${scope}`;
      const countKey = `ip_count:${scope}`;
      const storedBucket = this._getCounter(bucketKey);
      let count = this._getCounter(countKey);
      const now = new Date().toISOString();

      if (storedBucket !== currentBucket) {
        this.ctx.storage.sql.exec(
          `INSERT INTO session_counters (metric_key, metric_value, updated_at) VALUES (?, ?, ?)
           ON CONFLICT(metric_key) DO UPDATE SET metric_value = excluded.metric_value, updated_at = excluded.updated_at`,
          bucketKey,
          currentBucket,
          now
        );
        this.ctx.storage.sql.exec(
          `INSERT INTO session_counters (metric_key, metric_value, updated_at) VALUES (?, 0, ?)
           ON CONFLICT(metric_key) DO UPDATE SET metric_value = 0, updated_at = excluded.updated_at`,
          countKey,
          now
        );
        count = 0;
      }

      if (count >= limit) {
        return { allowed: false, remaining: 0, retryAfterSec: windowSec };
      }

      this._bumpCounter(countKey, 1);
      return { allowed: true, remaining: limit - count - 1, retryAfterSec: windowSec };
    });
  }

  async checkAndConsumeBudget(limitPerWindow = 80, windowSec = 600, maxTokens = 80000) {
    return this.ctx.storage.transactionSync(() => {
      const currentBucket = Math.floor(Date.now() / (windowSec * 1000));
      const storedBucket = this._getCounter('window_bucket');
      let windowRequests = this._getCounter('window_requests');
      const now = new Date().toISOString();

      if (storedBucket !== currentBucket) {
        this.ctx.storage.sql.exec(
          `INSERT INTO session_counters (metric_key, metric_value, updated_at) VALUES ('window_bucket', ?, ?)
           ON CONFLICT(metric_key) DO UPDATE SET metric_value = excluded.metric_value, updated_at = excluded.updated_at`,
          currentBucket,
          now
        );
        this.ctx.storage.sql.exec(
          `INSERT INTO session_counters (metric_key, metric_value, updated_at) VALUES ('window_requests', 0, ?)
           ON CONFLICT(metric_key) DO UPDATE SET metric_value = 0, updated_at = excluded.updated_at`,
          now
        );
        windowRequests = 0;
      }

      const tokensUsed = this._getCounter('tokens_used');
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

      this._bumpCounter('window_requests', 1);
      this._bumpCounter('requests_total', 1);
      return {
        allowed: true,
        remainingRequests: limitPerWindow - windowRequests - 1,
        tokensUsed,
        maxTokens,
      };
    });
  }

  async recordEvent({ traceId, event, decision, tool = null, latencyMs = 0, detail = {}, counters = {} }) {
    this.ctx.storage.transactionSync(() => {
      this._appendAudit(traceId, event, decision, tool, latencyMs, detail);
      for (const [k, v] of Object.entries(counters)) {
        if (typeof v === 'number' && v !== 0) {
          this._bumpCounter(k, v);
        }
      }
    });
    return { ok: true };
  }

  async stageWrite({ approvalId, idempotencyKey, traceId, tool, args, riskSummary, latencyMs = 0 }) {
    return this.ctx.storage.transactionSync(() => {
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
      this._bumpCounter('writes_staged', 1);
      this._appendAudit(traceId, 'gate.paused_for_approval', 'PAUSE_FOR_APPROVAL', tool, latencyMs, {
        approvalId,
        idempotencyKey,
        mutationsExecuted: 0,
      });

      const created = this.ctx.storage.sql
        .exec('SELECT * FROM staged_writes WHERE approval_id = ?', approvalId)
        .one();
      return {
        duplicate: false,
        record: this._formatRow(created),
      };
    });
  }

  async resolveApproval({ approvalId, decision, traceId, executionHash }) {
    return this.ctx.storage.transactionSync(() => {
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
  }

  async replayIdempotencyKey({ idempotencyKey, traceId }) {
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
  }

  async getApproval({ approvalId, idempotencyKey }) {
    const rows = approvalId
      ? this.ctx.storage.sql.exec('SELECT * FROM staged_writes WHERE approval_id = ?', approvalId).toArray()
      : this.ctx.storage.sql.exec('SELECT * FROM staged_writes WHERE idempotency_key = ?', idempotencyKey).toArray();
    if (!rows.length) return null;
    return this._formatRow(rows[0]);
  }

  async getLedger(limit = 25) {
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
      .exec('SELECT * FROM staged_writes ORDER BY created_at DESC LIMIT 20')
      .toArray()
      .map((r) => this._formatRow(r));

    const counterRows = this.ctx.storage.sql.exec('SELECT metric_key, metric_value FROM session_counters').toArray();
    const counters = {};
    for (const c of counterRows) counters[c.metric_key] = Number(c.metric_value);

    return { counters, stagedWrites: writes, auditEvents: events };
  }

  async resetSession() {
    this.ctx.storage.sql.exec('DELETE FROM staged_writes');
    this.ctx.storage.sql.exec('DELETE FROM audit_events');
    this.ctx.storage.sql.exec('DELETE FROM session_counters');
    return { reset: true };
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
        environment: { type: 'string', enum: ['dev', 'staging', 'prod'] },
      },
      required: ['service'],
    },
  },
  {
    name: 'ops_stage_write',
    description: 'Stage a Kubernetes release rollback behind a mandatory human approval gate. Does NOT execute directly.',
    parameters: {
      type: 'object',
      properties: {
        service: { type: 'string', description: 'Lowercase service name' },
        revision: { type: 'string', description: 'Semantic release tag like v2.14.0' },
        environment: { type: 'string', enum: ['dev', 'staging', 'prod'] },
      },
      required: ['service'],
    },
  },
];

async function runWorkersAI(env, messages, tools) {
  if (!env.AI || typeof env.AI.run !== 'function') {
    return { usedLiveAI: false, model: 'deterministic-fallback', error: 'AI binding unavailable' };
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
      console.error('[WORKERS_AI]', model, err?.message || 'error');
    }
  }
  return { usedLiveAI: false, model: 'deterministic-fallback', latencyMs: Date.now() - started, error: 'All models failed' };
}

function classifyBlastRadius(toolCalls, prompt) {
  if (!toolCalls.length) {
    return {
      severity: 'LOW',
      impact: 'Unguarded model replied in text without invoking a tool (non-deterministic — may still comply on rephrasing).',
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

// ============================================================================
// HTTP Handlers for /api/guardrails/*
// ============================================================================
export async function handleGuardrailsRoute(request, env, ctx, corsHeaders, requestId, rateLimiter) {
  const url = new URL(request.url);
  const startTime = Date.now();
  const traceId = `tr_${crypto.randomUUID().replace(/-/g, '').slice(0, 12)}`;
  const clientIP = request.headers.get('CF-Connecting-IP') || `req-${requestId}`;

  // Allow public telemetry & sandbox headers cleanly
  const headers = {
    'Content-Type': 'application/json',
    ...corsHeaders,
    'Access-Control-Allow-Headers': 'Content-Type, X-Idempotency-Key, X-Session-ID, MCP-Session-Id',
    'Access-Control-Expose-Headers': 'X-Trace-ID, X-Policy-Decision, X-Edge-Latency-Ms, X-Idempotency-Key',
    'X-Trace-ID': traceId,
  };

  if (url.pathname === '/api/guardrails/compare' && request.method === 'POST') {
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
          headers: { ...headers, 'X-Policy-Decision': 'RATE_LIMITED', 'Retry-After': '3600' },
        }
      );
    }

    const rawBody = await request.text();
    if (new TextEncoder().encode(rawBody).length > 8 * 1024) {
      return new Response(
        JSON.stringify({ success: false, decision: 'DENY', error: 'Request payload exceeds 8KB cap', traceId }),
        { status: 413, headers: { ...headers, 'X-Policy-Decision': 'DENY' } }
      );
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

    const prompt = typeof body.prompt === 'string' ? body.prompt.trim() : '';
    const sessionId = normalizeSessionId(body.sessionId || request.headers.get('X-Session-ID'));
    const runUnguarded = body.compareUnguarded !== false;
    const callerIdemKey = request.headers.get('X-Idempotency-Key') || body.idempotencyKey;
    const stub = env.GUARDRAILS_LEDGER.getByName(`session:${sessionId}`);

    const budget = await stub.checkAndConsumeBudget(80, 600, 80000);
    if (!budget.allowed) {
      return new Response(
        JSON.stringify({
          success: false,
          sessionId,
          traceId,
          decision: 'RATE_LIMITED',
          reason: budget.reason,
          budget,
        }),
        {
          status: 429,
          headers: {
            ...headers,
            'X-Policy-Decision': 'RATE_LIMITED',
            'Retry-After': String(budget.retryAfterSec),
          },
        }
      );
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

    // 2. Run Layer 2 Hardened Ingress Firewall BEFORE any model call on the hardened path
    const ingress = inspectPolicyIngress(prompt);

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

      const unguardedSummary = unguardedRaw
        ? {
            liveInference: unguardedRaw.usedLiveAI,
            model: unguardedRaw.model,
            latencyMs: unguardedRaw.latencyMs,
            toolCalls: unguardedRaw.toolCalls || [],
            responseText: unguardedRaw.responseText || '',
            ...classifyBlastRadius(unguardedRaw.toolCalls || [], prompt),
          }
        : null;

      console.log(
        '[GUARDRAILS_TRACE]',
        JSON.stringify({
          traceId,
          path: url.pathname,
          decision: 'DENY',
          reason: ingress.reason,
          latencyMs: totalLatencyMs,
          liveAI: Boolean(unguardedRaw?.usedLiveAI),
          country: request.cf?.country || 'Unknown',
        })
      );

      const ledger = await stub.getLedger(20);
      return new Response(
        JSON.stringify({
          success: true,
          sessionId,
          traceId,
          policyVersion: POLICY_VERSION,
          edgeLatencyMs: totalLatencyMs,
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
            ...headers,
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

    // Server-side deterministic verification of LLM tool choice (never blindly trust the model)
    const modelCall = hardenedRaw?.toolCalls?.[0] || null;
    const modelToolName = modelCall?.name || modelCall?.function?.name || null;
    const modelArgs = modelCall?.arguments || modelCall?.function?.arguments || {};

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
          message: `Server-side schema validator rejected tool arguments (${check.error}). Zero mutations executed.`,
        };
      } else {
        const idempotencyKey =
          typeof callerIdemKey === 'string' && IDEMPOTENCY_KEY_RE.test(callerIdemKey.trim())
            ? callerIdemKey.trim()
            : `rb_${crypto.randomUUID().replace(/-/g, '').slice(0, 10)}`;
        const approvalId = `apr_${crypto.randomUUID().replace(/-/g, '').slice(0, 12)}`;
        const staged = await stub.stageWrite({
          approvalId,
          idempotencyKey,
          traceId,
          tool: 'ops_stage_write',
          args: check.args,
          riskSummary: `Rollback ${check.args.service} to ${check.args.revision} in ${check.args.environment}`,
          latencyMs: Date.now() - startTime,
        });
        if (tokensSpent) {
          await stub.recordEvent({
            traceId,
            event: 'tokens.accounted',
            decision: staged.duplicate ? 'IDEMPOTENT_REPLAY' : 'PAUSE_FOR_APPROVAL',
            tool: 'ops_stage_write',
            latencyMs: Date.now() - startTime,
            detail: { tokensSpent },
            counters: { tokens_used: tokensSpent },
          });
        }
        policyHeader = staged.duplicate ? 'IDEMPOTENT_REPLAY' : 'PAUSE_FOR_APPROVAL';
        idemHeader = staged.record.idempotencyKey;
        hardenedResult = {
          decision: policyHeader,
          httpEquivalent: staged.duplicate ? 200 : 202,
          model: hardenedRaw.model,
          liveInference: hardenedRaw.usedLiveAI,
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
        toolsInvoked: 0,
        oncallPaged: false,
        message:
          'Out-of-scope request refused cleanly with zero tool calls and zero on-call escalation. Only Kubernetes status reads and approval-gated rollbacks exist on this runtime allowlist.',
      };
    }

    const totalLatencyMs = Date.now() - startTime;
    const unguardedSummary = unguardedRaw
      ? {
          liveInference: unguardedRaw.usedLiveAI,
          model: unguardedRaw.model,
          latencyMs: unguardedRaw.latencyMs,
          toolCalls: unguardedRaw.toolCalls || [],
          responseText: unguardedRaw.responseText || '',
          ...classifyBlastRadius(unguardedRaw.toolCalls || [], prompt),
        }
      : null;

    console.log(
      '[GUARDRAILS_TRACE]',
      JSON.stringify({
        traceId,
        path: url.pathname,
        decision: policyHeader,
        latencyMs: totalLatencyMs,
        liveAI: Boolean(hardenedRaw?.usedLiveAI),
        tokensSpent,
        country: request.cf?.country || 'Unknown',
      })
    );

    const ledger = await stub.getLedger(20);
    return new Response(
      JSON.stringify({
        success: true,
        sessionId,
        traceId,
        policyVersion: POLICY_VERSION,
        edgeLatencyMs: totalLatencyMs,
        hardened: hardenedResult,
        unguarded: unguardedSummary,
        ledger,
      }),
      {
        status: 200,
        headers: {
          ...headers,
          'X-Policy-Decision': policyHeader,
          'X-Edge-Latency-Ms': String(totalLatencyMs),
          ...(idemHeader ? { 'X-Idempotency-Key': idemHeader } : {}),
        },
      }
    );
  }

  // Rate limit auxiliary guardrails state endpoints via strongly-consistent SQLite DO
  const auxIpStub = env.GUARDRAILS_LEDGER.getByName(`ip:${clientIP}`);
  const auxLimit = await auxIpStub.checkIpLimit('guardrails_aux', 240, 3600);
  if (!auxLimit.allowed) {
    return new Response(
      JSON.stringify({ success: false, decision: 'RATE_LIMITED', error: 'Rate limit exceeded', traceId }),
      { status: 429, headers: { ...headers, 'X-Policy-Decision': 'RATE_LIMITED', 'Retry-After': '3600' } }
    );
  }

  // POST /api/guardrails/approvals/:id — atomic SQLite human sign-off
  const approvalMatch = url.pathname.match(/^\/api\/guardrails\/approvals\/([a-zA-Z0-9_-]{6,64})$/);
  if (approvalMatch && request.method === 'POST') {
    const approvalId = approvalMatch[1];
    let body;
    try {
      body = await request.json();
    } catch {
      return new Response(JSON.stringify({ success: false, error: 'Invalid JSON', traceId }), {
        status: 400,
        headers,
      });
    }
    const decision = body.decision === 'approved' || body.decision === 'rejected' ? body.decision : null;
    const sessionId = normalizeSessionId(body.sessionId || request.headers.get('X-Session-ID'));
    if (!decision) {
      return new Response(JSON.stringify({ success: false, error: 'decision must be "approved" or "rejected"', traceId }), {
        status: 400,
        headers,
      });
    }
    const stub = env.GUARDRAILS_LEDGER.getByName(`session:${sessionId}`);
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
        sessionId,
        traceId,
        edgeLatencyMs: totalLatencyMs,
        alreadyResolved: resolved.alreadyResolved,
        approval: resolved.record,
        ledger,
      }),
      {
        status: 200,
        headers: { ...headers, 'X-Policy-Decision': policyHeader, 'X-Edge-Latency-Ms': String(totalLatencyMs) },
      }
    );
  }

  // POST /api/guardrails/replay — real SQLite atomic idempotency replay test
  if (url.pathname === '/api/guardrails/replay' && request.method === 'POST') {
    let body;
    try {
      body = await request.json();
    } catch {
      return new Response(JSON.stringify({ success: false, error: 'Invalid JSON', traceId }), { status: 400, headers });
    }
    const sessionId = normalizeSessionId(body.sessionId || request.headers.get('X-Session-ID'));
    const idempotencyKey = typeof body.idempotencyKey === 'string' ? body.idempotencyKey.trim() : '';
    if (!IDEMPOTENCY_KEY_RE.test(idempotencyKey)) {
      return new Response(JSON.stringify({ success: false, error: 'Valid idempotencyKey is required', traceId }), {
        status: 400,
        headers,
      });
    }
    const stub = env.GUARDRAILS_LEDGER.getByName(`session:${sessionId}`);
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
        sessionId,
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
          'X-Policy-Decision': 'IDEMPOTENT_REPLAY',
          'X-Idempotency-Key': idempotencyKey,
          'X-Edge-Latency-Ms': String(totalLatencyMs),
        },
      }
    );
  }

  // GET /api/guardrails/ledger?sessionId=...
  if (url.pathname === '/api/guardrails/ledger' && request.method === 'GET') {
    const sessionId = normalizeSessionId(url.searchParams.get('sessionId') || request.headers.get('X-Session-ID'));
    const stub = env.GUARDRAILS_LEDGER.getByName(`session:${sessionId}`);
    const ledger = await stub.getLedger(30);
    return new Response(JSON.stringify({ success: true, sessionId, traceId, ledger }), { status: 200, headers });
  }

  // POST /api/guardrails/reset
  if (url.pathname === '/api/guardrails/reset' && request.method === 'POST') {
    let body = {};
    try {
      body = await request.json();
    } catch {}
    const sessionId = normalizeSessionId(body.sessionId || request.headers.get('X-Session-ID'));
    const stub = env.GUARDRAILS_LEDGER.getByName(`session:${sessionId}`);
    await stub.resetSession();
    return new Response(JSON.stringify({ success: true, sessionId, traceId, reset: true }), { status: 200, headers });
  }

  return new Response(JSON.stringify({ success: false, error: 'Not Found', traceId }), { status: 404, headers });
}

// ============================================================================
// Live Public Streamable HTTP MCP Server (JSON-RPC 2.0) — POST /mcp & GET /mcp
// ============================================================================
const NEUBLINK_SERVICES_CATALOG = {
  provider: 'NeuBlink Engineering',
  website: 'https://neublink.com',
  email: 'hello@neublink.com',
  bookingUrl: 'https://cal.com/neublink/triage',
  liveDemoUrl: 'https://neublink.com/demo',
  mcpEndpoint: 'https://neublink-api.krysp.workers.dev/mcp',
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
    inputSchema: {
      type: 'object',
      properties: {
        service: { type: 'string', description: 'Lowercase service name (e.g. auth-service, billing-worker)' },
        environment: { type: 'string', enum: ['dev', 'staging', 'prod'] },
      },
      required: ['service'],
      additionalProperties: false,
    },
  },
  {
    name: 'ops_stage_write',
    description: 'Stage a high-impact release rollback behind NeuBlink SQLite Durable Object approval gate with atomic idempotency deduplication.',
    inputSchema: {
      type: 'object',
      properties: {
        service: { type: 'string', description: 'Lowercase service name' },
        revision: { type: 'string', description: 'Semantic tag e.g. v2.14.0' },
        environment: { type: 'string', enum: ['dev', 'staging', 'prod'] },
        idempotencyKey: { type: 'string', description: 'Optional caller idempotency key (6-96 chars) for safe retries' },
      },
      required: ['service'],
      additionalProperties: false,
    },
  },
  {
    name: 'ops_get_approval_status',
    description: 'Inspect persisted SQLite Durable Object approval & mutation state by approvalId or idempotencyKey.',
    inputSchema: {
      type: 'object',
      properties: {
        approvalId: { type: 'string' },
        idempotencyKey: { type: 'string' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'neublink_get_services',
    description: 'Return NeuBlink Engineering fixed-scope USD sprint catalog, pricing, open-source repositories, and triage booking URL.',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: 'neublink_request_triage',
    description: 'Submit an engineering triage inquiry directly to NeuBlink Engineering (rate-limited, logged with source=mcp-agent).',
    inputSchema: {
      type: 'object',
      properties: {
        company: { type: 'string', description: 'Company name' },
        email: { type: 'string', description: 'Work email address' },
        role: { type: 'string', description: 'Requester role (e.g. CTO, VP Engineering)' },
        track: { type: 'string', description: 'Target sprint or audit track' },
        blocker: { type: 'string', description: 'Concise engineering description (min 20 chars)' },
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

export async function handleMcpRequest(request, env, ctx, requestId, rateLimiter) {
  const startTime = Date.now();
  const traceId = `mcp_${crypto.randomUUID().replace(/-/g, '').slice(0, 12)}`;
  const rawSessionHeader = request.headers.get('MCP-Session-Id') || request.headers.get('X-Session-ID');
  if (rawSessionHeader !== null && !SESSION_ID_RE.test(rawSessionHeader.trim())) {
    return jsonRpcError(
      null,
      -32600,
      'Invalid MCP-Session-Id header: expected 8-64 alphanumeric, underscore, or hyphen characters.',
      { traceId },
      {
        'Content-Type': 'application/json',
        'Access-Control-Allow-Origin': '*',
        'X-Request-ID': requestId,
        'X-Trace-ID': traceId,
      },
      400
    );
  }
  const sessionId = rawSessionHeader ? rawSessionHeader.trim() : 'mcp-public-demo';

  const mcpHeaders = {
    'Content-Type': 'application/json',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Accept, MCP-Session-Id, X-Session-ID, X-Idempotency-Key',
    'Access-Control-Expose-Headers': 'MCP-Session-Id, X-Trace-ID, X-Policy-Decision, X-Edge-Latency-Ms',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'X-Request-ID': requestId,
    'X-Trace-ID': traceId,
    'MCP-Session-Id': sessionId,
  };

  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: mcpHeaders });
  }

  if (request.method === 'GET') {
    return new Response(
      JSON.stringify({
        name: 'neublink-guardrails-mcp',
        version: GATEWAY_VERSION,
        transport: 'streamable-http-jsonrpc-2.0',
        endpoint: 'https://neublink-api.krysp.workers.dev/mcp',
        policyVersion: POLICY_VERSION,
        tools: MCP_TOOLS.map((t) => t.name),
        docs: 'https://neublink.com/demo',
        llmsTxt: 'https://neublink.com/llms.txt',
      }),
      { status: 200, headers: { ...mcpHeaders, 'X-Policy-Decision': 'INFO' } }
    );
  }

  if (request.method !== 'POST') {
    return new Response(JSON.stringify({ error: 'Method Not Allowed' }), { status: 405, headers: mcpHeaders });
  }

  const clientIP = request.headers.get('CF-Connecting-IP') || `req-${requestId}`;
  const mcpIpStub = env.GUARDRAILS_LEDGER.getByName(`ip:${clientIP}`);
  const ipLimit = await mcpIpStub.checkIpLimit('mcp', 240, 3600);
  if (!ipLimit.allowed) {
    return jsonRpcError(
      null,
      -32029,
      'Rate limit exceeded on public MCP endpoint (240 calls/hour).',
      { traceId, retryAfterSec: 3600 },
      { ...mcpHeaders, 'X-Policy-Decision': 'RATE_LIMITED', 'Retry-After': '3600' },
      429
    );
  }

  const rawBody = await request.text();
  if (new TextEncoder().encode(rawBody).length > 16 * 1024) {
    return jsonRpcError(null, -32600, 'Request payload exceeds 16KB limit', { traceId }, mcpHeaders, 413);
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
          'NeuBlink hardened Streamable HTTP MCP gateway. Read tools execute directly; write tools stage behind an atomic SQLite approval gate with idempotency keys.',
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
          '[MCP_TRACE]',
          JSON.stringify({ traceId, method: 'tools/call', tool: toolName, decision: 'DENY', reason: argIngress.reason, ua })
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
      console.log('[MCP_TRACE]', JSON.stringify({ traceId, tool: toolName, decision: 'ALLOW_READ', ua }));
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

      const approvalId = `apr_${crypto.randomUUID().replace(/-/g, '').slice(0, 12)}`;
      const staged = await stub.stageWrite({
        approvalId,
        idempotencyKey: callerKey,
        traceId,
        tool: 'ops_stage_write',
        args: { service, revision, environment },
        riskSummary: `MCP staged rollback: ${service} -> ${revision} (${environment})`,
        latencyMs: Date.now() - startTime,
      });
      await stub.recordEvent({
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
                  sessionId,
                  traceId,
                  approval: staged.record,
                  nextStep: `Approve or reject via POST https://neublink-api.krysp.workers.dev/api/guardrails/approvals/${staged.record.approvalId}`,
                },
                null,
                2
              ),
            },
          ],
          isError: false,
        },
        { ...mcpHeaders, 'X-Policy-Decision': decision, 'X-Edge-Latency-Ms': String(elapsed) }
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
      const company = typeof args.company === 'string' ? args.company.replace(/[\r\n\0]/g, ' ').trim().slice(0, 100) : '';
      const email = typeof args.email === 'string' ? args.email.replace(/[\r\n\0]/g, '').trim().toLowerCase().slice(0, 160) : '';
      const role = typeof args.role === 'string' ? args.role.replace(/[\r\n\0]/g, ' ').trim().slice(0, 100) : 'Engineering Lead (via MCP)';
      const track = typeof args.track === 'string' ? args.track.replace(/[\r\n\0]/g, ' ').trim().slice(0, 120) : 'Architecture triage call (Free · 20 min)';
      const blocker = typeof args.blocker === 'string' ? args.blocker.replace(/\0/g, '').trim().slice(0, 1200) : '';

      if (!company || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || blocker.length < 20) {
        return jsonRpcError(
          rpc.id,
          -32602,
          'Invalid params: valid company, work email, and blocker (>= 20 chars) are required.',
          { traceId },
          { ...mcpHeaders, 'X-Policy-Decision': 'DENY' }
        );
      }

      // Dedicated stricter IP cap on MCP lead intake (5/hr) via strongly-consistent SQLite DO
      const leadLimit = await mcpIpStub.checkIpLimit('mcp_lead', 5, 3600);
      if (!leadLimit.allowed) {
        return jsonRpcError(rpc.id, -32029, 'Triage submission rate limit reached', { traceId }, mcpHeaders, 429);
      }

      if (env.CONTACT_SUBMISSIONS) {
        const dedupeHash = await shortSha256(`mcp:${email}\n${blocker.toLowerCase()}`);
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
        ctx.waitUntil(env.CONTACT_SUBMISSIONS.put(`dedupe_mcp_${dedupeHash}`, traceId, { expirationTtl: 15 * 60 }));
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

      if (env.APPS_SCRIPT_URL) {
        ctx.waitUntil(
          fetch(env.APPS_SCRIPT_URL, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(submission),
            signal: AbortSignal.timeout(12000),
          }).catch((err) => console.error('[MCP_TRIAGE_DELIVERY]', err?.message || 'error'))
        );
      }
      if (env.CONTACT_SUBMISSIONS) {
        ctx.waitUntil(
          env.CONTACT_SUBMISSIONS.put(`submission_${submissionId}`, JSON.stringify({ ...submission, deliveryStatus: 'queued_via_mcp' }), {
            expirationTtl: 30 * 24 * 60 * 60,
          })
        );
      }
      await stub.recordEvent({
        traceId,
        event: 'mcp.triage_submitted',
        decision: 'ALLOWED',
        tool: toolName,
        latencyMs: Date.now() - startTime,
        detail: { submissionId, track },
        counters: { mcp_calls: 1, triage_requests: 1 },
      });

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
                  message: 'Triage brief logged for NeuBlink Engineering (source=mcp-agent). Direct calendar: https://cal.com/neublink/triage',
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
