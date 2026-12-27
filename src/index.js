// NeuBlink Agent Guardrails Kit — Standalone Cloudflare Worker Entrypoint
// Routes Streamable HTTP MCP (/mcp), Guardrails API (/api/guardrails/*), and Health (/api/health).

import { GuardrailsLedgerDO, handleGuardrailsRoute, handleMcpRequest } from './guardrails.js';

export { GuardrailsLedgerDO };

// Isolate-local fallback window store used only when no distributed RATE_LIMITER KV is bound.
// Per-session request & token budgets remain strictly enforced in SQLite via GuardrailsLedgerDO.
const localWindows = new Map();

class RateLimiter {
  constructor(env) {
    this.env = env;
    this.store = env.RATE_LIMITER || null;
  }

  async checkLimit(identifier, limit = 60, windowSec = 3600) {
    const bucket = Math.floor(Date.now() / (windowSec * 1000));
    const key = `rate_limit:${identifier}:${bucket}`;

    if (this.store) {
      let count = 0;
      try {
        const current = await this.store.get(key);
        count = current ? parseInt(current, 10) : 0;
      } catch (err) {
        console.error('[RATE_LIMITER] KV read error:', err?.message || 'error');
        return { allowed: this.env.ENVIRONMENT === 'development', remaining: 0, unavailable: true };
      }

      const effectiveCount = Math.max(count, localWindows.get(key) || 0);
      if (effectiveCount >= limit) {
        return { allowed: false, remaining: 0 };
      }

      const nextCount = effectiveCount + 1;
      if (localWindows.size > 1024) {
        localWindows.delete(localWindows.keys().next().value);
      }
      localWindows.set(key, nextCount);

      try {
        await this.store.put(key, String(nextCount), { expirationTtl: windowSec });
      } catch (err) {
        // Cloudflare KV caps writes to the same key at ~1/sec; local counter already advanced.
        console.warn('[RATE_LIMITER] KV write throttled:', err?.message || 'error');
      }
      return { allowed: true, remaining: limit - nextCount };
    }

    // Bounded in-memory fallback for zero-config local/reference deployments
    if (localWindows.size > 1024) {
      const oldestKey = localWindows.keys().next().value;
      localWindows.delete(oldestKey);
    }
    const count = localWindows.get(key) || 0;
    if (count >= limit) {
      return { allowed: false, remaining: 0 };
    }
    localWindows.set(key, count + 1);
    return { allowed: true, remaining: limit - count - 1 };
  }
}

function resolveCorsOrigin(request, env) {
  const origin = request.headers.get('Origin');
  const configured = typeof env.ALLOWED_ORIGINS === 'string'
    ? env.ALLOWED_ORIGINS.split(',').map((o) => o.trim()).filter(Boolean)
    : [];

  if (!configured.length || configured.includes('*')) {
    return { allowed: true, headerValue: origin || '*' };
  }
  if (!origin) {
    return { allowed: true, headerValue: null };
  }
  if (configured.includes(origin)) {
    return { allowed: true, headerValue: origin };
  }
  return { allowed: false, headerValue: null };
}

export default {
  async fetch(request, env, ctx) {
    const startTime = Date.now();
    const requestId = crypto.randomUUID();

    try {
      const url = new URL(request.url);
      const rateLimiter = new RateLimiter(env);

      // Streamable HTTP MCP endpoint handles its own cross-origin CORS headers
      if (url.pathname === '/mcp') {
        const mcpResp = await handleMcpRequest(request, env, ctx, requestId, rateLimiter);
        console.log(
          '[REQUEST]',
          JSON.stringify({
            requestId,
            path: url.pathname,
            method: request.method,
            status: mcpResp.status,
            durationMs: Date.now() - startTime,
          })
        );
        return mcpResp;
      }

      const cors = resolveCorsOrigin(request, env);
      const corsHeaders = {
        ...(cors.headerValue ? { 'Access-Control-Allow-Origin': cors.headerValue } : {}),
        'Access-Control-Allow-Methods': 'GET, HEAD, POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, X-Idempotency-Key, X-Session-ID, X-Session-Token, MCP-Session-Id',
        'Access-Control-Expose-Headers': 'X-Trace-ID, X-Policy-Decision, X-Edge-Latency-Ms, X-Idempotency-Key, X-Session-Token',
        Vary: 'Origin',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'X-Request-ID': requestId,
      };

      if (request.method === 'OPTIONS') {
        return new Response(null, { status: cors.allowed ? 204 : 403, headers: corsHeaders });
      }

      if (!cors.allowed) {
        return new Response(JSON.stringify({ success: false, error: 'Origin not allowed', requestId }), {
          status: 403,
          headers: { 'Content-Type': 'application/json', ...corsHeaders },
        });
      }

      let response;
      if (url.pathname.startsWith('/api/guardrails/')) {
        response = await handleGuardrailsRoute(request, env, ctx, corsHeaders, requestId, rateLimiter);
      } else if (url.pathname === '/api/health' && (request.method === 'GET' || request.method === 'HEAD')) {
        const workersAI = Boolean(env.AI);
        const durableObjectLedger = Boolean(env.GUARDRAILS_LEDGER);
        const healthy = workersAI && durableObjectLedger;
        response = new Response(
          request.method === 'HEAD'
            ? null
            : JSON.stringify({
                status: healthy ? 'healthy' : 'degraded',
                capabilities: {
                  workersAI,
                  durableObjectLedger,
                  mcpEndpoint: '/mcp',
                },
                timestamp: new Date().toISOString(),
              }),
          {
            status: healthy ? 200 : 503,
            headers: { 'Content-Type': 'application/json', ...corsHeaders },
          }
        );
      } else {
        response = new Response(JSON.stringify({ success: false, error: 'Not Found', requestId }), {
          status: 404,
          headers: { 'Content-Type': 'application/json', ...corsHeaders },
        });
      }

      console.log(
        '[REQUEST]',
        JSON.stringify({
          requestId,
          path: url.pathname,
          method: request.method,
          status: response.status,
          durationMs: Date.now() - startTime,
        })
      );

      return response;
    } catch (err) {
      console.error(
        '[ERROR]',
        JSON.stringify({
          requestId,
          url: request.url,
          method: request.method,
          message: err?.message || 'Unexpected error',
        })
      );
      return new Response(
        JSON.stringify({
          success: false,
          error: 'Internal server error',
          requestId,
        }),
        {
          status: 500,
          headers: {
            'Content-Type': 'application/json',
            'Cache-Control': 'no-store',
            'X-Content-Type-Options': 'nosniff',
            'X-Request-ID': requestId,
          },
        }
      );
    }
  },
};
