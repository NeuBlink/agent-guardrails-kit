// NeuBlink Agent Guardrails Kit — Standalone Cloudflare Worker Entrypoint
// Routes Streamable HTTP MCP (/mcp), A2A v0.3 (/a2a), RFC 9728 OAuth Protected Resource
// Metadata (/.well-known/oauth-protected-resource), Guardrails API (/api/guardrails/*),
// and Health (/api/health).

import { GuardrailsLedgerDO, handleGuardrailsRoute, handleMcpRequest } from './guardrails.js';
import { handleA2aRequest } from './a2a.js';

export { GuardrailsLedgerDO };

const SECURITY_HEADERS = {
  'Strict-Transport-Security': 'max-age=63072000; includeSubDomains; preload',
  'Referrer-Policy': 'no-referrer',
};

export class PayloadTooLargeError extends Error {
  constructor(maxBytes) {
    super(`Request body exceeds ${maxBytes} bytes`);
    this.name = 'PayloadTooLargeError';
    this.status = 413;
  }
}

// Streaming bounded request body reader: cancels stream immediately with 413 if cumulative bytes exceed maxBytes.
export async function readBoundedText(request, maxBytes) {
  const contentLength = request.headers.get('content-length');
  if (contentLength !== null) {
    const declared = Number(contentLength);
    if (Number.isFinite(declared) && declared > maxBytes) {
      try {
        await request.body?.cancel();
      } catch {}
      throw new PayloadTooLargeError(maxBytes);
    }
  }

  if (!request.body) {
    return '';
  }

  const reader = request.body.getReader();
  const chunks = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        try {
          await reader.cancel();
        } catch {}
        throw new PayloadTooLargeError(maxBytes);
      }
      chunks.push(value);
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {}
  }

  if (totalBytes === 0) {
    return '';
  }

  const merged = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder('utf-8', { fatal: false }).decode(merged);
}

function resolveCorsOrigin(request, env) {
  const origin = request.headers.get('Origin');
  const configured = typeof env.ALLOWED_ORIGINS === 'string'
    ? env.ALLOWED_ORIGINS.split(',').map((o) => o.trim()).filter(Boolean)
    : [];

  if (!configured.length || configured.includes('*')) {
    return { allowed: true, headerValue: origin || null };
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

      // Streamable HTTP MCP endpoint handles its own origin-scoped CORS & RateLimit headers
      if (url.pathname === '/mcp') {
        const mcpResp = await handleMcpRequest(request, env, ctx, requestId);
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

      // Public A2A (Agent2Agent v0.3) JSON-RPC 2.0 endpoint
      if (url.pathname === '/a2a') {
        const a2aResp = await handleA2aRequest(request, env, ctx, requestId);
        console.log(
          '[REQUEST]',
          JSON.stringify({
            requestId,
            path: url.pathname,
            method: request.method,
            status: a2aResp.status,
            durationMs: Date.now() - startTime,
          })
        );
        return a2aResp;
      }

      // RFC 9728 OAuth 2.0 Protected Resource Metadata for MCP client discovery
      if (
        (url.pathname === '/.well-known/oauth-protected-resource' ||
          url.pathname === '/.well-known/oauth-protected-resource/mcp') &&
        (request.method === 'GET' || request.method === 'HEAD')
      ) {
        const metadataBody =
          request.method === 'HEAD'
            ? null
            : JSON.stringify(
                {
                  resource: 'https://api.neublink.com/mcp',
                  resource_name: 'NeuBlink Guardrails MCP Gateway',
                  resource_documentation: 'https://neublink.com/llms.txt',
                  bearer_methods_supported: ['header'],
                  scopes_supported: ['mcp:read', 'mcp:stage_write', 'mcp:triage'],
                  authorization_servers: [],
                },
                null,
                2
              );
        return new Response(metadataBody, {
          status: 200,
          headers: {
            'Content-Type': 'application/json; charset=utf-8',
            'Cache-Control': 'public, max-age=3600',
            Vary: 'Origin',
            'X-Content-Type-Options': 'nosniff',
            ...SECURITY_HEADERS,
            'X-Request-ID': requestId,
          },
        });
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
        ...SECURITY_HEADERS,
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
        response = await handleGuardrailsRoute(request, env, ctx, corsHeaders, requestId);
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
                  a2aEndpoint: '/a2a',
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
            ...SECURITY_HEADERS,
            'X-Request-ID': requestId,
          },
        }
      );
    }
  },
};
