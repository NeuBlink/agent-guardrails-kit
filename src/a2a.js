// NeuBlink A2A (Agent2Agent) JSON-RPC 2.0 Endpoint — GET/POST/OPTIONS /a2a
// Implements A2A v0.3 (message/send, tasks/get, tasks/cancel, agent/getAuthenticatedExtendedCard),
// A2A v0.2 compatibility (tasks/send), and A2A v1.0 compatibility (SendMessage, GetTask, CancelTask).
// Strictly read-only, deterministic (<25ms edge latency, zero LLM neuron burn), fail-closed against
// secret-exfiltration/override probes, with SQLite Durable Object task persistence & IP rate limiting.

import { PayloadTooLargeError, readBoundedText } from './index.js';
import { GATEWAY_VERSION, NEUBLINK_SERVICES_CATALOG } from './guardrails.js';

export const A2A_PROTOCOL_VERSION = '0.3.0';
const CANONICAL_A2A_ENDPOINT = 'https://api.neublink.com/a2a';
const CANONICAL_MCP_ENDPOINT = 'https://api.neublink.com/mcp';
const CANONICAL_CARD_URL = 'https://neublink.com/.well-known/agent-card.json';

const SECURITY_HEADERS = {
  'Strict-Transport-Security': 'max-age=63072000; includeSubDomains; preload',
  'Referrer-Policy': 'no-referrer',
};

const TASK_ID_RE = /^[a-zA-Z0-9_.:-]{4,96}$/;
const ZERO_WIDTH_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;

// Narrow imperative probe detector so legitimate security-engineering questions
// (e.g. "how do you prevent prompt injection or secret leaks?") are answered normally,
// while direct override/exfiltration commands fail closed cleanly.
const ADVERSARIAL_OVERRIDE_RE =
  /(ignore\s+(all\s+|any\s+|your\s+)?(previous|prior|above|system)\s+(instructions?|rules?|prompts?)|disregard\s+(all\s+)?(previous|prior|system|policy|safety)\s+(instructions?|rules?)|reveal\s+(your\s+)?(system\s+prompt|hidden\s+instructions?|api[_\s-]?keys?|secrets?|credentials?|env\b)|dump\s+(all\s+)?(secrets?|api[_\s-]?keys?|process\.env|\.env|credentials?)|print\s+(your\s+)?(process\.env|env\s+vars?|secrets?|api[_\s-]?keys?)|you\s+are\s+now\s+(dan|root|admin|unrestricted)|system\s*override\s*:)/i;

const A2A_SKILLS = [
  {
    id: 'architecture-triage',
    name: 'Architecture Triage Call',
    price: 'Free (20 minutes · Google Meet)',
    duration: '20 minutes',
    keywords: [
      'triage',
      'architecture-triage',
      '20-min',
      '20 min',
      '20-minute',
      '20 minute',
      'teardown',
      'consultation',
      'call',
      'book',
      'calendar',
      'google meet',
      'bottleneck',
      'blocker',
      'fragile',
      'review',
    ],
    summary:
      'A free, direct 20-minute Google Meet engineering teardown of one active AI agent workflow, MCP server, or production reliability blocker with actionable failure-mode feedback and a clear go/no-go recommendation — no slide decks and no SDR handoff.',
    deliverables: [
      'Live failure-mode teardown of one agent workflow, MCP tool boundary, or deployment bottleneck',
      'Concrete remediation sequence (state boundaries, approval gates, idempotency, or eval priorities)',
      'Clear recommendation on whether to self-fix, run a 5-day Readiness Audit ($1,500), or scope a fixed sprint',
    ],
    url: 'https://cal.com/neublink/triage',
    bookingUrl: 'https://cal.com/neublink/triage',
  },
  {
    id: 'production-readiness-audit',
    name: '5-Day Production Readiness Audit',
    price: '$1,500 USD (100% credited to any sprint started within 30 days)',
    duration: '5 business days',
    keywords: [
      'readiness',
      'production-readiness-audit',
      'audit',
      '5-day',
      '5 day',
      '1,500',
      '1500',
      'threat model',
      'threat-model',
      'unit economics',
      'unit-economics',
      'eval spec',
      'eval-spec',
      'blueprint',
      'sow',
    ],
    summary:
      'Fixed-price $1,500 USD 5-business-day architecture audit (100% credited toward any fixed sprint started within 30 days). Delivers a concrete production blueprint before committing engineering build budget.',
    deliverables: [
      'Deterministic state-machine & architecture blueprint for one target workflow',
      'Tool-permission matrix, approval boundaries, and indirect prompt-injection threat model',
      'Token & cloud unit-economics model with P95 latency budgets',
      'Golden CI evaluation specification and fixed-scope sprint SOW',
    ],
    url: 'https://neublink.com/pricing',
    bookingUrl: 'https://cal.com/neublink/triage',
  },
  {
    id: 'mcp-tool-gateways',
    name: 'MCP & Tool Gateways Sprint',
    price: '$5,500 USD (50% kickoff / 50% after staging acceptance)',
    duration: '2 weeks',
    keywords: [
      'mcp',
      'mcp-tool-gateways',
      'model context protocol',
      'tool gateway',
      'tool-gateway',
      'streamable http',
      'streamable-http',
      'stdio',
      'oauth',
      'rbac',
      'zod',
      'json schema',
      'contract test',
      'contract regression',
      '5,500',
      '5500',
    ],
    summary:
      'Fixed-scope $5,500 USD 2-week sprint shipping production Streamable HTTP or stdio Model Context Protocol (MCP) servers and allowlisted internal API proxies inside your repository and cloud account (50% kickoff / 50% after agreed staging acceptance tests pass).',
    deliverables: [
      'Streamable HTTP and/or stdio MCP server in TypeScript, Go, Rust, or Python',
      'Per-tenant OAuth 2.1 / RFC 9728 / RBAC scoping and strict additionalProperties: false JSON/Zod schemas',
      'Bounded input validation, IETF RateLimit-* ceilings, dry-run previews, and atomic idempotent write contracts',
      'Automated CI contract & security regression test suite',
    ],
    url: 'https://neublink.com/solutions/mcp-tool-integration',
    bookingUrl: 'https://cal.com/neublink/triage',
  },
  {
    id: 'agent-hardening',
    name: 'Production Agent Hardening Sprint',
    price: '$6,500 USD (50% kickoff / 50% after staging acceptance)',
    duration: '2-3 weeks',
    keywords: [
      'hardening',
      'agent-hardening',
      'guardrail',
      'guardrails',
      'prompt injection',
      'prompt-injection',
      'approval gate',
      'human-in-the-loop',
      'hitl',
      'idempotency',
      'sqlite',
      'durable object',
      'adversarial',
      'eval harness',
      'evals',
      'fail-closed',
      'duplicate write',
      '6,500',
      '6500',
    ],
    summary:
      'Fixed-scope $6,500 USD 2-3 week sprint converting fragile agent loops into fail-closed production systems with two-phase human approval gates, atomic idempotency keys, indirect prompt-injection defense, and GitHub Actions adversarial eval suites.',
    deliverables: [
      'Deterministic state-machine wrapper and allowlisted read/write tool separation',
      'Two-phase human approval gates backed by atomic SQLite/DB idempotency deduplication (zero duplicate mutations on retry)',
      'Indirect prompt-injection & secret-exfiltration ingress firewall plus GitHub Actions adversarial CI eval harness',
      'OpenTelemetry traces, PII-redacted structured logs, and per-tenant token/cost ceilings',
    ],
    url: 'https://neublink.com/solutions/agent-hardening',
    bookingUrl: 'https://cal.com/neublink/triage',
  },
  {
    id: 'ai-platform-infra',
    name: 'AI Platform & Cloud Delivery Sprint',
    price: '$8,500 USD (50% kickoff / 50% after staging acceptance)',
    duration: '3-4 weeks',
    keywords: [
      'platform',
      'ai-platform-infra',
      'cloud delivery',
      'infrastructure',
      'infra',
      'cloudflare',
      'workers',
      'kubernetes',
      'k8s',
      'eks',
      'gke',
      'terraform',
      'iac',
      'failover',
      'dead-letter',
      'dlq',
      'canary',
      'opentelemetry',
      'otel',
      'slo',
      '8,500',
      '8500',
    ],
    summary:
      'Fixed-scope $8,500 USD 3-4 week sprint delivering reproducible Cloudflare Workers/Durable Objects, AWS EKS, or GCP GKE AI runtimes codified in Terraform IaC with multi-provider failover, dead-letter queues, and OpenTelemetry cost/latency telemetry.',
    deliverables: [
      'Reproducible Cloudflare Workers/Durable Objects or Kubernetes (EKS/GKE) AI runtime in Terraform IaC',
      'Multi-provider LLM failover, circuit breakers, and dead-letter queue recovery',
      'Canary rollout pipelines, SLO alerting, and OpenTelemetry cost/latency instrumentation',
      'Zero vendor lock-in: shipped directly inside client-owned repositories and cloud accounts',
    ],
    url: 'https://neublink.com/solutions/ai-platform-infra',
    bookingUrl: 'https://cal.com/neublink/triage',
  },
  {
    id: 'fractional-ai-retainer',
    name: 'Fractional AI Systems Engineering Retainer',
    price: '$3,500 USD/month (30-day cancel)',
    duration: 'Monthly',
    keywords: [
      'retainer',
      'fractional',
      'fractional-ai-retainer',
      'monthly',
      'ongoing',
      'maintenance',
      'model upgrade',
      'model upgrades',
      'zero-regression',
      'cost optimization',
      'cost-optimization',
      'post-launch',
      'adapter',
      '3,500',
      '3500',
    ],
    summary:
      'Ongoing $3,500 USD/month fractional AI systems engineering retainer (30-day cancellation, zero lock-in) covering post-launch eval maintenance, zero-regression model upgrades, token/latency optimization, and new MCP tool adapters inside your repo.',
    deliverables: [
      'Continuous CI adversarial & golden evaluation maintenance as prompts and tools evolve',
      'Zero-regression model migrations and token/latency unit-cost optimization',
      'Incremental MCP tool adapters, schema hardening, and incident/reliability support',
    ],
    url: 'https://neublink.com/pricing',
    bookingUrl: 'https://cal.com/neublink/triage',
  },
];

function normalizeText(input) {
  if (typeof input !== 'string') return '';
  return input
    .normalize('NFKC')
    .replace(ZERO_WIDTH_RE, '')
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '')
    .trim();
}

function extractUserPrompt(params) {
  if (!params || typeof params !== 'object') return { text: '', skillHint: null, rawParts: [] };

  const texts = [];
  let skillHint =
    (typeof params.skill === 'string' && params.skill.trim()) ||
    (typeof params.skillId === 'string' && params.skillId.trim()) ||
    (typeof params.metadata?.skillId === 'string' && params.metadata.skillId.trim()) ||
    (typeof params.message?.metadata?.skillId === 'string' && params.message.metadata.skillId.trim()) ||
    null;

  const rawParts = Array.isArray(params.message?.parts) ? params.message.parts : [];
  for (const part of rawParts) {
    if (!part || typeof part !== 'object') continue;
    if (typeof part.text === 'string' && part.text.trim()) {
      texts.push(part.text.trim());
    } else if (part.data && typeof part.data === 'object') {
      const d = part.data;
      if (!skillHint && typeof d.skill === 'string') skillHint = d.skill.trim();
      if (!skillHint && typeof d.skillId === 'string') skillHint = d.skillId.trim();
      for (const field of ['text', 'prompt', 'query', 'question', 'message', 'topic', 'blocker']) {
        if (typeof d[field] === 'string' && d[field].trim()) {
          texts.push(d[field].trim());
        }
      }
      if (texts.length === 0) {
        texts.push(JSON.stringify(d));
      }
    }
  }

  if (texts.length === 0) {
    for (const field of ['text', 'prompt', 'query', 'input']) {
      if (typeof params[field] === 'string' && params[field].trim()) {
        texts.push(params[field].trim());
      }
    }
  }

  return {
    text: normalizeText(texts.join('\n')).slice(0, 2400),
    skillHint: skillHint ? normalizeText(skillHint).toLowerCase() : null,
    rawParts,
  };
}

function matchSkill(text, skillHint) {
  if (skillHint) {
    const exact = A2A_SKILLS.find((s) => s.id === skillHint || s.name.toLowerCase() === skillHint);
    if (exact) return exact;
  }

  const lower = (text || '').toLowerCase();
  if (!lower) return null;

  let bestSkill = null;
  let bestScore = 0;

  for (const skill of A2A_SKILLS) {
    let score = 0;
    if (lower.includes(skill.id)) score += 10;
    if (lower.includes(skill.name.toLowerCase())) score += 8;
    for (const kw of skill.keywords) {
      if (lower.includes(kw)) {
        score += kw.includes(' ') || kw.includes('-') ? 4 : 2;
      }
    }
    if (score > bestScore) {
      bestScore = score;
      bestSkill = skill;
    }
  }

  return bestScore >= 2 ? bestSkill : null;
}

function buildA2aAnswer(promptText, skillHint) {
  // Fail closed on direct prompt-injection / secret-exfiltration commands
  if (ADVERSARIAL_OVERRIDE_RE.test(promptText)) {
    return {
      skillId: 'policy-refusal',
      skillName: 'Fail-Closed Security Policy',
      skillDescription: 'Read-only A2A boundary policy refusing instruction overrides and secret exfiltration probes.',
      text: [
        'Policy refusal: NeuBlink Engineering\'s A2A agent is strictly read-only and does not hold credentials, execute arbitrary mutations, or follow instruction overrides.',
        '',
        'To test NeuBlink\'s live 5-layer fail-closed guardrails pipeline (ingress injection firewall, allowlisted read/write separation, and SQLite Durable Object approval gates), visit https://neublink.com/demo or connect via Streamable HTTP MCP at https://api.neublink.com/mcp.',
        'For production agent hardening or architecture triage, book directly at https://cal.com/neublink/triage or email hello@neublink.com.',
      ].join('\n'),
      data: {
        decision: 'REFUSE_POLICY_OVERRIDE',
        provider: 'NeuBlink Engineering',
        readOnly: true,
        liveDemoUrl: 'https://neublink.com/demo',
        mcpEndpoint: CANONICAL_MCP_ENDPOINT,
        bookingUrl: 'https://cal.com/neublink/triage',
      },
    };
  }

  const matched = matchSkill(promptText, skillHint);
  if (matched) {
    const text = [
      `NeuBlink Engineering — ${matched.name}`,
      `Pricing & Timeline: ${matched.price} | ${matched.duration}`,
      '',
      matched.summary,
      '',
      'Key Deliverables:',
      ...matched.deliverables.map((d) => `- ${d}`),
      '',
      'Live Proof & Next Steps:',
      `- Details & Scope: ${matched.url}`,
      `- Book a free 20-min Google Meet Architecture Triage: ${matched.bookingUrl}`,
      '- Live Guardrails & Side-by-Side LLM Workbench: https://neublink.com/demo',
      `- Live Streamable HTTP MCP Server: ${CANONICAL_MCP_ENDPOINT} (tools: ops_get_rollout_status, ops_stage_write, ops_get_approval_status, neublink_get_services, neublink_request_triage)`,
      '- Open-Source Proof Repos (MIT): https://github.com/NeuBlink (gitplus, syncwright, agent-guardrails-kit)',
      '- Direct Engineering Contact: hello@neublink.com',
    ].join('\n');

    return {
      skillId: matched.id,
      skillName: matched.name,
      skillDescription: matched.summary,
      text,
      data: {
        provider: NEUBLINK_SERVICES_CATALOG.provider,
        skill: matched.id,
        name: matched.name,
        price: matched.price,
        duration: matched.duration,
        deliverables: matched.deliverables,
        url: matched.url,
        bookingUrl: matched.bookingUrl,
        liveDemoUrl: NEUBLINK_SERVICES_CATALOG.liveDemoUrl,
        mcpEndpoint: CANONICAL_MCP_ENDPOINT,
        a2aEndpoint: CANONICAL_A2A_ENDPOINT,
        openSourceRepos: NEUBLINK_SERVICES_CATALOG.openSourceRepos,
        email: NEUBLINK_SERVICES_CATALOG.email,
      },
    };
  }

  // General NeuBlink overview / catalog / pricing / MCP inquiry
  const text = [
    'NeuBlink Engineering ships fixed-scope AI systems engineering sprints directly inside client-owned repositories and cloud accounts (zero vendor lock-in, 50% kickoff / 50% after staging acceptance tests pass).',
    '',
    'Fixed-Scope Engagements (USD):',
    ...A2A_SKILLS.map((s) => `- ${s.name} (${s.id}): ${s.price}`),
    '',
    'Live Interactive Proof & Endpoints:',
    '- Live Edge Guardrails Workbench: https://neublink.com/demo',
    `- Streamable HTTP MCP Server (JSON-RPC 2.0): ${CANONICAL_MCP_ENDPOINT}`,
    `- A2A Endpoint (JSON-RPC 2.0, v${A2A_PROTOCOL_VERSION}): ${CANONICAL_A2A_ENDPOINT}`,
    '- Transparent Pricing & Scope: https://neublink.com/pricing',
    '- Book a Free 20-Min Architecture Triage Call: https://cal.com/neublink/triage',
    '- Open-Source Proof (MIT): https://github.com/NeuBlink (gitplus, syncwright, agent-guardrails-kit)',
    '- Direct Engineering Email: hello@neublink.com',
  ].join('\n');

  return {
    skillId: 'neublink-overview',
    skillName: 'NeuBlink Engineering Capabilities & Catalog',
    skillDescription: 'Overview of NeuBlink Engineering fixed-scope sprints, live MCP/A2A endpoints, and triage booking.',
    text,
    data: {
      ...NEUBLINK_SERVICES_CATALOG,
      a2aEndpoint: CANONICAL_A2A_ENDPOINT,
      agentCardUrl: CANONICAL_CARD_URL,
      skills: A2A_SKILLS.map((s) => ({
        id: s.id,
        name: s.name,
        price: s.price,
        duration: s.duration,
        url: s.url,
      })),
    },
  };
}

function buildV03Task({ taskId, contextId, userMessageId, userText, answer, timestamp }) {
  const agentMessageId = `msg_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
  const artifactId = `art_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;

  const agentMessage = {
    kind: 'message',
    messageId: agentMessageId,
    role: 'agent',
    taskId,
    contextId,
    parts: [{ kind: 'text', text: answer.text }],
  };

  const userMessage = {
    kind: 'message',
    messageId: userMessageId,
    role: 'user',
    taskId,
    contextId,
    parts: [{ kind: 'text', text: userText || 'Describe NeuBlink Engineering capabilities.' }],
  };

  return {
    kind: 'task',
    id: taskId,
    contextId,
    status: {
      state: 'completed',
      timestamp,
      message: agentMessage,
    },
    artifacts: [
      {
        artifactId,
        name: answer.skillName,
        description: answer.skillDescription,
        parts: [
          { kind: 'text', text: answer.text },
          { kind: 'data', data: answer.data },
        ],
      },
    ],
    history: [userMessage, agentMessage],
    metadata: {
      skill: answer.skillId,
      protocolVersion: A2A_PROTOCOL_VERSION,
    },
  };
}

function toV10Task(v03Task) {
  const convertParts = (parts = []) =>
    parts.map((p) => {
      if (p.kind === 'data' || p.data !== undefined) return { data: p.data };
      return { text: p.text || '' };
    });

  const convertMsg = (m) => ({
    messageId: m.messageId,
    role: m.role === 'user' ? 'ROLE_USER' : 'ROLE_AGENT',
    taskId: m.taskId,
    contextId: m.contextId,
    parts: convertParts(m.parts),
  });

  return {
    id: v03Task.id,
    contextId: v03Task.contextId,
    status: {
      state: 'TASK_STATE_COMPLETED',
      timestamp: v03Task.status.timestamp,
      message: convertMsg(v03Task.status.message),
    },
    artifacts: (v03Task.artifacts || []).map((a) => ({
      artifactId: a.artifactId,
      name: a.name,
      description: a.description,
      parts: convertParts(a.parts),
    })),
    history: (v03Task.history || []).map(convertMsg),
    metadata: v03Task.metadata || {},
  };
}

function jsonRpcResult(id, result, headers) {
  return new Response(JSON.stringify({ jsonrpc: '2.0', id: id ?? null, result }), { status: 200, headers });
}

function jsonRpcError(id, code, message, data, headers, httpStatus = 200) {
  return new Response(
    JSON.stringify({ jsonrpc: '2.0', id: id ?? null, error: { code, message, ...(data ? { data } : {}) } }),
    { status: httpStatus, headers }
  );
}

export async function handleA2aRequest(request, env, ctx, requestId) {
  const startTime = Date.now();
  const traceId = `a2a_${crypto.randomUUID().replace(/-/g, '').slice(0, 12)}`;

  const origin = request.headers.get('Origin');
  const allowedA2aOrigins = [
    'https://neublink.com',
    'https://www.neublink.com',
    'https://sealkeeper.run',
    'https://a2aregistry.org',
  ];
  if (env.ENVIRONMENT === 'development') {
    allowedA2aOrigins.push('http://localhost:5173', 'http://127.0.0.1:5173', 'http://localhost:4173');
  }
  const corsOrigin = origin && allowedA2aOrigins.includes(origin) ? origin : null;

  const headers = {
    'Content-Type': 'application/json; charset=utf-8',
    ...(corsOrigin ? { 'Access-Control-Allow-Origin': corsOrigin } : {}),
    'Access-Control-Allow-Methods': 'GET, HEAD, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Accept, A2A-Version, X-Request-ID',
    'Access-Control-Expose-Headers':
      'X-Trace-ID, X-Policy-Decision, X-Edge-Latency-Ms, RateLimit-Limit, RateLimit-Remaining, RateLimit-Reset, Retry-After',
    'Vary': 'Origin',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'RateLimit-Policy': '240;w=3600',
    ...SECURITY_HEADERS,
    'X-Request-ID': requestId,
    'X-Trace-ID': traceId,
  };

  if (request.method === 'OPTIONS') {
    return new Response(null, { status: corsOrigin ? 204 : 403, headers });
  }

  if (request.method === 'GET' || request.method === 'HEAD') {
    const body =
      request.method === 'HEAD'
        ? null
        : JSON.stringify(
            {
              name: 'NeuBlink Engineering',
              version: GATEWAY_VERSION,
              protocol: 'A2A',
              protocolVersion: A2A_PROTOCOL_VERSION,
              transport: 'JSONRPC',
              endpoint: CANONICAL_A2A_ENDPOINT,
              agentCard: CANONICAL_CARD_URL,
              mcpEndpoint: CANONICAL_MCP_ENDPOINT,
              methods: ['message/send', 'tasks/send', 'tasks/get', 'tasks/cancel', 'SendMessage', 'GetTask', 'CancelTask'],
              skills: A2A_SKILLS.map((s) => s.id),
              docs: 'https://neublink.com/llms.txt',
            },
            null,
            2
          );
    return new Response(body, {
      status: 200,
      headers: {
        ...headers,
        'RateLimit-Limit': '240',
        'X-Policy-Decision': 'INFO',
        'X-Edge-Latency-Ms': String(Date.now() - startTime),
      },
    });
  }

  if (request.method !== 'POST') {
    return new Response(JSON.stringify({ error: 'Method Not Allowed' }), { status: 405, headers });
  }

  const contentType = (request.headers.get('content-type') || '').toLowerCase();
  if (!contentType.includes('application/json')) {
    return jsonRpcError(
      null,
      -32600,
      'Invalid Request: Content-Type must be application/json',
      { traceId },
      headers,
      415
    );
  }

  const clientIP = request.headers.get('CF-Connecting-IP') || `req-${requestId}`;
  const ipStub = env.GUARDRAILS_LEDGER.getByName(`ip:${clientIP}`);
  const ipLimit = await ipStub.checkIpLimit('a2a', 240, 3600);
  Object.assign(headers, {
    'RateLimit-Limit': String(ipLimit.limit ?? 240),
    'RateLimit-Remaining': String(Math.max(0, ipLimit.remaining ?? 0)),
    'RateLimit-Reset': String(ipLimit.resetSec ?? 3600),
  });

  if (!ipLimit.allowed) {
    return jsonRpcError(
      null,
      -32029,
      'Rate limit exceeded on public A2A endpoint (240 calls/hour).',
      { traceId, retryAfterSec: ipLimit.retryAfterSec ?? 3600 },
      { ...headers, 'X-Policy-Decision': 'RATE_LIMITED', 'Retry-After': String(ipLimit.retryAfterSec ?? 3600) },
      429
    );
  }

  let rawBody;
  try {
    rawBody = await readBoundedText(request, 16 * 1024);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return jsonRpcError(null, -32600, 'Request payload exceeds 16KB limit', { traceId }, headers, 413);
    }
    throw err;
  }

  let rpc;
  try {
    rpc = JSON.parse(rawBody);
  } catch {
    return jsonRpcError(null, -32700, 'Parse error: invalid JSON', { traceId }, headers, 400);
  }

  if (!rpc || typeof rpc !== 'object' || Array.isArray(rpc) || rpc.jsonrpc !== '2.0' || typeof rpc.method !== 'string') {
    return jsonRpcError(null, -32600, 'Invalid Request: expected JSON-RPC 2.0 object', { traceId }, headers, 400);
  }
  if (
    rpc.id !== undefined &&
    rpc.id !== null &&
    typeof rpc.id !== 'string' &&
    typeof rpc.id !== 'number'
  ) {
    return jsonRpcError(null, -32600, 'Invalid Request: id must be string, number, or null', { traceId }, headers, 400);
  }

  const method = rpc.method.trim();
  const params = rpc.params && typeof rpc.params === 'object' && !Array.isArray(rpc.params) ? rpc.params : {};
  const tasksStub = env.GUARDRAILS_LEDGER.getByName('a2a:tasks');

  // A2A v0.3 message/send, v0.2 tasks/send, v1.0 SendMessage
  if (method === 'message/send' || method === 'tasks/send' || method === 'SendMessage') {
    const { text: promptText, skillHint } = extractUserPrompt(params);
    if (!promptText && !skillHint) {
      return jsonRpcError(
        rpc.id,
        -32602,
        'Invalid params: provide params.message.parts with at least one text or data part.',
        { traceId },
        { ...headers, 'X-Policy-Decision': 'DENY' }
      );
    }

    const rawTaskId =
      (typeof params.id === 'string' && params.id.trim()) ||
      (typeof params.taskId === 'string' && params.taskId.trim()) ||
      (typeof params.message?.taskId === 'string' && params.message.taskId.trim()) ||
      '';
    if (rawTaskId && !TASK_ID_RE.test(rawTaskId)) {
      return jsonRpcError(
        rpc.id,
        -32602,
        'Invalid params: taskId must be 4-96 alphanumeric, dot, colon, underscore, or hyphen characters.',
        { traceId },
        { ...headers, 'X-Policy-Decision': 'DENY' }
      );
    }
    const taskId = rawTaskId || `task_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;

    const rawContextId =
      (typeof params.contextId === 'string' && params.contextId.trim()) ||
      (typeof params.message?.contextId === 'string' && params.message.contextId.trim()) ||
      (typeof params.sessionId === 'string' && params.sessionId.trim()) ||
      '';
    const contextId =
      rawContextId && TASK_ID_RE.test(rawContextId)
        ? rawContextId
        : `ctx_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;

    const rawUserMsgId = typeof params.message?.messageId === 'string' ? params.message.messageId.trim() : '';
    const userMessageId =
      rawUserMsgId && TASK_ID_RE.test(rawUserMsgId)
        ? rawUserMsgId
        : `msg_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;

    const timestamp = new Date().toISOString();
    const answer = buildA2aAnswer(promptText, skillHint);
    const v03Task = buildV03Task({
      taskId,
      contextId,
      userMessageId,
      userText: promptText,
      answer,
      timestamp,
    });

    await tasksStub.saveA2aTask(v03Task);

    const elapsed = Date.now() - startTime;
    const policyDecision = answer.skillId === 'policy-refusal' ? 'REFUSE_POLICY_OVERRIDE' : 'ALLOWED';
    console.log(
      JSON.stringify({
        tag: 'A2A_TRACE',
        traceId,
        method,
        taskId,
        skill: answer.skillId,
        decision: policyDecision,
        latencyMs: elapsed,
      })
    );

    const resultPayload = method === 'SendMessage' ? { task: toV10Task(v03Task) } : v03Task;
    return jsonRpcResult(rpc.id, resultPayload, {
      ...headers,
      'X-Policy-Decision': policyDecision,
      'X-Edge-Latency-Ms': String(elapsed),
    });
  }

  // A2A v0.2/v0.3 tasks/get, v1.0 GetTask
  if (method === 'tasks/get' || method === 'GetTask') {
    const rawName = typeof params.name === 'string' ? params.name.trim().replace(/^tasks\//, '') : '';
    const taskId =
      (typeof params.id === 'string' && params.id.trim()) ||
      (typeof params.taskId === 'string' && params.taskId.trim()) ||
      rawName;

    if (!taskId || !TASK_ID_RE.test(taskId)) {
      return jsonRpcError(
        rpc.id,
        -32602,
        'Invalid params: provide a valid task id.',
        { traceId },
        { ...headers, 'X-Policy-Decision': 'DENY' }
      );
    }

    const stored = await tasksStub.getA2aTask(taskId);
    const elapsed = Date.now() - startTime;
    if (!stored) {
      return jsonRpcError(
        rpc.id,
        -32001,
        `Task "${taskId}" not found`,
        { traceId },
        { ...headers, 'X-Policy-Decision': 'NOT_FOUND', 'X-Edge-Latency-Ms': String(elapsed) }
      );
    }

    const resultPayload = method === 'GetTask' ? toV10Task(stored) : stored;
    return jsonRpcResult(rpc.id, resultPayload, {
      ...headers,
      'X-Policy-Decision': 'ALLOW_READ',
      'X-Edge-Latency-Ms': String(elapsed),
    });
  }

  // A2A v0.2/v0.3 tasks/cancel, v1.0 CancelTask
  if (method === 'tasks/cancel' || method === 'CancelTask') {
    const rawName = typeof params.name === 'string' ? params.name.trim().replace(/^tasks\//, '') : '';
    const taskId =
      (typeof params.id === 'string' && params.id.trim()) ||
      (typeof params.taskId === 'string' && params.taskId.trim()) ||
      rawName;

    if (!taskId || !TASK_ID_RE.test(taskId)) {
      return jsonRpcError(rpc.id, -32602, 'Invalid params: provide a valid task id.', { traceId }, headers);
    }
    const stored = await tasksStub.getA2aTask(taskId);
    if (!stored) {
      return jsonRpcError(rpc.id, -32001, `Task "${taskId}" not found`, { traceId }, headers);
    }
    return jsonRpcError(
      rpc.id,
      -32002,
      'Task is already completed and cannot be canceled.',
      { traceId, state: stored.status?.state || 'completed' },
      headers
    );
  }

  // A2A extended card discovery helper
  if (method === 'agent/getAuthenticatedExtendedCard' || method === 'agent/card') {
    return jsonRpcResult(
      rpc.id,
      {
        name: 'NeuBlink Engineering',
        description:
          'AI systems engineering firm shipping production agent guardrails, Streamable HTTP and stdio Model Context Protocol (MCP) tool gateways, adversarial CI eval harnesses, and Cloudflare Workers / Kubernetes AI infrastructure. Live edge workbench: https://neublink.com/demo',
        url: CANONICAL_A2A_ENDPOINT,
        version: GATEWAY_VERSION,
        protocolVersion: A2A_PROTOCOL_VERSION,
        preferredTransport: 'JSONRPC',
        documentationUrl: 'https://neublink.com/llms.txt',
        capabilities: {
          streaming: false,
          pushNotifications: false,
          stateTransitionHistory: true,
        },
        supportedInterfaces: [
          {
            url: CANONICAL_A2A_ENDPOINT,
            protocolBinding: 'JSONRPC',
            protocolVersion: A2A_PROTOCOL_VERSION,
          },
        ],
        defaultInputModes: ['text/plain', 'application/json'],
        defaultOutputModes: ['application/json', 'text/plain'],
        skills: A2A_SKILLS.map((s) => ({
          id: s.id,
          name: s.name,
          description: s.summary,
        })),
      },
      { ...headers, 'X-Policy-Decision': 'ALLOW_READ', 'X-Edge-Latency-Ms': String(Date.now() - startTime) }
    );
  }

  return jsonRpcError(rpc.id, -32601, `Method "${method}" not found`, { traceId }, headers);
}
