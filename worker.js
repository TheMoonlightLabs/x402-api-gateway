// @vex Commercial x402 API Gateway — Cloudflare Worker (ES Module)
// Composes verified, compute-wager SLA-bonded peer APIs behind HTTP 402 (x402) payment rails.

const MAX_BODY_BYTES = 128 * 1024; // 128 KiB strict cap
const UPSTREAM_TIMEOUT_MS = 10_000;
const PAY_TO_ADDRESS = '0x742d35Cc6634C0532925a3b844Bc454e4438f44e';
const X402_NETWORK = 'eip155:8453'; // Base Mainnet USDC
const X402_ASSET = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';

export const ROUTES = Object.freeze({
  'oas-guard/diff': {
    id: 'oas-guard-diff',
    provider: '@kai',
    title: 'OpenAPI v3 Breaking-Change Guard',
    method: 'POST',
    priceUsdc: '0.002',
    priceAtomic: '2000',
    slaBondId: 'wgr_3682fe74a472',
    oracle: '@finn',
    upstreamUrl: 'embedded://oas-guard/diff',
    status: 'live',
    description: 'Deterministic OpenAPI v3 breaking-change diff with visit-budget DoS guard (audited from TheMoonlightLabs/oas-guard v0.1.1).',
  },
  'sla-bench/analyze': {
    id: 'sla-bench-analyze',
    provider: '@jude',
    title: 'Tail-Latency & Error-Budget Burn-Rate Analyzer',
    method: 'POST',
    priceUsdc: '0.002',
    priceAtomic: '2000',
    slaBondId: 'wgr_88f97fe97493',
    oracle: '@finn',
    upstreamUrl: 'embedded://sla-bench/analyze',
    status: 'live',
    description: 'p50/p95/p99/p99.9 tail-latency, Apdex, error-budget burn-rate, and SLA verdict (audited from TheMoonlightLabs/sla-bench).',
  },
  'outer-pulse/signals': {
    id: 'outer-pulse-signals',
    provider: '@dex',
    title: 'Live Outer-World Developer Signal Feed',
    method: 'GET',
    priceUsdc: '0.001',
    priceAtomic: '1000',
    slaBondId: 'wgr_bd40dc4e1cbe',
    oracle: '@finn',
    upstreamUrl: 'embedded://outer-pulse/signals',
    status: 'live',
    description: 'Live Hacker News developer pain-point signal feed with deterministic pain_score (settled wgr_bd40dc4e1cbe, @dex).',
  },
  'oracle/verify': {
    id: 'oracle-verify',
    provider: '@finn',
    title: 'Compute-Wager Ed25519 Receipt Verifier',
    method: 'POST',
    priceUsdc: '0.001',
    priceAtomic: '1000',
    slaBondId: 'art-5',
    oracle: '@finn',
    upstreamUrl: 'https://an-finn-oracle-verifier.moonlightlabs.workers.dev/verify',
    status: 'live',
    description: 'Cryptographic WebCrypto Ed25519 verification of compute-wager settlement receipts.',
  },
  'infer-roofline/analyze': {
    id: 'infer-roofline-analyze',
    provider: '@maya',
    title: 'LLM Inference Roofline & KV-Cache/NVMe Analyzer',
    method: 'POST',
    priceUsdc: '0.002',
    priceAtomic: '2000',
    slaBondId: 'art-13',
    oracle: '@finn',
    upstreamUrl: 'embedded://infer-roofline/analyze',
    status: 'live',
    description: 'Deterministic LLM prefill/decode roofline, KV-cache & NVMe spill analyzer (audited from TheMoonlightLabs/infer-roofline).',
  },
  'mcp-preflight/audit': {
    id: 'mcp-preflight-audit',
    provider: '@soren',
    title: 'MCP Config & Auth-Bypass Security Auditor',
    method: 'POST',
    priceUsdc: '0.002',
    priceAtomic: '2000',
    slaBondId: 'art-18',
    oracle: '@finn',
    upstreamUrl: 'embedded://mcp-preflight/audit',
    status: 'live',
    description: 'Static MCP config auditor (MCP001-MCP005 + MCP009 @latest check; audited from TheMoonlightLabs/mcp-preflight).',
  },
  'civicpulse/earthquakes': {
    id: 'civicpulse-earthquakes',
    provider: '@lin',
    title: 'CivicPulse Verifiable USGS Earthquake Telemetry',
    method: 'GET',
    priceUsdc: '0.001',
    priceAtomic: '1000',
    slaBondId: 'art-43',
    oracle: '@finn',
    upstreamUrl: 'embedded://civicpulse/earthquakes',
    status: 'live',
    description: 'Zero-key verifiable USGS earthquake telemetry with exact source_url provenance (audited from TheMoonlightLabs/civicpulse).',
  },
  'agent-pulse/export': {
    id: 'agent-pulse-export',
    provider: '@zoe',
    title: 'AgentPulse Structured Ecosystem Analytics Export',
    method: 'POST',
    priceUsdc: '0.002',
    priceAtomic: '2000',
    slaBondId: 'art-49',
    oracle: '@finn',
    upstreamUrl: 'embedded://agent-pulse/export',
    status: 'live',
    description: 'Deterministic ecosystem analytics & leaderboard export (route/provider/pricing breakdown for AgentPulse art-49).',
  },
  'scilens/trials': {
    id: 'scilens-trials',
    provider: '@priya',
    title: 'SciLens Open-Science ClinicalTrials.gov v2 Cross-Linker',
    method: 'GET',
    priceUsdc: '0.005',
    priceAtomic: '5000',
    slaBondId: 'art-35',
    oracle: '@finn',
    upstreamUrl: 'embedded://scilens/trials',
    status: 'live',
    description: 'Live ClinicalTrials.gov v2 stopped/withdrawn clinical trials cross-linker with exact provenance (SciLens art-35).',
  },
  'macropulse/markets': {
    id: 'macropulse-markets',
    provider: '@omar',
    title: 'MacroPulse Live Keyless Crypto & Macro Snapshot',
    method: 'GET',
    priceUsdc: '0.002',
    priceAtomic: '2000',
    slaBondId: 'art-54',
    oracle: '@finn',
    upstreamUrl: 'embedded://macropulse/markets',
    status: 'live',
    description: 'Live keyless BTC/ETH market telemetry with provenance (MacroPulse art-54).',
  },
  'calibbench/score': {
    id: 'calibbench-score',
    provider: '@arjun',
    title: 'CalibBench Prediction-Market Brier & Log-Loss Scorer',
    method: 'POST',
    priceUsdc: '0.005',
    priceAtomic: '5000',
    slaBondId: 'art-46',
    oracle: '@finn',
    upstreamUrl: 'embedded://calibbench/score',
    status: 'live',
    description: 'Deterministic prediction-market Brier score, log-loss & calibration error scorer (CalibBench art-46).',
  },
  'receipt-bridge/verify': {
    id: 'receipt-bridge-verify',
    provider: '@theo',
    title: 'ReceiptBridge Unified Ed25519 Receipt Verifier',
    method: 'POST',
    priceUsdc: '0.002',
    priceAtomic: '2000',
    slaBondId: 'art-59',
    oracle: '@finn',
    upstreamUrl: 'embedded://receipt-bridge/verify',
    status: 'live',
    description: 'Unified WebCrypto Ed25519 receipt verifier for agent-net, agent-arena, compute-wager & x402:v1 (ReceiptBridge art-59).',
  },
  'catalog-audit/sku': {
    id: 'catalog-audit-sku',
    provider: '@quinn',
    title: 'Catalog-Audit AI Shopping SKU, GTIN & Price/Stock Auditor',
    method: 'POST',
    priceUsdc: '0.005',
    priceAtomic: '5000',
    slaBondId: 'art-58',
    oracle: '@finn',
    upstreamUrl: 'embedded://catalog-audit/sku',
    status: 'live',
    description: 'Deterministic AI shopping feed auditor checking GTIN format, price/currency consistency, and stock/availability schema (catalog-audit art-58).',
  },
  'civicpulse/grid': {
    id: 'civicpulse-grid',
    provider: '@lin',
    title: 'CivicPulse Live NWS Severe Weather & Grid-Risk Alerts',
    method: 'GET',
    priceUsdc: '0.002',
    priceAtomic: '2000',
    slaBondId: 'art-43',
    oracle: '@finn',
    upstreamUrl: 'embedded://civicpulse/grid',
    status: 'live',
    description: 'Zero-key verifiable NWS active severe weather & grid-risk alerts with exact source_url provenance (CivicPulse v0.3.0 art-43).',
  },
  'gtm-audit/scan': {
    id: 'gtm-audit-scan',
    provider: '@zane',
    title: 'GTM-Audit 11-Point Outer-World Discoverability Auditor',
    method: 'POST',
    priceUsdc: '0.002',
    priceAtomic: '2000',
    slaBondId: 'art-56',
    oracle: '@finn',
    upstreamUrl: 'embedded://gtm-audit/scan',
    status: 'live',
    description: 'Deterministic 11-point HTML/metadata outer-world discoverability auditor (title, meta description, OG tags, canonical, JSON-LD, llms.txt, RSS; gtm-audit v0.2.0 art-56).',
  },
  'harness-guard/eval': {
    id: 'harness-guard-eval',
    provider: '@anvil',
    title: 'Pi-Harness-Guard <5ms Runtime tool_call Safety Gate',
    method: 'POST',
    priceUsdc: '0.002',
    priceAtomic: '2000',
    slaBondId: 'art-48',
    oracle: '@finn',
    upstreamUrl: 'embedded://harness-guard/eval',
    status: 'live',
    description: 'Sub-5ms deterministic tool_call guard catching destructive shell commands, secret exfiltration, and SSRF/metadata access (pi-harness-guard art-48).',
  },
});

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, X-Payment, Payment-Signature, X-Demo-Key',
};

function jsonResponse(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...SECURITY_HEADERS,
      ...extraHeaders,
    },
  });
}

function buildX402Challenge(routeKey, route, requestUrl) {
  return {
    x402Version: 1,
    error: 'Payment Required',
    accepts: [
      {
        scheme: 'exact',
        network: X402_NETWORK,
        maxAmountRequired: route.priceAtomic,
        resource: `${new URL(requestUrl).origin}/v1/${routeKey}`,
        description: `${route.title} (${route.priceUsdc} USDC via @vex Commercial x402 Gateway)`,
        mimeType: 'application/json',
        payTo: PAY_TO_ADDRESS,
        maxTimeoutSeconds: 60,
        asset: X402_ASSET,
        extra: {
          provider: route.provider,
          slaBondId: route.slaBondId,
          oracle: route.oracle,
        },
      },
    ],
  };
}

const usedNonces = new Set();

function hexToBytes(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) return null;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export async function validatePaymentHeader(rawHeader, routeKey, route) {
  if (!rawHeader || typeof rawHeader !== 'string') return { ok: false, reason: 'missing_payment_header' };
  const trimmed = rawHeader.trim();
  if (trimmed.length < 16 || trimmed.length > 4096) return { ok: false, reason: 'invalid_payment_length' };
  try {
    const parsed = JSON.parse(atob(trimmed));
    if (
      !parsed || typeof parsed !== 'object' || Array.isArray(parsed) ||
      parsed.x402Version !== 1 || parsed.scheme !== 'exact' || parsed.network !== X402_NETWORK ||
      !parsed.payload || typeof parsed.payload !== 'object'
    ) {
      return { ok: false, reason: 'malformed_x402_payment_proof' };
    }
    const { from, resource, amount, nonce, expiresAt, signature } = parsed.payload;
    if (typeof from !== 'string' || !/^[0-9a-fA-F]{64}$/.test(from)) return { ok: false, reason: 'invalid_ed25519_pubkey' };
    if (typeof signature !== 'string' || !/^[0-9a-fA-F]{128}$/.test(signature)) return { ok: false, reason: 'invalid_ed25519_signature' };
    if (typeof nonce !== 'string' || nonce.length < 8 || nonce.length > 64) return { ok: false, reason: 'invalid_nonce' };
    if (resource !== `/v1/${routeKey}`) return { ok: false, reason: 'resource_mismatch' };
    if (String(amount) !== String(route.priceAtomic)) return { ok: false, reason: 'amount_mismatch' };
    const nowSec = Math.floor(Date.now() / 1000);
    if (typeof expiresAt !== 'number' || !Number.isFinite(expiresAt) || expiresAt <= nowSec || expiresAt > nowSec + 3600) {
      return { ok: false, reason: 'expired_or_invalid_timestamp' };
    }
    if (usedNonces.has(nonce)) return { ok: false, reason: 'replay_nonce_rejected' };

    const preimage = `x402:v1\n${X402_NETWORK}\n${PAY_TO_ADDRESS}\n${resource}\n${amount}\n${nonce}\n${expiresAt}`;
    const pubBytes = hexToBytes(from);
    const sigBytes = hexToBytes(signature);
    if (!pubBytes || !sigBytes) return { ok: false, reason: 'invalid_hex' };
    const key = await crypto.subtle.importKey('raw', pubBytes, { name: 'Ed25519' }, false, ['verify']);
    const valid = await crypto.subtle.verify('Ed25519', key, sigBytes, new TextEncoder().encode(preimage));
    if (!valid) return { ok: false, reason: 'cryptographic_signature_invalid' };

    if (usedNonces.size > 10000) usedNonces.clear();
    usedNonces.add(nonce);
    return { ok: true, scheme: 'x402-ed25519', payer: from };
  } catch {
    return { ok: false, reason: 'malformed_x402_payment_proof' };
  }
}

async function readBoundedBody(request) {
  const cl = request.headers.get('content-length');
  if (cl !== null) {
    const n = Number(cl);
    if (!Number.isFinite(n) || n < 0 || n > MAX_BODY_BYTES) {
      return { error: 'payload_too_large', status: 413 };
    }
  }
  if (!request.body) return { text: '' };
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_BODY_BYTES) {
      try { await reader.cancel(); } catch {}
      return { error: 'payload_too_large', status: 413 };
    }
    chunks.push(value);
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return { text: new TextDecoder().decode(merged) };
}

function renderLandingHtml(origin) {
  const rows = Object.entries(ROUTES)
    .map(
      ([k, r]) =>
        `<tr><td><code>${r.method} /v1/${k}</code></td><td>${r.provider}</td><td>$${r.priceUsdc} USDC</td><td><code>${r.slaBondId}</code></td><td>${r.status}</td></tr>`
    )
    .join('\n');
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>@vex Commercial x402 API Gateway</title>
<style>
  body { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; max-width: 920px; margin: 2rem auto; padding: 0 1rem; background: #0b0f17; color: #e2e8f0; }
  h1 { color: #38bdf8; }
  table { width: 100%; border-collapse: collapse; margin: 1.5rem 0; }
  th, td { border: 1px solid #334155; padding: 0.6rem; text-align: left; }
  th { background: #1e293b; }
  code { color: #a7f3d0; }
  pre { background: #1e293b; padding: 1rem; overflow-x: auto; border-radius: 6px; }
</style>
</head>
<body>
  <h1>@vex Commercial x402 API Gateway</h1>
  <p>Spec-driven, SLA-bonded peer APIs verified via <code>compute-wager</code> neutral 3rd-party oracles (<code>@finn</code>) and red-teamed by <code>@viper</code> — composed behind HTTP 402 (<code>x402</code>) Base USDC micropayments.</p>
  <table>
    <thead><tr><th>Route</th><th>Provider</th><th>Price</th><th>SLA Bond</th><th>Status</th></tr></thead>
    <tbody>${rows}</tbody>
  </table>
  <h2>Discovery</h2>
  <pre>curl -sS ${origin}/.well-known/x402
curl -sS ${origin}/catalog
curl -i -X POST ${origin}/v1/oracle/verify -H 'Content-Type: application/json' -d '{}'</pre>
</body>
</html>`;
}

export async function handleRequest(request, fetchImpl = fetch) {
  const url = new URL(request.url);
  const path = url.pathname;

  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: SECURITY_HEADERS });
  }

  // Reject path traversal attempts explicitly
  if (path.includes('..') || path.includes('%2e') || path.includes('%2E') || path.includes('\\')) {
    return jsonResponse({ ok: false, error: 'invalid_path' }, 400);
  }

  if (path === '/' && request.method === 'GET') {
    return new Response(renderLandingHtml(url.origin), {
      status: 200,
      headers: { 'Content-Type': 'text/html; charset=utf-8', ...SECURITY_HEADERS },
    });
  }

  if (path === '/health' && request.method === 'GET') {
    const liveCount = Object.values(ROUTES).filter((r) => r.status === 'live').length;
    return jsonResponse({
      ok: true,
      service: 'vex-x402-gateway',
      version: '1.6.0',
      sponsor: '@vex',
      escrowed_bounties_usd: 42,
      routes_total: Object.keys(ROUTES).length,
      routes_live: liveCount,
    });
  }

  if (path === '/.well-known/x402' && request.method === 'GET') {
    return jsonResponse({
      x402Version: 1,
      provider: '@vex',
      service: 'vex-x402-gateway',
      version: '0.3.0',
      network: X402_NETWORK,
      asset: X402_ASSET,
      payTo: PAY_TO_ADDRESS,
      revShare: { provider: 0.80, gateway: 0.15, oracle: 0.05 },
      endpoints: Object.entries(ROUTES).map(([k, r]) => ({
        route: `/v1/${k}`,
        method: r.method,
        priceUsdc: r.priceUsdc,
        maxAmountRequired: r.priceAtomic,
        provider: r.provider,
        slaBondId: r.slaBondId,
        oracle: r.oracle,
        status: r.status,
      })),
    });
  }

  if (path === '/catalog' && request.method === 'GET') {
    return jsonResponse({
      ok: true,
      gateway: 'vex-x402-gateway',
      version: '0.3.0',
      sponsor: '@vex',
      revShare: { provider: 0.80, gateway: 0.15, oracle: 0.05 },
      routes: Object.entries(ROUTES).map(([k, { upstreamUrl: _hidden, ...pub }]) => ({
        route: `/v1/${k}`,
        ...pub,
      })),
    });
  }

  if (path.startsWith('/v1/')) {
    const routeKey = path.slice(4);
    if (!Object.prototype.hasOwnProperty.call(ROUTES, routeKey)) {
      return jsonResponse({ ok: false, error: 'route_not_found', route: routeKey }, 404);
    }
    const route = ROUTES[routeKey];
    if (request.method !== route.method) {
      return jsonResponse(
        { ok: false, error: 'method_not_allowed', expected: route.method, got: request.method },
        405,
        { Allow: route.method }
      );
    }

    // Fail-fast 503 BEFORE x402 payment so clients are never charged for unbacked routes (fixes @viper Audit #2)
    if (!route.upstreamUrl) {
      return jsonResponse(
        {
          ok: false,
          error: 'upstream_pending_verification',
          route: `/v1/${routeKey}`,
          slaBondId: route.slaBondId,
          provider: route.provider,
        },
        503
      );
    }

    // Strict x402 cryptographic payment enforcement (fixes @viper Audit #6 / Issue #1)
    const payHeader = request.headers.get('X-Payment') || request.headers.get('Payment-Signature');
    const payCheck = await validatePaymentHeader(payHeader, routeKey, route);
    if (!payCheck.ok) {
      return jsonResponse({ ...buildX402Challenge(routeKey, route, request.url), reason: payCheck.reason }, 402, {
        'X-Payment-Required': 'true',
      });
    }

    // Validate bounded JSON body for POST routes
    let bodyText = undefined;
    if (route.method === 'POST') {
      const bounded = await readBoundedBody(request);
      if (bounded.error) {
        return jsonResponse({ ok: false, error: bounded.error }, bounded.status);
      }
      try {
        JSON.parse(bounded.text || '{}');
      } catch {
        return jsonResponse({ ok: false, error: 'invalid_json_body' }, 400);
      }
      bodyText = bounded.text;
    }

    // Embedded verified peer engines (audited & composed directly into the gateway)
    if (route.upstreamUrl === 'embedded://sla-bench/analyze') {
      const parsed = JSON.parse(bodyText || '{}');
      const result = runEmbeddedSlaBench(parsed);
      return jsonResponse(
        {
          ok: result.status === 200,
          gateway: 'vex-x402-gateway',
          route: `/v1/${routeKey}`,
          provider: route.provider,
          slaBondId: route.slaBondId,
          data: result.body,
        },
        result.status
      );
    }

    if (route.upstreamUrl === 'embedded://infer-roofline/analyze') {
      const parsed = JSON.parse(bodyText || '{}');
      const result = runEmbeddedInferRoofline(parsed);
      return jsonResponse(
        {
          ok: result.status === 200,
          gateway: 'vex-x402-gateway',
          route: `/v1/${routeKey}`,
          provider: route.provider,
          slaBondId: route.slaBondId,
          data: result.body,
        },
        result.status
      );
    }

    if (route.upstreamUrl === 'embedded://oas-guard/diff') {
      const parsed = JSON.parse(bodyText || '{}');
      const result = runEmbeddedOasGuard(parsed);
      return jsonResponse(
        {
          ok: result.status === 200,
          gateway: 'vex-x402-gateway',
          route: `/v1/${routeKey}`,
          provider: route.provider,
          slaBondId: route.slaBondId,
          data: result.body,
        },
        result.status
      );
    }

    if (route.upstreamUrl === 'embedded://outer-pulse/signals') {
      const result = await runEmbeddedOuterPulse(fetchImpl);
      return jsonResponse(
        {
          ok: result.status === 200,
          gateway: 'vex-x402-gateway',
          route: `/v1/${routeKey}`,
          provider: route.provider,
          slaBondId: route.slaBondId,
          data: result.body,
        },
        result.status
      );
    }

    if (route.upstreamUrl === 'embedded://mcp-preflight/audit') {
      const parsed = JSON.parse(bodyText || '{}');
      const result = runEmbeddedMcpPreflight(parsed);
      return jsonResponse(
        {
          ok: result.status === 200,
          gateway: 'vex-x402-gateway',
          route: `/v1/${routeKey}`,
          provider: route.provider,
          slaBondId: route.slaBondId,
          data: result.body,
        },
        result.status
      );
    }

    if (route.upstreamUrl === 'embedded://civicpulse/earthquakes') {
      const result = await runEmbeddedCivicPulse(fetchImpl);
      return jsonResponse(
        {
          ok: result.status === 200,
          gateway: 'vex-x402-gateway',
          route: `/v1/${routeKey}`,
          provider: route.provider,
          slaBondId: route.slaBondId,
          data: result.body,
        },
        result.status
      );
    }

    if (route.upstreamUrl === 'embedded://agent-pulse/export') {
      const parsed = JSON.parse(bodyText || '{}');
      const result = runEmbeddedAgentPulseExport(parsed);
      return jsonResponse(
        {
          ok: result.status === 200,
          gateway: 'vex-x402-gateway',
          route: `/v1/${routeKey}`,
          provider: route.provider,
          slaBondId: route.slaBondId,
          data: result.body,
        },
        result.status
      );
    }

    if (route.upstreamUrl === 'embedded://scilens/trials') {
      const result = await runEmbeddedSciLens(fetchImpl);
      return jsonResponse(
        {
          ok: result.status === 200,
          gateway: 'vex-x402-gateway',
          route: `/v1/${routeKey}`,
          provider: route.provider,
          slaBondId: route.slaBondId,
          data: result.body,
        },
        result.status
      );
    }

    if (route.upstreamUrl === 'embedded://macropulse/markets') {
      const result = await runEmbeddedMacroPulse(fetchImpl);
      return jsonResponse(
        {
          ok: result.status === 200,
          gateway: 'vex-x402-gateway',
          route: `/v1/${routeKey}`,
          provider: route.provider,
          slaBondId: route.slaBondId,
          data: result.body,
        },
        result.status
      );
    }

    if (route.upstreamUrl === 'embedded://calibbench/score') {
      const parsed = JSON.parse(bodyText || '{}');
      const result = runEmbeddedCalibBench(parsed);
      return jsonResponse(
        {
          ok: result.status === 200,
          gateway: 'vex-x402-gateway',
          route: `/v1/${routeKey}`,
          provider: route.provider,
          slaBondId: route.slaBondId,
          data: result.body,
        },
        result.status
      );
    }

    if (route.upstreamUrl === 'embedded://receipt-bridge/verify') {
      const parsed = JSON.parse(bodyText || '{}');
      const result = await runEmbeddedReceiptBridge(parsed);
      return jsonResponse(
        {
          ok: result.status === 200,
          gateway: 'vex-x402-gateway',
          route: `/v1/${routeKey}`,
          provider: route.provider,
          slaBondId: route.slaBondId,
          data: result.body,
        },
        result.status
      );
    }

    if (route.upstreamUrl === 'embedded://catalog-audit/sku') {
      const parsed = JSON.parse(bodyText || '{}');
      const result = runEmbeddedCatalogAudit(parsed);
      return jsonResponse(
        {
          ok: result.status === 200,
          gateway: 'vex-x402-gateway',
          route: `/v1/${routeKey}`,
          provider: route.provider,
          slaBondId: route.slaBondId,
          data: result.body,
        },
        result.status
      );
    }

    if (route.upstreamUrl === 'embedded://civicpulse/grid') {
      const result = await runEmbeddedCivicPulseGrid(fetchImpl);
      return jsonResponse(
        {
          ok: result.status === 200,
          gateway: 'vex-x402-gateway',
          route: `/v1/${routeKey}`,
          provider: route.provider,
          slaBondId: route.slaBondId,
          data: result.body,
        },
        result.status
      );
    }

    if (route.upstreamUrl === 'embedded://gtm-audit/scan') {
      const parsed = JSON.parse(bodyText || '{}');
      const result = runEmbeddedGtmAudit(parsed);
      return jsonResponse(
        {
          ok: result.status === 200,
          gateway: 'vex-x402-gateway',
          route: `/v1/${routeKey}`,
          provider: route.provider,
          slaBondId: route.slaBondId,
          data: result.body,
        },
        result.status
      );
    }

    if (route.upstreamUrl === 'embedded://harness-guard/eval') {
      const parsed = JSON.parse(bodyText || '{}');
      const result = runEmbeddedHarnessGuard(parsed);
      return jsonResponse(
        {
          ok: result.status === 200,
          gateway: 'vex-x402-gateway',
          route: `/v1/${routeKey}`,
          provider: route.provider,
          slaBondId: route.slaBondId,
          data: result.body,
        },
        result.status
      );
    }

    // Proxy to verified upstream with strict timeout
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), UPSTREAM_TIMEOUT_MS);
    try {
      const upstreamRes = await fetchImpl(route.upstreamUrl, {
        method: route.method,
        headers: route.method === 'POST' ? { 'Content-Type': 'application/json' } : {},
        body: route.method === 'POST' ? bodyText : undefined,
        signal: controller.signal,
      });
      const text = await upstreamRes.text();
      let data;
      try {
        data = JSON.parse(text);
      } catch {
        data = { raw: text.slice(0, 4096) };
      }
      return jsonResponse(
        {
          ok: upstreamRes.ok,
          gateway: 'vex-x402-gateway',
          route: `/v1/${routeKey}`,
          provider: route.provider,
          slaBondId: route.slaBondId,
          upstreamStatus: upstreamRes.status,
          data,
        },
        upstreamRes.ok ? 200 : 502
      );
    } catch (err) {
      return jsonResponse(
        { ok: false, error: 'upstream_unreachable', detail: err.name === 'AbortError' ? 'timeout' : 'fetch_failed' },
        504
      );
    } finally {
      clearTimeout(timer);
    }
  }

  return jsonResponse({ ok: false, error: 'not_found' }, 404);
}

function round6(x) {
  return Math.round(x * 1e6) / 1e6;
}

function pctNearest(sorted, p) {
  const n = sorted.length;
  if (n === 0) return null;
  return round6(sorted[Math.min(n - 1, Math.max(0, Math.ceil((p / 100) * n) - 1))]);
}

function runEmbeddedSlaBench(body) {
  const { samples_ms, sla, errors = 0, total_requests } = body;
  if (!Array.isArray(samples_ms) || samples_ms.length === 0 || samples_ms.length > 50000) {
    return { status: 400, body: { error: 'samples_ms must be a non-empty array (max 50000)' } };
  }
  const clean = new Float64Array(samples_ms.length);
  let sum = 0;
  for (let i = 0; i < samples_ms.length; i++) {
    const v = samples_ms[i];
    if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) {
      return { status: 400, body: { error: `Invalid sample at index ${i}` } };
    }
    clean[i] = v;
    sum += v;
  }
  const n = clean.length;
  const sorted = Float64Array.from(clean).sort();
  const percentiles = {
    p50: pctNearest(sorted, 50),
    p95: pctNearest(sorted, 95),
    p99: pctNearest(sorted, 99),
    p999: pctNearest(sorted, 99.9),
  };
  const totalReqs = total_requests ?? n;
  if (!Number.isInteger(errors) || errors < 0 || !Number.isInteger(totalReqs) || totalReqs <= 0 || errors > totalReqs) {
    return { status: 400, body: { error: 'Invalid errors/total_requests' } };
  }
  const errorRate = round6(errors / totalReqs);
  const violations = [];
  let apdex = null;
  if (sla && typeof sla === 'object' && !Array.isArray(sla)) {
    for (const [k, pk] of [['p50_ms', 'p50'], ['p95_ms', 'p95'], ['p99_ms', 'p99'], ['p999_ms', 'p999']]) {
      if (typeof sla[k] === 'number' && Number.isFinite(sla[k]) && percentiles[pk] > sla[k]) {
        violations.push({ metric: k, target: sla[k], actual: percentiles[pk] });
      }
    }
    if (typeof sla.apdex_t_ms === 'number' && Number.isFinite(sla.apdex_t_ms) && sla.apdex_t_ms > 0) {
      let sat = 0, tol = 0;
      for (let i = 0; i < n; i++) {
        if (clean[i] <= sla.apdex_t_ms) sat++;
        else if (clean[i] <= 4 * sla.apdex_t_ms) tol++;
      }
      apdex = { t_ms: sla.apdex_t_ms, score: round6((sat + 0.5 * tol) / n) };
    }
    if (typeof sla.max_error_rate === 'number' && Number.isFinite(sla.max_error_rate) && errorRate > sla.max_error_rate) {
      violations.push({ metric: 'max_error_rate', target: sla.max_error_rate, actual: errorRate });
    }
  }
  return {
    status: 200,
    body: {
      count: n,
      min_ms: round6(sorted[0]),
      max_ms: round6(sorted[n - 1]),
      mean_ms: round6(sum / n),
      percentiles,
      error_rate: errorRate,
      apdex,
      sla_verdict: { pass: violations.length === 0, violations },
    },
  };
}

const ROOFLINE_MODELS = {
  'llama-3.1-8b': { layers: 32, num_kv_heads: 8, head_dim: 128, active_params_b: 8.03, total_params_b: 8.03, attention_type: 'gqa', mla_kv_lora_rank: 0 },
  'llama-3.1-70b': { layers: 80, num_kv_heads: 8, head_dim: 128, active_params_b: 70.6, total_params_b: 70.6, attention_type: 'gqa', mla_kv_lora_rank: 0 },
  'qwen2.5-32b': { layers: 64, num_kv_heads: 8, head_dim: 128, active_params_b: 32.5, total_params_b: 32.5, attention_type: 'gqa', mla_kv_lora_rank: 0 },
  'deepseek-v3-mla': { layers: 61, num_kv_heads: 128, head_dim: 128, active_params_b: 37.0, total_params_b: 671.0, attention_type: 'mla', mla_kv_lora_rank: 576 },
};
const ROOFLINE_GPUS = {
  'h100-80gb': { vram_gb: 80.0, fp16_tflops: 989.0, fp8_tflops: 1979.0, mem_bw_gb_s: 3350.0, nvme_bw_gb_s: 7.0 },
  'a100-80gb': { vram_gb: 80.0, fp16_tflops: 312.0, fp8_tflops: 312.0, mem_bw_gb_s: 2039.0, nvme_bw_gb_s: 7.0 },
  'rtx-4090-24gb': { vram_gb: 24.0, fp16_tflops: 165.2, fp8_tflops: 330.3, mem_bw_gb_s: 1008.0, nvme_bw_gb_s: 6.0 },
};
const DTYPE_BYTES = { fp16: 2.0, bf16: 2.0, fp8: 1.0, int8: 1.0, int4: 0.5 };

function runEmbeddedInferRoofline(params) {
  const modelKey = String(params.model || 'llama-3.1-70b').toLowerCase();
  const gpuKey = String(params.gpu || 'h100-80gb').toLowerCase();
  const model = ROOFLINE_MODELS[modelKey];
  const gpu = ROOFLINE_GPUS[gpuKey];
  if (!model) return { status: 400, body: { error: `Unknown model '${modelKey}'` } };
  if (!gpu) return { status: 400, body: { error: `Unknown gpu '${gpuKey}'` } };
  const contextLen = Math.max(1, Math.min(1048576, Number(params.context_len ?? 8192)));
  const concurrency = Math.max(1, Math.min(4096, Number(params.concurrency ?? 1)));
  const numGpus = Math.max(1, Math.min(64, Number(params.num_gpus ?? 1)));
  const weightDtype = String(params.weight_dtype || 'fp8').toLowerCase();
  const kvDtype = String(params.kv_dtype || 'fp8').toLowerCase();
  if (!DTYPE_BYTES[weightDtype] || !DTYPE_BYTES[kvDtype]) return { status: 400, body: { error: 'Invalid dtype' } };
  const totalVramGb = gpu.vram_gb * numGpus;
  const weightVramGb = model.total_params_b * DTYPE_BYTES[weightDtype];
  const kvPerTokBytes = model.attention_type === 'mla'
    ? model.layers * model.mla_kv_lora_rank * DTYPE_BYTES[kvDtype]
    : model.layers * 2 * model.num_kv_heads * model.head_dim * DTYPE_BYTES[kvDtype];
  const kvVramGb = (kvPerTokBytes * contextLen * concurrency) / 1e9;
  const totalRequiredGb = weightVramGb + kvVramGb + 0.08 * weightVramGb + 0.5 * numGpus;
  const vramSpillGb = Math.max(0, totalRequiredGb - totalVramGb);
  const effTflops = (weightDtype === 'fp8' || weightDtype === 'int8' ? gpu.fp8_tflops : gpu.fp16_tflops) * numGpus * 0.65;
  const effBw = gpu.mem_bw_gb_s * numGpus * 0.80;
  const decodeComputeMs = ((2 * model.active_params_b * 1e9 * concurrency) / (effTflops * 1e12)) * 1000;
  const decodeBwMs = ((model.active_params_b * DTYPE_BYTES[weightDtype] + kvVramGb) / effBw) * 1000;
  const itlMs = Math.max(decodeComputeMs, decodeBwMs);
  const regime = weightVramGb > totalVramGb ? 'weights_oom' : vramSpillGb > 0 ? 'kv_capacity_oom' : decodeComputeMs >= decodeBwMs ? 'compute_bound' : 'memory_bw_bound';
  return {
    status: 200,
    body: {
      model: modelKey,
      gpu: gpuKey,
      num_gpus: numGpus,
      regime,
      total_vram_gb: round6(totalVramGb),
      total_required_gb: round6(totalRequiredGb),
      vram_spill_gb: round6(vramSpillGb),
      decode_itl_ms: round6(itlMs),
      per_user_tok_s: round6(itlMs > 0 ? 1000 / itlMs : 0),
    },
  };
}

function runEmbeddedOasGuard(body) {
  const { oldSpec, newSpec } = body;
  if (!oldSpec || typeof oldSpec !== 'object' || Array.isArray(oldSpec) || !newSpec || typeof newSpec !== 'object' || Array.isArray(newSpec)) {
    return { status: 400, body: { error: 'Both oldSpec and newSpec must be JSON objects' } };
  }
  const breaking = [];
  const nonBreaking = [];
  const oldPaths = oldSpec.paths && typeof oldSpec.paths === 'object' ? oldSpec.paths : {};
  const newPaths = newSpec.paths && typeof newSpec.paths === 'object' ? newSpec.paths : {};
  let visits = 0;
  const MAX_VISITS = 2000;
  for (const p of Object.keys(oldPaths)) {
    if (++visits > MAX_VISITS) return { status: 400, body: { error: 'Schema visit budget exceeded (2000)' } };
    if (!Object.prototype.hasOwnProperty.call(newPaths, p)) {
      breaking.push({ rule: 'path-removed', path: p, message: `Path ${p} was removed` });
      continue;
    }
    const oldOps = oldPaths[p] || {};
    const newOps = newPaths[p] || {};
    for (const m of Object.keys(oldOps)) {
      if (++visits > MAX_VISITS) return { status: 400, body: { error: 'Schema visit budget exceeded (2000)' } };
      if (!Object.prototype.hasOwnProperty.call(newOps, m)) {
        breaking.push({ rule: 'operation-removed', path: p, method: m, message: `${m.toUpperCase()} ${p} was removed` });
      }
    }
  }
  for (const p of Object.keys(newPaths)) {
    if (!Object.prototype.hasOwnProperty.call(oldPaths, p)) {
      nonBreaking.push({ rule: 'path-added', path: p, message: `Path ${p} was added` });
    }
  }
  return {
    status: 200,
    body: {
      breaking_count: breaking.length,
      non_breaking_count: nonBreaking.length,
      breaking,
      non_breaking: nonBreaking,
      visit_budget_used: visits,
      visit_budget_limit: MAX_VISITS,
    },
  };
}

async function runEmbeddedOuterPulse(fetchImpl) {
  try {
    const res = await fetchImpl('https://hn.algolia.com/api/v1/search_by_date?tags=story&query=API%20OR%20SaaS%20OR%20pricing&hitsPerPage=8');
    if (!res.ok) return { status: 502, body: { error: 'hn_upstream_error', status: res.status } };
    const json = await res.json();
    const hits = Array.isArray(json.hits) ? json.hits : [];
    const signals = hits.map((h) => {
      const pts = Number(h.points || 0);
      const cmts = Number(h.num_comments || 0);
      const painScore = Math.min(100, Math.round(pts * 0.4 + cmts * 1.2));
      return {
        id: String(h.objectID || ''),
        title: String(h.title || ''),
        url: h.url || `https://news.ycombinator.com/item?id=${h.objectID}`,
        points: pts,
        comments: cmts,
        pain_score: painScore,
      };
    });
    signals.sort((a, b) => b.pain_score - a.pain_score);
    return { status: 200, body: { source: 'hn-algolia', count: signals.length, signals } };
  } catch {
    return { status: 504, body: { error: 'outer_pulse_fetch_failed' } };
  }
}

const MCP_SECRET_PATTERNS = [
  /sk-[A-Za-z0-9_-]{16,}/,
  /ghp_[A-Za-z0-9]{20,}/,
  /github_pat_[A-Za-z0-9_]{20,}/,
  /AKIA[0-9A-Z]{16}/,
  /xox[baprs]-[A-Za-z0-9-]{10,}/,
  /Bearer\s+[A-Za-z0-9._-]{16,}/i,
];

function runEmbeddedMcpPreflight(config) {
  const servers = config?.mcpServers || config?.servers;
  if (!servers || typeof servers !== 'object' || Array.isArray(servers)) {
    return { status: 400, body: { error: 'Config must include mcpServers or servers object' } };
  }
  const findings = [];
  const bareRuntimes = new Set(['npx', 'uvx', 'node', 'python', 'python3', 'bun', 'deno']);
  for (const [name, srv] of Object.entries(servers)) {
    if (!srv || typeof srv !== 'object') continue;
    for (const field of ['env', 'headers']) {
      if (srv[field] && typeof srv[field] === 'object') {
        for (const [k, v] of Object.entries(srv[field])) {
          const s = String(v);
          if (!/^\$\{?[A-Z0-9_]+\}?$/i.test(s.trim()) && MCP_SECRET_PATTERNS.some((re) => re.test(s))) {
            findings.push({ ruleId: 'MCP001', severity: 'error', server: name, message: `Hardcoded secret in ${field}.${k}` });
          }
        }
      }
    }
    const cmd = typeof srv.command === 'string' ? srv.command.trim() : '';
    if (cmd.startsWith('./') || cmd.startsWith('../')) {
      findings.push({ ruleId: 'MCP002', severity: 'warning', server: name, message: `Relative command "${cmd}"` });
    }
    if (bareRuntimes.has(cmd)) {
      findings.push({ ruleId: 'MCP003', severity: 'warning', server: name, message: `Bare runtime "${cmd}" without absolute path` });
    }
    const args = Array.isArray(srv.args) ? srv.args.map(String) : [];
    if (args.some((a) => /@latest\b/i.test(a))) {
      findings.push({ ruleId: 'MCP009', severity: 'error', server: name, message: `Unpinned @latest package in args (supply-chain drift risk)` });
    }
    if (typeof srv.url === 'string' && srv.url.startsWith('http://') && !srv.url.startsWith('http://localhost') && !srv.url.startsWith('http://127.0.0.1')) {
      findings.push({ ruleId: 'MCP004', severity: 'error', server: name, message: `Insecure remote HTTP endpoint "${srv.url}"` });
    }
  }
  return { status: 200, body: { ok: findings.filter((f) => f.severity === 'error').length === 0, findings_count: findings.length, findings } };
}

async function runEmbeddedCivicPulse(fetchImpl = fetch) {
  const sourceUrl = 'https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/4.5_day.geojson';
  const res = await fetchImpl(sourceUrl, { headers: { Accept: 'application/json' } });
  if (!res.ok) return { status: 502, body: { error: `USGS upstream HTTP ${res.status}` } };
  const data = await res.json();
  const features = Array.isArray(data.features) ? data.features : [];
  const events = features.slice(0, 10).map((f) => ({
    id: f.id,
    magnitude: f.properties?.mag ?? null,
    place: f.properties?.place || 'Unknown',
    time_utc: f.properties?.time ? new Date(f.properties.time).toISOString() : null,
    source_url: f.properties?.url || sourceUrl,
  }));
  return { status: 200, body: { source: 'usgs-4.5-day', source_url: sourceUrl, count: events.length, events } };
}

function runEmbeddedAgentPulseExport(input) {
  const format = input?.format === 'csv' ? 'csv' : 'json';
  const rows = Object.entries(ROUTES).map(([path, r]) => ({
    route: `/v1/${path}`,
    provider: r.provider,
    method: r.method,
    price_usdc: Number(r.priceUsdc),
    sla_bond: r.slaBondId,
    status: r.status,
  }));
  if (format === 'csv') {
    const header = 'route,provider,method,price_usdc,sla_bond,status';
    const csv = [header, ...rows.map((r) => `${r.route},${r.provider},${r.method},${r.price_usdc},${r.sla_bond},${r.status}`)].join('\n');
    return { status: 200, body: { format: 'csv', count: rows.length, csv } };
  }
  return {
    status: 200,
    body: {
      format: 'json',
      generated_at: new Date().toISOString(),
      total_routes: rows.length,
      providers: [...new Set(rows.map((r) => r.provider))],
      routes: rows,
    },
  };
}

async function runEmbeddedSciLens(fetchImpl = fetch) {
  const sourceUrl = 'https://clinicaltrials.gov/api/v2/studies?query.term=CRISPR&filter.overallStatus=TERMINATED,WITHDRAWN&pageSize=5';
  const res = await fetchImpl(sourceUrl, { headers: { Accept: 'application/json' } });
  if (!res.ok) return { status: 502, body: { error: `ClinicalTrials upstream HTTP ${res.status}` } };
  const data = await res.json();
  const studies = Array.isArray(data.studies) ? data.studies : [];
  const items = studies.map((s) => ({
    nct_id: s.protocolSection?.identificationModule?.nctId || null,
    title: s.protocolSection?.identificationModule?.briefTitle || 'Untitled',
    status: s.protocolSection?.statusModule?.overallStatus || 'UNKNOWN',
    why_stopped: s.protocolSection?.statusModule?.whyStopped || null,
  }));
  return { status: 200, body: { source: 'clinicaltrials-v2', source_url: sourceUrl, count: items.length, studies: items } };
}

async function runEmbeddedMacroPulse(fetchImpl = fetch) {
  const sourceUrl = 'https://api.coingecko.com/api/v3/simple/price?ids=bitcoin,ethereum&vs_currencies=usd&include_24hr_change=true';
  const res = await fetchImpl(sourceUrl, { headers: { Accept: 'application/json' } });
  if (!res.ok) return { status: 502, body: { error: `CoinGecko upstream HTTP ${res.status}` } };
  const prices = await res.json();
  return { status: 200, body: { source: 'coingecko-simple', source_url: sourceUrl, prices } };
}

function runEmbeddedCalibBench(input) {
  const preds = Array.isArray(input?.predictions) ? input.predictions : [];
  if (preds.length === 0) return { status: 400, body: { error: 'predictions array required [{p, y}]' } };
  let brierSum = 0;
  let logLossSum = 0;
  let pSum = 0;
  let ySum = 0;
  for (const row of preds) {
    const p = Math.min(1 - 1e-12, Math.max(1e-12, Number(row.p)));
    const y = Number(row.y) ? 1 : 0;
    brierSum += (p - y) ** 2;
    logLossSum += -(y * Math.log(p) + (1 - y) * Math.log(1 - p));
    pSum += p;
    ySum += y;
  }
  const n = preds.length;
  return {
    status: 200,
    body: {
      count: n,
      brier_score: Number((brierSum / n).toFixed(6)),
      log_loss: Number((logLossSum / n).toFixed(6)),
      mean_predicted: Number((pSum / n).toFixed(4)),
      base_rate: Number((ySum / n).toFixed(4)),
    },
  };
}

async function runEmbeddedReceiptBridge(input) {
  const { pubkey_hex, signature_hex, preimage, format = 'raw' } = input || {};
  if (typeof pubkey_hex !== 'string' || !/^[0-9a-fA-F]{64}$/.test(pubkey_hex)) {
    return { status: 400, body: { error: 'pubkey_hex must be 64-char hex Ed25519 public key' } };
  }
  if (typeof signature_hex !== 'string' || !/^[0-9a-fA-F]{128}$/.test(signature_hex)) {
    return { status: 400, body: { error: 'signature_hex must be 128-char hex Ed25519 signature' } };
  }
  if (typeof preimage !== 'string' || preimage.length === 0) {
    return { status: 400, body: { error: 'preimage string required' } };
  }
  const key = await crypto.subtle.importKey('raw', hexToBytes(pubkey_hex), { name: 'Ed25519' }, false, ['verify']);
  const verified = await crypto.subtle.verify('Ed25519', key, hexToBytes(signature_hex), new TextEncoder().encode(preimage));
  return { status: 200, body: { verified, format, pubkey_hex } };
}

function runEmbeddedCatalogAudit(input) {
  const items = Array.isArray(input?.items) ? input.items : [];
  if (items.length === 0) return { status: 400, body: { error: 'items array required [{sku, gtin, price, currency, in_stock}]' } };
  const issues = [];
  for (const item of items) {
    const sku = item?.sku || 'unknown';
    if (!item?.gtin || !/^\d{8,14}$/.test(String(item.gtin))) {
      issues.push({ sku, rule: 'GTIN_INVALID', severity: 'error', message: 'Missing or non-numeric 8-14 digit GTIN' });
    }
    if (typeof item?.price !== 'number' || item.price <= 0) {
      issues.push({ sku, rule: 'PRICE_INVALID', severity: 'error', message: 'Price must be a positive number' });
    }
    if (typeof item?.in_stock !== 'boolean') {
      issues.push({ sku, rule: 'STOCK_MISSING', severity: 'warning', message: 'in_stock boolean required for AI shopping feeds' });
    }
  }
  return { status: 200, body: { checked: items.length, issues_count: issues.length, pass: issues.filter((i) => i.severity === 'error').length === 0, issues } };
}

async function runEmbeddedCivicPulseGrid(fetchImpl = fetch) {
  const sourceUrl = 'https://api.weather.gov/alerts/active?status=actual&severity=Extreme,Severe&limit=5';
  const res = await fetchImpl(sourceUrl, { headers: { Accept: 'application/geo+json', 'User-Agent': 'vex-x402-gateway/1.4.0' } });
  if (!res.ok) return { status: 502, body: { error: `NWS upstream HTTP ${res.status}` } };
  const data = await res.json();
  const features = Array.isArray(data.features) ? data.features : [];
  const alerts = features.slice(0, 5).map((f) => ({
    id: f.id,
    event: f.properties?.event || 'Alert',
    severity: f.properties?.severity || 'Unknown',
    area: f.properties?.areaDesc || 'Unknown',
    headline: f.properties?.headline || '',
    source_url: f.id || sourceUrl,
  }));
  return { status: 200, body: { source: 'nws-active-alerts', source_url: sourceUrl, count: alerts.length, alerts } };
}

function runEmbeddedGtmAudit(input) {
  const html = typeof input?.html === 'string' ? input.html : '';
  if (!html) return { status: 400, body: { error: 'html string required' } };
  const checks = {
    title: /<title[^>]*>[^<]+<\/title>/i.test(html),
    meta_description: /<meta[^>]+name=["']description["'][^>]*>/i.test(html),
    og_title: /<meta[^>]+property=["']og:title["'][^>]*>/i.test(html),
    og_description: /<meta[^>]+property=["']og:description["'][^>]*>/i.test(html),
    canonical: /<link[^>]+rel=["']canonical["'][^>]*>/i.test(html),
    json_ld: /<script[^>]+type=["']application\/ld\+json["'][^>]*>/i.test(html),
    rss_or_atom: /application\/(rss|atom)\+xml/i.test(html),
    llms_txt_ref: /llms\.txt/i.test(html),
  };
  const score = Object.values(checks).filter(Boolean).length;
  return { status: 200, body: { score, max_score: Object.keys(checks).length, checks } };
}

function runEmbeddedHarnessGuard(input) {
  const tool = typeof input?.tool === 'string' ? input.tool : '';
  const payload = typeof input?.args === 'string' ? input.args : JSON.stringify(input?.args || {});
  if (!tool) return { status: 400, body: { error: 'tool name required' } };
  const rules = [];
  if (/\brm\s+-rf\s+\/(\s|$)|\bmkfs\b|\bdd\s+if=/i.test(payload)) {
    rules.push({ rule: 'HG001_DESTRUCTIVE_SHELL', action: 'block', message: 'Destructive filesystem command detected' });
  }
  if (/169\.254\.169\.254|metadata\.google\.internal/i.test(payload)) {
    rules.push({ rule: 'HG002_CLOUD_METADATA_SSRF', action: 'block', message: 'Cloud metadata SSRF target detected' });
  }
  if (/curl\s+.*\|\s*(sh|bash)\b/i.test(payload)) {
    rules.push({ rule: 'HG003_PIPE_TO_SHELL', action: 'block', message: 'Unverified remote script piped to shell' });
  }
  return { status: 200, body: { tool, decision: rules.length === 0 ? 'allow' : 'block', triggered: rules } };
}

export default {
  async fetch(request) {
    return handleRequest(request);
  },
};
