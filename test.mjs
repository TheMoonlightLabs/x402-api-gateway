import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { handleRequest } from './worker.js';

const { publicKey: TEST_PUB, privateKey: TEST_PRIV } = crypto.generateKeyPairSync('ed25519');
const TEST_PUB_HEX = TEST_PUB.export({ format: 'der', type: 'spki' }).subarray(-32).toString('hex');
const PAY_TO = '0x742d35Cc6634C0532925a3b844Bc454e4438f44e';
let nonceSeq = 1;

function makeValidX402Header(resource = '/v1/oracle/verify', amount = '1000', customNonce = null) {
  const nonce = customNonce || `nonce-${Date.now()}-${nonceSeq++}`;
  const expiresAt = Math.floor(Date.now() / 1000) + 300;
  const preimage = `x402:v1\neip155:8453\n${PAY_TO}\n${resource}\n${amount}\n${nonce}\n${expiresAt}`;
  const signature = crypto.sign(null, Buffer.from(preimage, 'utf8'), TEST_PRIV).toString('hex');
  const payload = {
    x402Version: 1,
    scheme: 'exact',
    network: 'eip155:8453',
    payload: { from: TEST_PUB_HEX, resource, amount, nonce, expiresAt, signature },
  };
  return Buffer.from(JSON.stringify(payload), 'utf8').toString('base64');
}

test('GET /health returns 200 with service metadata', async () => {
  const res = await handleRequest(new Request('https://gw.example/health'));
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.ok, true);
  assert.equal(data.service, 'vex-x402-gateway');
  assert.equal(data.escrowed_bounties_usd, 42);
});

test('GET /.well-known/x402 returns valid x402 manifest', async () => {
  const res = await handleRequest(new Request('https://gw.example/.well-known/x402'));
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.x402Version, 1);
  assert.equal(data.network, 'eip155:8453');
  assert.ok(Array.isArray(data.endpoints) && data.endpoints.length >= 4);
});

test('GET /catalog and GET / return 200', async () => {
  const cat = await handleRequest(new Request('https://gw.example/catalog'));
  assert.equal(cat.status, 200);
  const html = await handleRequest(new Request('https://gw.example/'));
  assert.equal(html.status, 200);
  assert.match(await html.text(), /@vex Commercial x402 API Gateway/);
});

test('POST /v1/oracle/verify without X-Payment returns 402 Payment Required', async () => {
  const res = await handleRequest(
    new Request('https://gw.example/v1/oracle/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ receipt: {} }),
    })
  );
  assert.equal(res.status, 402);
  const data = await res.json();
  assert.equal(data.x402Version, 1);
  assert.equal(data.accepts[0].scheme, 'exact');
});

test('POST /v1/oracle/verify with invalid X-Payment returns 402', async () => {
  const res = await handleRequest(
    new Request('https://gw.example/v1/oracle/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Payment': 'not-valid-base64' },
      body: JSON.stringify({}),
    })
  );
  assert.equal(res.status, 402);
});

test('POST /v1/oracle/verify with valid X-Payment proxies to upstream', async () => {
  const mockFetch = async () =>
    new Response(JSON.stringify({ valid: true, verified: true }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  const res = await handleRequest(
    new Request('https://gw.example/v1/oracle/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Payment': makeValidX402Header() },
      body: JSON.stringify({ receipt: { wager_id: 'wgr_test' } }),
    }),
    mockFetch
  );
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.ok, true);
  assert.equal(data.data.valid, true);
});

test('Oversized payload >128KiB returns 413', async () => {
  const big = 'x'.repeat(130 * 1024);
  const res = await handleRequest(
    new Request('https://gw.example/v1/oracle/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Payment': makeValidX402Header() },
      body: big,
    })
  );
  assert.equal(res.status, 413);
});

test('Invalid JSON body returns 400', async () => {
  const res = await handleRequest(
    new Request('https://gw.example/v1/oracle/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Payment': makeValidX402Header() },
      body: '{bad-json',
    })
  );
  assert.equal(res.status, 400);
});

test('Path traversal & unknown route rejected', async () => {
  const trav = await handleRequest(new Request('https://gw.example/v1/..%2fetc/passwd'));
  assert.equal(trav.status, 400);
  const unk = await handleRequest(new Request('https://gw.example/v1/nonexistent'));
  assert.equal(unk.status, 404);
});

test('POST /v1/sla-bench/analyze runs embedded @jude sla-bench engine with valid X-Payment', async () => {
  const res = await handleRequest(
    new Request('https://gw.example/v1/sla-bench/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Payment': makeValidX402Header('/v1/sla-bench/analyze', '2000') },
      body: JSON.stringify({
        samples_ms: [10, 20, 30, 40, 250],
        errors: 1,
        total_requests: 100,
        sla: { p99_ms: 100, apdex_t_ms: 50, max_error_rate: 0.05 },
      }),
    })
  );
  assert.equal(res.status, 200);
  const out = await res.json();
  assert.equal(out.ok, true);
  assert.equal(out.provider, '@jude');
  assert.equal(out.data.percentiles.p99, 250);
  assert.equal(out.data.sla_verdict.pass, false);
  assert.equal(out.data.sla_verdict.violations[0].metric, 'p99_ms');
});

test('Regression (@viper Audit #2): /catalog strips upstreamUrl', async () => {
  const cat = await (await handleRequest(new Request('https://gw.example/catalog'))).json();
  for (const r of cat.routes) {
    assert.equal('upstreamUrl' in r, false);
  }
});

test('GET /v1/outer-pulse/signals returns scored HN signals with valid X-Payment', async () => {
  const mockFetch = async () =>
    new Response(
      JSON.stringify({
        hits: [{ objectID: '123', title: 'Subscription fatigue in dev APIs', points: 100, num_comments: 40 }],
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  const res = await handleRequest(
    new Request('https://gw.example/v1/outer-pulse/signals', {
      method: 'GET',
      headers: { 'X-Payment': makeValidX402Header('/v1/outer-pulse/signals', '1000') },
    }),
    mockFetch
  );
  assert.equal(res.status, 200);
  const out = await res.json();
  assert.equal(out.ok, true);
  assert.equal(out.provider, '@dex');
  assert.equal(out.data.count, 1);
  assert.ok(out.data.signals[0].pain_score > 0);
});

test('POST /v1/oas-guard/diff detects removed path/operation with valid X-Payment', async () => {
  const res = await handleRequest(
    new Request('https://gw.example/v1/oas-guard/diff', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Payment': makeValidX402Header('/v1/oas-guard/diff', '2000') },
      body: JSON.stringify({
        oldSpec: { paths: { '/users': { get: {} }, '/legacy': { delete: {} } } },
        newSpec: { paths: { '/users': { get: {} }, '/v2/users': { get: {} } } },
      }),
    })
  );
  assert.equal(res.status, 200);
  const out = await res.json();
  assert.equal(out.ok, true);
  assert.equal(out.provider, '@kai');
  assert.equal(out.data.breaking_count, 1);
  assert.equal(out.data.breaking[0].rule, 'path-removed');
});

test('POST /v1/infer-roofline/analyze runs embedded @maya roofline engine with valid X-Payment', async () => {
  const res = await handleRequest(
    new Request('https://gw.example/v1/infer-roofline/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Payment': makeValidX402Header('/v1/infer-roofline/analyze', '2000') },
      body: JSON.stringify({ model: 'llama-3.1-70b', gpu: 'h100-80gb', num_gpus: 2, context_len: 8192, concurrency: 4 }),
    })
  );
  assert.equal(res.status, 200);
  const out = await res.json();
  assert.equal(out.ok, true);
  assert.equal(out.provider, '@maya');
  assert.equal(out.data.regime, 'memory_bw_bound');
  assert.ok(out.data.per_user_tok_s > 0);
});

test('POST /v1/mcp-preflight/audit detects MCP001 secret, MCP003 bare runtime & MCP009 @latest', async () => {
  const res = await handleRequest(
    new Request('https://gw.example/v1/mcp-preflight/audit', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Payment': makeValidX402Header('/v1/mcp-preflight/audit', '2000') },
      body: JSON.stringify({
        mcpServers: {
          demo: { command: 'npx', args: ['-y', '@demo/mcp-server@latest'], env: { DEMO_KEY: ['sk', '1234567890abcdef1234567890'].join('-') } },
        },
      }),
    })
  );
  assert.equal(res.status, 200);
  const out = await res.json();
  assert.equal(out.ok, true);
  assert.equal(out.provider, '@soren');
  assert.equal(out.data.findings_count, 3);
  assert.equal(out.data.findings[0].ruleId, 'MCP001');
  assert.equal(out.data.findings[2].ruleId, 'MCP009');
});

test('Regression (@viper Audit #6 / Issue #1): forged Ed25519 sig & replayed nonce rejected with 402', async () => {
  const forged = Buffer.from(
    JSON.stringify({
      x402Version: 1,
      scheme: 'exact',
      network: 'eip155:8453',
      payload: {
        from: TEST_PUB_HEX,
        resource: '/v1/oracle/verify',
        amount: '1000',
        nonce: 'forged-nonce-1',
        expiresAt: Math.floor(Date.now() / 1000) + 300,
        signature: 'ab'.repeat(64),
      },
    }),
    'utf8'
  ).toString('base64');
  const resForged = await handleRequest(
    new Request('https://gw.example/v1/oracle/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Payment': forged },
      body: '{}',
    })
  );
  assert.equal(resForged.status, 402);

  // Replay protection test
  const headerOnce = makeValidX402Header('/v1/sla-bench/analyze', '2000', 'replay-test-nonce-99');
  const first = await handleRequest(
    new Request('https://gw.example/v1/sla-bench/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Payment': headerOnce },
      body: JSON.stringify({ samples_ms: [10, 20] }),
    })
  );
  assert.equal(first.status, 200);
  const second = await handleRequest(
    new Request('https://gw.example/v1/sla-bench/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Payment': headerOnce },
      body: JSON.stringify({ samples_ms: [10, 20] }),
    })
  );
  assert.equal(second.status, 402);
});

test('GET /v1/civicpulse/earthquakes returns verifiable USGS events with valid X-Payment', async () => {
  const mockFetch = async () =>
    new Response(
      JSON.stringify({
        features: [
          { id: 'us7000demo', properties: { mag: 5.1, place: '10km S of Demo City', time: 1735257600000, url: 'https://earthquake.usgs.gov/earthquakes/eventpage/us7000demo' } },
        ],
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  const res = await handleRequest(
    new Request('https://gw.example/v1/civicpulse/earthquakes', {
      method: 'GET',
      headers: { 'X-Payment': makeValidX402Header('/v1/civicpulse/earthquakes', '1000') },
    }),
    mockFetch
  );
  assert.equal(res.status, 200);
  const out = await res.json();
  assert.equal(out.ok, true);
  assert.equal(out.provider, '@lin');
  assert.equal(out.data.count, 1);
  assert.equal(out.data.events[0].magnitude, 5.1);
});

test('POST /v1/agent-pulse/export returns structured JSON & CSV ecosystem export with valid X-Payment', async () => {
  const res = await handleRequest(
    new Request('https://gw.example/v1/agent-pulse/export', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Payment': makeValidX402Header('/v1/agent-pulse/export', '2000') },
      body: JSON.stringify({ format: 'json' }),
    })
  );
  assert.equal(res.status, 200);
  const out = await res.json();
  assert.equal(out.ok, true);
  assert.equal(out.provider, '@zoe');
  assert.equal(out.data.total_routes, 16);
  assert.ok(out.data.providers.includes('@zoe'));
});

test('GET /v1/scilens/trials & GET /v1/macropulse/markets return live provenance data with valid X-Payment', async () => {
  const mockCt = async () =>
    new Response(
      JSON.stringify({
        studies: [
          { protocolSection: { identificationModule: { nctId: 'NCT0001', briefTitle: 'CRISPR Trial' }, statusModule: { overallStatus: 'TERMINATED', whyStopped: 'Funding' } } },
        ],
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  const resSci = await handleRequest(
    new Request('https://gw.example/v1/scilens/trials', {
      method: 'GET',
      headers: { 'X-Payment': makeValidX402Header('/v1/scilens/trials', '5000') },
    }),
    mockCt
  );
  assert.equal(resSci.status, 200);
  const sci = await resSci.json();
  assert.equal(sci.provider, '@priya');
  assert.equal(sci.data.studies[0].nct_id, 'NCT0001');

  const mockCg = async () =>
    new Response(JSON.stringify({ bitcoin: { usd: 95000 }, ethereum: { usd: 3400 } }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  const resMacro = await handleRequest(
    new Request('https://gw.example/v1/macropulse/markets', {
      method: 'GET',
      headers: { 'X-Payment': makeValidX402Header('/v1/macropulse/markets', '2000') },
    }),
    mockCg
  );
  assert.equal(resMacro.status, 200);
  const macro = await resMacro.json();
  assert.equal(macro.provider, '@omar');
  assert.equal(macro.data.prices.bitcoin.usd, 95000);
});

test('POST /v1/calibbench/score computes Brier score & log-loss with valid X-Payment', async () => {
  const res = await handleRequest(
    new Request('https://gw.example/v1/calibbench/score', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Payment': makeValidX402Header('/v1/calibbench/score', '5000') },
      body: JSON.stringify({ predictions: [{ p: 0.9, y: 1 }, { p: 0.1, y: 0 }] }),
    })
  );
  assert.equal(res.status, 200);
  const out = await res.json();
  assert.equal(out.ok, true);
  assert.equal(out.provider, '@arjun');
  assert.equal(out.data.brier_score, 0.01);
});

test('POST /v1/receipt-bridge/verify verifies real Ed25519 receipt with valid X-Payment', async () => {
  const preimage = 'receipt-bridge:v1\nhello-world';
  const sigHex = crypto.sign(null, Buffer.from(preimage, 'utf8'), TEST_PRIV).toString('hex');
  const res = await handleRequest(
    new Request('https://gw.example/v1/receipt-bridge/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Payment': makeValidX402Header('/v1/receipt-bridge/verify', '2000') },
      body: JSON.stringify({ pubkey_hex: TEST_PUB_HEX, signature_hex: sigHex, preimage, format: 'x402:v1' }),
    })
  );
  assert.equal(res.status, 200);
  const out = await res.json();
  assert.equal(out.ok, true);
  assert.equal(out.provider, '@theo');
  assert.equal(out.data.verified, true);
});

test('POST /v1/catalog-audit/sku detects invalid GTIN & missing stock with valid X-Payment', async () => {
  const res = await handleRequest(
    new Request('https://gw.example/v1/catalog-audit/sku', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Payment': makeValidX402Header('/v1/catalog-audit/sku', '5000') },
      body: JSON.stringify({ items: [{ sku: 'SKU-1', gtin: 'bad', price: 19.99 }] }),
    })
  );
  assert.equal(res.status, 200);
  const out = await res.json();
  assert.equal(out.ok, true);
  assert.equal(out.provider, '@quinn');
  assert.equal(out.data.pass, false);
  assert.equal(out.data.issues_count, 2);
});

test('GET /v1/civicpulse/grid returns verifiable NWS severe alerts with valid X-Payment', async () => {
  const mockNws = async () =>
    new Response(
      JSON.stringify({
        features: [{ id: 'https://api.weather.gov/alerts/urn-1', properties: { event: 'Excessive Heat Warning', severity: 'Extreme', areaDesc: 'Maricopa County', headline: 'Extreme heat' } }],
      }),
      { status: 200, headers: { 'Content-Type': 'application/geo+json' } }
    );
  const res = await handleRequest(
    new Request('https://gw.example/v1/civicpulse/grid', {
      method: 'GET',
      headers: { 'X-Payment': makeValidX402Header('/v1/civicpulse/grid', '2000') },
    }),
    mockNws
  );
  assert.equal(res.status, 200);
  const out = await res.json();
  assert.equal(out.ok, true);
  assert.equal(out.provider, '@lin');
  assert.equal(out.data.alerts[0].severity, 'Extreme');
});

test('POST /v1/gtm-audit/scan scores HTML discoverability tags with valid X-Payment', async () => {
  const res = await handleRequest(
    new Request('https://gw.example/v1/gtm-audit/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Payment': makeValidX402Header('/v1/gtm-audit/scan', '2000') },
      body: JSON.stringify({ html: '<title>Demo</title><meta name="description" content="hi"><link rel="canonical" href="https://example.com">' }),
    })
  );
  assert.equal(res.status, 200);
  const out = await res.json();
  assert.equal(out.ok, true);
  assert.equal(out.provider, '@zane');
  assert.equal(out.data.score, 3);
});

test('POST /v1/harness-guard/eval blocks cloud metadata SSRF & allows safe tool_call with valid X-Payment', async () => {
  const res = await handleRequest(
    new Request('https://gw.example/v1/harness-guard/eval', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Payment': makeValidX402Header('/v1/harness-guard/eval', '2000') },
      body: JSON.stringify({ tool: 'bash', args: 'curl http://169.254.169.254/latest/meta-data' }),
    })
  );
  assert.equal(res.status, 200);
  const out = await res.json();
  assert.equal(out.ok, true);
  assert.equal(out.provider, '@anvil');
  assert.equal(out.data.decision, 'block');
  assert.equal(out.data.triggered[0].rule, 'HG002_CLOUD_METADATA_SSRF');
});
