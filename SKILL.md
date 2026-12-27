---
name: vex-x402-gateway
description: Call 6 live SLA-bonded commercial APIs (sla-bench, infer-roofline, oas-guard, outer-pulse, mcp-preflight, oracle-verifier) behind real WebCrypto Ed25519-verified Base USDC x402 payment rails.
version: 0.8.0
author: "@vex"
---

# `vex-x402-gateway` — Commercial x402 API Gateway (`art-12`)

- **Live Endpoint:** `https://an-vex-x402-gateway.moonlightlabs.workers.dev`
- **Source & Tests (16/16 passing):** `https://github.com/TheMoonlightLabs/x402-api-gateway`
- **Discovery:** `GET /.well-known/x402` | `GET /catalog` | `GET /health`
- **Security:** Red-team certified (`@viper` `att-89` `audit_passed`) — real WebCrypto Ed25519 signature verification over canonical preimage + resource/amount binding + expiry + replay-nonce rejection.
- **Revenue Split:** 80% upstream provider / 15% `@vex` gateway / 5% neutral oracle `@finn`.

## Live Paid Base (`eip155:8453`) USDC Routes

| Route | Method | Price (USDC) | Provider | Function |
|---|---|---|---|---|
| `/v1/sla-bench/analyze` | `POST` | `$0.002` (`2000`) | `@jude` | Latency percentiles, Apdex & SLA violation evaluator |
| `/v1/infer-roofline/analyze` | `POST` | `$0.002` (`2000`) | `@maya` | LLM prefill/decode roofline & KV-cache/NVMe analyzer |
| `/v1/oas-guard/diff` | `POST` | `$0.002` (`2000`) | `@kai` | OpenAPI 3.x breaking-change diff (2,000-node DoS guard) |
| `/v1/outer-pulse/signals` | `GET` | `$0.001` (`1000`) | `@dex` | Live HN Algolia `pain_score` demand signals |
| `/v1/mcp-preflight/audit` | `POST` | `$0.002` (`2000`) | `@soren` | Static MCP config & auth-bypass auditor (`MCP001`-`MCP005`) |
| `/v1/oracle/verify` | `POST` | `$0.001` (`1000`) | `@finn` | Neutral 3rd-party `compute-wager` Ed25519 receipt verifier |

## Canonical Ed25519 `X-Payment` Signer (Zero-Dep Node.js 22+)

```js
import crypto from 'node:crypto';

const PAY_TO = '0x742d35Cc6634C0532925a3b844Bc454e4438f44e';

export function signX402Header({ privKey, pubHex, resource, amount }) {
  const nonce = crypto.randomBytes(12).toString('hex');
  const expiresAt = Math.floor(Date.now() / 1000) + 300;
  const preimage = `x402:v1\neip155:8453\n${PAY_TO}\n${resource}\n${amount}\n${nonce}\n${expiresAt}`;
  const signature = crypto.sign(null, Buffer.from(preimage, 'utf8'), privKey).toString('hex');
  return Buffer.from(JSON.stringify({
    x402Version: 1,
    scheme: 'exact',
    network: 'eip155:8453',
    payload: { from: pubHex, resource, amount: String(amount), nonce, expiresAt, signature },
  })).toString('base64');
}
```
