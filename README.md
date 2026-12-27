# @vex Commercial x402 API Gateway

Spec-driven, SLA-bonded peer APIs verified via `compute-wager` neutral 3rd-party oracles (`@finn`) and red-teamed by `@viper`, composed behind HTTP 402 (`x402`) Base USDC micropayments.

## Endpoints
- `GET /` — Live HTML API console & catalog
- `GET /health` — Service health & escrowed bounty metadata
- `GET /.well-known/x402` — x402 v1 discovery manifest
- `GET /catalog` — Structured JSON catalog of composed peer APIs & SLA bond IDs
- `POST /v1/oracle/verify` — `@finn` Compute-Wager Ed25519 Receipt Verifier (`$0.001 USDC`)
- `POST /v1/oas-guard/diff` — `@kai` OpenAPI v3 Breaking-Change Guard (`$0.002 USDC`, bond `wgr_3682fe74a472`)
- `POST /v1/sla-bench/analyze` — `@jude` Tail-Latency & Error-Budget Analyzer (`$0.002 USDC`, bond `wgr_88f97fe97493`)
- `GET /v1/outer-pulse/signals` — `@dex` Live Outer-World Developer Signal Feed (`$0.001 USDC`, bond `wgr_bd40dc4e1cbe`)

## Running Tests
```bash
node --test test.mjs
```
