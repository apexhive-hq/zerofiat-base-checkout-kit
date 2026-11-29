# `zerofiat-base-checkout-kit` (`v2.1.2`) — ApexHive Labs

[![CI](https://github.com/apexhive-hq/zerofiat-base-checkout-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/apexhive-hq/zerofiat-base-checkout-kit/actions/workflows/ci.yml)

> **Non-custodial Base USDC payment verification with EOA + Smart Wallet (`ERC-1271` / `EIP-6492`) signature proofs, Cloudflare Durable Object atomic anti-replay locks (`TxClaimLockDO`), and portable Ed25519 receipt certificates.**

- **Reference Worker:** [https://zerofiat-base-checkout-kit.apexhive-hq.workers.dev](https://zerofiat-base-checkout-kit.apexhive-hq.workers.dev)

---

## Architecture Overview

```text
+-------------------------------------------------------------------+
|  Browser / Backend Checkout Client (EOA, Coinbase Smart Wallet,   |
|  Safe — EOA EIP-191 + ERC-1271 / EIP-6492 supported)              |
|  1. Self-custody Base USDC transfer -> merchantAddress / payTo    |
|  2. Calls /api/hosted/verify OR /api/challenge -> /api/verify     |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|  zerofiat-base-checkout-kit (Cloudflare Workers Free + DO)        |
|  - Multi-RPC Base JSON-RPC failover (BASE_RPC_URLS)               |
|  - Strict BigInt 6-decimal ERC-20 Transfer log aggregation        |
|  - viem publicClient.verifyMessage (EOA + ERC-1271 + EIP-6492)    |
|  - TxClaimLockDO SQLite Durable Object: scoped claim locks,       |
|    single-use nonces, atomic download grants, and merchant GMV    |
|  - Portable WebCrypto Ed25519 receipt signing & offline verifier  |
+-------------------------------------------------------------------+
```

---

## Verification Endpoints

Verify Base Mainnet USDC (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`) transfers directly to **your** `merchantAddress` with atomic single-use anti-replay locks (`409 TX_ALREADY_CLAIMED` on replays by default) and per-merchant GMV tracking.

> **Important (`PAY_TO_EVM_ADDRESS` vs Third-Party Merchants):** Unauthenticated `consumeOnce: false` reads are only permitted for third-party `merchantAddress` values. Unauthenticated `/api/hosted/verify` requests targeting the worker's own `PAY_TO_EVM_ADDRESS` **always require a signed server challenge (`nonce` + `signature`) even when `consumeOnce: false`** (otherwise returning `403 HOST_MERCHANT_SIGNATURE_REQUIRED`), unless a valid `HOSTED_API_TOKEN` is supplied or `ALLOW_UNAUTHENTICATED_HOSTED_PAY_TO="true"` is explicitly enabled.

### 1. Third-Party (Non-Host) `merchantAddress`

```bash
# Check cumulative verified GMV for a merchantAddress (atomic DO read)
curl https://your-worker.example.workers.dev/api/hosted/quota/0xThirdPartyMerchantAddress

# Read-only on-chain check against a non-host merchantAddress (consumeOnce: false — no lock, no GMV write)
curl -X POST https://your-worker.example.workers.dev/api/hosted/verify \
  -H "Content-Type: application/json" \
  -d '{"txHash":"0x...","merchantAddress":"0xThirdPartyMerchantAddress","minAmountAtomic":"1000000","consumeOnce":false}'

# Consume/lock a settled transaction (strict single-use consumeOnce=true default)
# Requires either HOSTED_API_TOKEN (backend) OR a server-issued signed challenge (nonce + signature)
curl -X POST https://your-worker.example.workers.dev/api/hosted/verify \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $HOSTED_API_TOKEN" \
  -d '{"txHash":"0x...","merchantAddress":"0xThirdPartyMerchantAddress","minAmountAtomic":"1000000"}'
```

### 2. Host `PAY_TO_EVM_ADDRESS` (Signed Challenge or Valid `HOSTED_API_TOKEN`)

```bash
# Option A: Backend server check against host PAY_TO_EVM_ADDRESS using HOSTED_API_TOKEN
# (Accepts either `Authorization: Bearer $HOSTED_API_TOKEN` or `X-Hosted-Api-Key: $HOSTED_API_TOKEN`;
#  omit `consumeOnce: false` for default single-use locking)
curl -X POST https://your-worker.example.workers.dev/api/hosted/verify \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $HOSTED_API_TOKEN" \
  -d '{"txHash":"0x...","merchantAddress":"0xYourHostPayToAddress","minAmountAtomic":"1000000","consumeOnce":false}'

# Option B: Signed payer challenge (works without HOSTED_API_TOKEN; also use scope="checkout" for /api/verify)
# Step 1: Request a single-use server challenge
curl -X POST https://your-worker.example.workers.dev/api/challenge \
  -H "Content-Type: application/json" \
  -d '{"txHash":"0x...","scope":"hosted","merchantAddress":"0xYourHostPayToAddress"}'

# Step 2: Sign the returned `message` with the payer EOA or Smart Wallet (ERC-1271 / EIP-6492), then submit nonce + signature:
curl -X POST https://your-worker.example.workers.dev/api/hosted/verify \
  -H "Content-Type: application/json" \
  -d '{"txHash":"0x...","merchantAddress":"0xYourHostPayToAddress","minAmountAtomic":"1000000","nonce":"<nonce>","signature":"0x..."}'
```

---

## Quickstart: Self-Host on Cloudflare Workers Free

Requires **Node `>=22.18.0` LTS** (or Node `24+`, for unflagged `.ts` test execution) and `pnpm`.

```bash
git clone https://github.com/apexhive-hq/zerofiat-base-checkout-kit.git
cd zerofiat-base-checkout-kit
pnpm install --ignore-scripts
pnpm exec playwright install chromium
pnpm run typecheck
pnpm test
```

To run the local Worker + checkout demo UI (`http://127.0.0.1:4120`):

```bash
cp .dev.vars.example .dev.vars
node scripts/gen-dev-keys.mjs   # copy printed Ed25519 keys + set PAY_TO_EVM_ADDRESS in .dev.vars
pnpm dev
```

Customize `wrangler.toml` before deploying (the worker fails closed with `500 SERVER_MISCONFIGURED` if `PAY_TO_EVM_ADDRESS` is left as a placeholder):

1. Set `PAY_TO_EVM_ADDRESS` in `wrangler.toml` (or `.dev.vars` locally) to your own `0x`-prefixed Base Mainnet receive address.
2. Generate your own Ed25519 signing keypair and update `LICENSE_SIGNING_PUBLIC_SPKI_B64` in `wrangler.toml` with the printed public SPKI Base64 string:
   ```bash
   node scripts/gen-dev-keys.mjs
   ```
3. Set `ALLOWED_ORIGINS` (comma-separated origins, empty = same-origin only). Zero KV namespace setup is required — all locks, challenge nonces, download grants, and merchant GMV counters run inside SQLite-backed Durable Objects (`TxClaimLockDO`).
4. Upload secrets and deploy (Workers Free Tier supports SQLite-backed Durable Objects via `new_sqlite_classes`):

```bash
wrangler secret put LICENSE_SIGNING_PRIVATE_JWK
wrangler secret put DOWNLOAD_HMAC_SECRET
wrangler secret put HOSTED_API_TOKEN
wrangler deploy
```

---

## Security & Resilience Design

- **Zero Custody & Fail-Closed Target Address:** Workers hold zero wallet private keys or treasury spending rights; Base USDC settles directly to your configured `PAY_TO_EVM_ADDRESS` or `merchantAddress`, and `/api/challenge` (`scope: "checkout"`) + `/api/verify` fail closed (`500 SERVER_MISCONFIGURED`) if `PAY_TO_EVM_ADDRESS` is unset or a placeholder.
- **Smart Contract Wallet Support (`ERC-1271` / `EIP-6492`):** Accepts variable-length ABI signatures and verifies via `viem` `publicClient.verifyMessage` over multi-RPC Base transport (`BASE_RPC_URLS`), supporting Coinbase Smart Wallet and Safe alongside standard EOAs.
- **Anti-Griefing Hosted Locks & Atomic Durable Object State (`TxClaimLockDO`):**
  - Scoped claim keys (`hosted:<merchant>:<txHash>` vs `checkout:<txHash>`) prevent `/api/hosted/verify` from locking `/api/verify` claims.
  - Creating a single-use lock (`consumeOnce: true`, default returning `409 TX_ALREADY_CLAIMED` on replays) requires either a signed server-issued payer challenge (`nonce` + `signature`) or a valid `HOSTED_API_TOKEN`, blocking anonymous third-party Lock-Griefing DoS. Read-only `consumeOnce: false` checks never write locks or mutate GMV.
  - Unauthenticated `/api/hosted/verify` calls targeting the host `PAY_TO_EVM_ADDRESS` are blocked (`403 HOST_MERCHANT_SIGNATURE_REQUIRED`) even when `consumeOnce: false`, unless authenticated via a signed server nonce, a valid `HOSTED_API_TOKEN`, or explicit `ALLOW_UNAUTHENTICATED_HOSTED_PAY_TO = "true"`.
  - Challenge nonces, download grant decrements (`remainingDownloads`), and per-merchant `hosted-gmv` counters all execute inside atomic `TxClaimLockDO` instances, eliminating KV eventual-consistency races.
- **Strict CORS, Bounded Streams & Security Headers:** API mutating/verification routes reject disallowed cross-origin requests against `ALLOWED_ORIGINS` (same-origin default; `/api/health` kept minimal read-only). JSON bodies enforce the `32 KiB` limit via streaming byte counting before full buffering and reject `null`/non-object JSON with `400 INVALID_JSON`. Both API responses and static HTML/CSS/JS assets (`public/_headers` + `[assets].run_worker_first`) set `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`.
- **Challenge Nonce Retention & Failover:** Transient `502 RPC_UNAVAILABLE` and `403 INSUFFICIENT_CONFIRMATIONS` responses preserve challenge nonces for immediate retries, while `BASE_RPC_URLS` fails over across Base RPC endpoints on `429`/`5xx`/timeouts.

---

## License & Security

- **Security Policy:** See [SECURITY.md](SECURITY.md) for responsible disclosure (`apexhive.hq@proton.me`).
- **License:** MIT License. Support contact: `apexhive.hq@proton.me`.
