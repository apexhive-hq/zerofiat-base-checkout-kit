# Changelog

## 2.1.2

- Add `version: "2.1.2"` to `GET /api/health` and add clean `204 No Content` `/favicon.ico` route carrying full security headers.
- Add `SECURITY.md`, GitHub Actions CI badge, live Reference Worker link, and local `pnpm dev` quickstart instructions in `README.md`.
- Align version `2.1.2` across `package.json`, `README.md`, `CHANGELOG.md`, `public/index.html`, `src/index.ts`, `src/github-release.ts`, and `tests/e2e.test.mjs`.

## 2.1.1

- Route all Cloudflare Workers static assets through security-header middleware (`[assets] run_worker_first = true`) with `public/_headers` fallback (`Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`).
- Reorder default Base RPC failover list (`mainnet.base.org`, `base.drpc.org`, `base-rpc.publicnode.com`, `1rpc.io/base`), remove failing `base.llamarpc.com`, and aggregate per-host failures in `502 RPC_UNAVAILABLE` messages.
- Propagate `eth_call` RPC transport failures (`502 RPC_UNAVAILABLE`) without burning DO challenge nonces.
- Allow valid `HOSTED_API_TOKEN` (`Authorization: Bearer` or `X-Hosted-Api-Key`) on `/api/hosted/verify` targeting host `PAY_TO_EVM_ADDRESS`, while keeping unauthenticated host reads/claims fail-closed (`403 HOST_MERCHANT_SIGNATURE_REQUIRED`).
- Format `/api/config` `checkoutDemo.usdc` and UI `formatAtomicUsdc` with exact `BigInt` 6-decimal precision.
- Use ephemeral localhost port allocation and expand E2E/unit coverage for `/index.html` 307 headers, `HOSTED_API_TOKEN`, `NaN` env fail-closed guards, and `TxClaimLockDO` `alarm()` pruning.

## 2.1.0

- Isolate `TxClaimLockDO` claim locks by scope and merchant (`hosted:<merchant>:<txHash>` vs `checkout:<txHash>`), enforce strict single-use `consumeOnce: true` (`409 TX_ALREADY_CLAIMED`) by default, and move challenge nonces, download grant decrements, and per-merchant GMV counters into atomic Durable Object state.
- Enforce `ALLOWED_ORIGINS` CORS allowlist (same-origin default), streaming `32 KiB` JSON body limits, strict plain-object JSON parsing, and fail-closed placeholder `PAY_TO_EVM_ADDRESS` guards.
- Remove unused `LICENSES_KV` binding and align Node LTS (`>=22.18.0`) compatibility.
