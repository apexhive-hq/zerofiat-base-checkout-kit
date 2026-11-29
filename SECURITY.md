# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `2.1.x` | Yes |
| `< 2.1.0` | No |

## Security Architecture

- **Non-Custodial:** Workers never hold wallet private keys or spend permissions; USDC settles directly to your configured `PAY_TO_EVM_ADDRESS` or `merchantAddress`.
- **Fail-Closed Defaults:** Placeholder/unset `PAY_TO_EVM_ADDRESS`, missing signing/HMAC secrets, or missing `TX_CLAIM_LOCK` bindings fail closed with HTTP `500`.
- **Replay & Griefing Protections:** Scoped `TxClaimLockDO` claim keys (`hosted:<merchant>:<txHash>` vs `checkout:<txHash>`), `consumeOnce: true` (`409 TX_ALREADY_CLAIMED`), and authenticated locking (`HOSTED_API_TOKEN` or signed server challenge).

## Reporting a Vulnerability

Please report security issues privately to `apexhive.hq@proton.me` rather than opening a public GitHub issue. Include reproduction steps, affected endpoints/files, and any relevant HTTP/RPC logs (never send real secrets or private keys).
