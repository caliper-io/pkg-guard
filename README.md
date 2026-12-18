# pkg-guard

Deterministic open-source package risk audit (OSV vulnerabilities, license, deprecation, staleness) over x402 ($0.005 USDC per request on Base).

## Endpoints

- `GET /health` — status
- `GET /.well-known/x402` — manifest and schema
- `GET /v1/audit/:ecosystem/:package` — audit `npm`, `pypi`, or `crates` package (`?version=` optional, $0.005 USDC)

## Usage

```sh
curl -i https://pkg-guard.caliper-io.workers.dev/v1/audit/npm/lodash
```

Responds with `402 Payment Required` and a Base64 `PAYMENT-REQUIRED` header (x402 v2). Retry with `PAYMENT-SIGNATURE`.

## MCP Client

```sh
PKG_GUARD_URL=https://pkg-guard.caliper-io.workers.dev npx @caliper-io/pkg-guard
```

## Sources & License

Public metadata from `api.osv.dev`, npm, PyPI, and crates.io.
Provided AS-IS, without warranty. MIT License.
