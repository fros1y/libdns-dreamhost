# libdns-dreamhost

A [libdns](https://github.com/libdns/libdns) provider for **DreamHost DNS**, speaking the
**DreamHost API v1** (<https://developers.dreamhost.com>).

Fork of <https://github.com/libdns/dreamhost> (module path kept as
`github.com/libdns/dreamhost` so [`caddy-dns/dreamhost`](https://github.com/caddy-dns/dreamhost)
works unchanged).

## Why this fork exists

DreamHost retired the legacy `https://api.dreamhost.com/<cmd>.cmd/<command>` API on
**2026-11-22** and launched a rebuilt v1 API on **2026-12-01**:

- the legacy endpoints now answer `{"code":"unsupported_api_version"}`;
- keys created for the old API are dead — the panel says so plainly (“Do my existing API
  keys still work? No.”);
- v1 is REST (`GET|POST|PUT|DELETE /v1/dns/{domain}`, `GET /v1/tasks/{id}`) with
  `Authorization: Bearer <key>` and per-scope keys.

Upstream `libdns/dreamhost` (v0.2.0, last commit 2026-04-13) still drives the legacy API
through `adamantal/go-dreamhost`, so anything built on it — notably Caddy's ACME DNS-01
renewal — fails with `presenting for challenge: expected one record, got 0`. This package
replaces that client with the v1 endpoints.

## Usage

```go
provider := &dreamhost.Provider{APIKey: os.Getenv("DREAMHOST_API_KEY")}
records, err := provider.GetRecords(ctx, "example.com")
```

With Caddy (DNS-01 issuance/renewal), keep the Caddyfile as-is and swap the module at build
time:

```
xcaddy build v2.11.7 \
  --with github.com/caddy-dns/dreamhost \
  --with github.com/libdns/dreamhost=github.com/fros1y/libdns-dreamhost@v0.1.0
```

```caddyfile
{
        acme_dns dreamhost {
                api_key {env.DREAMHOST_API_KEY}
        }
}
```

The key must come from the panel's **API Keys** page with the **DNS** scope set to
**Full Access**.

## Behaviour notes

- **Writes are asynchronous.** v1 answers `202 Accepted` plus a task id, and the record only
  exists once that task reports `success`. Every write method here polls
  `GET /v1/tasks/{id}` before returning, so an ACME solver can start validation immediately.
- **Retries.** `429` and `5xx` are retried (3 attempts, backoff, honouring `Retry-After` up to
  10 s). Writes carry an `Idempotency-Key` that is stable across retries of the same logical
  operation, so a retry cannot double-apply a change.
- **TTL is ignored.** DreamHost's v1 record input has no TTL field (the panel owns the zone
  TTL); `GetRecords` returns TTL 0.
- **Names** are relative to the zone, `@` for the apex — the same convention libdns uses.
  Fully-qualified names in either direction are normalised.
- **TXT content** is sent raw (no surrounding quotes), matching v1's `fields.content`.
- Supported types: `A`, `AAAA`, `TXT`, `CNAME`, `ALIAS`, `NS`, `PTR`, `MX`, `SRV`, `CAA`.
  Anything else is refused with an explicit error rather than sent and silently dropped.
- `SetRecords` deletes then creates: v1 has no atomic replace, so it lists the zone, removes
  records that share a `(name, type)` with different data, then creates what is missing.
- Errors carry DreamHost's `code`, `message` and `correlationId`; `401`/`403` additionally
  explain that old keys are dead and the DNS scope must be Full Access.

## Tests

Unit tests run against an in-process mock of the v1 API (async tasks, rate limits, task
failure, auth errors) — no network, no live zone:

```
go vet ./... && go test ./...
```

## Status

Upstream has not adopted API v1 yet. This fork is intended to be temporary: if
[`libdns/dreamhost`](https://github.com/libdns/dreamhost) merges an equivalent change, drop
the `--with ...=...` override and go back to the upstream module.
