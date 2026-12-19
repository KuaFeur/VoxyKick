# VoxyKick 1.0.0-rc.1

Release candidate 1. This candidate is not production-validated until a real Kick live-start event has been observed end-to-end.

Kick LIVE-start event gateway.

VoxyKick detects **only the start of a Kick livestream** and forwards a normalized event to one configured HTTPS destination. End-of-live, chat, follow, subscription, gift and metadata events are intentionally ignored.

## Runtime

- Rust, Tokio and Axum.
- Embedded PostgreSQL **19**, tuned for a low-memory single-service container (64 MB shared buffers, 20 connections); no Redis dependency.
- Official Kick webhook receiver at `POST /webhooks/kick`.
- Kick App Access Tokens are obtained through the client-credentials flow and refreshed automatically.
- The service exposes a Bearer-protected management API for adding, listing and removing broadcasters. Desired broadcaster IDs are persisted in PostgreSQL; the service registers and reconciles `livestream.status.updated` webhook subscriptions dynamically. Locally confirmed registrations remain recorded until observed in Kick's listing, preventing duplicate subscription creation when Kick accepts a POST but omits that subscription from subsequent GET listings. Signed webhook deliveries are tracked separately as proof that a subscription is actively delivering events; they do not override listing visibility.
- Kick's published RSA public key is fetched dynamically, cached for six hours and refreshed once after a signature mismatch; it is never hard-coded.
- Signature verification uses the exact message ID, timestamp and raw request body.
- Stale webhook timestamps are rejected and message IDs are persisted for idempotency.
- Live-start notifications are written to a PostgreSQL outbox before acknowledgement.
- Webhook inbox history is pruned after 30 days; undelivered outbox records are retained until delivery succeeds.
- Outbound delivery retries use jittered exponential backoff and survive process restarts; up to 10 notifications remain concurrently in flight, with new queue entries filling freed slots immediately rather than waiting for an entire batch.
- Database connection acquisition is bounded to five seconds; Docker dependency layers are cached separately from application source.
- Container entrypoint supervises both the application and embedded PostgreSQL and exits if either process stops unexpectedly.
- Health endpoint: `GET /health`.

The webhook is the low-latency path. The official Kick API is also polled every 30 seconds as a recovery path for missed webhook events (up to 100 broadcaster IDs per request). Webhook and polling detections share a canonical broadcaster/start-time event key to suppress duplicates. Public-key refreshes are serialized and forced refreshes are rate-limited to avoid outbound amplification on invalid signatures. No end-to-end latency guarantee is made before real Kick events have been measured.

## Configuration

| Variable | Required | Default | Description |
|---|---:|---|---|
| `POSTGRES_PASSWORD` | Yes | — | Internal PostgreSQL password |
| `POSTGRES_USER` | No | `voxykick` | Internal database user |
| `POSTGRES_DB` | No | `voxykick` | Internal database name |
| `PGDATA` | No | `/home/container/data/postgres` | Persistent PostgreSQL data directory |
| `KICK_CLIENT_ID` | Yes | — | Kick application Client ID |
| `KICK_CLIENT_SECRET` | Yes | — | Kick application Client Secret |
| the `kick_broadcasters` database table | Yes | — | Comma-separated numeric Kick broadcaster IDs to subscribe to and reconcile |
| `PUBLIC_URL` | Yes | — | Public HTTPS base URL hosting the webhook receiver |
| `TARGET_WEBHOOK_URL` | Yes | — | HTTPS endpoint receiving normalized live-start events |
| `TARGET_WEBHOOK_TOKEN` | No | empty | Optional Bearer token sent to the destination |
| `PORT` | No | `8080` | HTTP listen port |
| `RUST_LOG` | No | `info,sqlx=warn` | Log filter |

Enable webhooks in the Kick Developer application and configure its webhook URL as:

`https://YOUR_PUBLIC_HOST/webhooks/kick` (the `PUBLIC_URL` value plus `/webhooks/kick`).

Both `PUBLIC_URL` and `TARGET_WEBHOOK_URL` must use HTTPS and must not contain embedded credentials. Keep the PostgreSQL data directory persistent and do not expose port 5432.

## Broadcaster management API

The Discord bot manages tracked broadcasters over the HTTP API. No broadcaster IDs are configured in Pelican.

All routes below require `Authorization: Bearer <API_TOKEN>`.

| Method | Route | Description |
|---|---|---|
| `POST` | `/api/v1/broadcasters` | Add a broadcaster with JSON body `{"broadcaster_id": 123456}`. |
| `GET` | `/api/v1/broadcasters` | List tracked broadcasters. |
| `DELETE` | `/api/v1/broadcasters/{broadcaster_id}` | Remove a broadcaster. |

Add requests return `202 Accepted`; Kick webhook registration is reconciled asynchronously. The list is persisted in PostgreSQL and survives restarts.

## Outbound event

A successful live-start event is delivered as JSON:

```json
{
  "provider": "kick",
  "event": "live.started",
  "event_id": "live-start:123456789:2025-01-01T00:00:00.000000000Z",
  "broadcaster": {
    "id": 123456789,
    "username": "channel_name",
    "slug": "channel_name"
  },
  "title": "Stream title",
  "started_at": "2025-01-01T11:00:00+11:00",
  "received_at": "2026-01-01T00:00:00Z"
}
```

Delivery is at-least-once: a destination timeout after a successful remote write can cause a retry. Consumers should deduplicate using `X-VoxyKick-Event-Id`. Requests also include `X-VoxyKick-Event`.

## Development

```bash
cargo fmt --all -- --check
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
```

PostgreSQL 19 is required for local development, CI and container deployments.

## License

Apache-2.0. See [LICENSE](LICENSE).

Copyright 2026 Kua.
