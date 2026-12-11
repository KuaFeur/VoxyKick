# VoxyKick

Kick LIVE-start event gateway.

## Scope

VoxyKick is focused on detecting the **start of a Kick livestream** and forwarding a normalized event to the configured destination. LIVE-ended, chat, follow, subscription and gift events are outside the initial scope.

## Architecture

- **Primary signal:** Kick's official `livestream.status.updated` webhook, filtered to `is_live: true`.
- **Verification:** validate Kick's webhook signature against its published public key.
- **Recovery:** periodically reconcile webhook subscriptions and use the official API as a fallback for missed state changes.
- **Persistence:** embedded **PostgreSQL 19**; no Redis dependency.
- **Runtime:** Rust, Tokio and Axum, packaged as one container for Pelican/Pterodactyl.
- **Delivery:** durable event storage, idempotency and retryable outbound webhook delivery.

The webhook is the low-latency path. Polling is a recovery mechanism, not the primary detector. No fixed end-to-end latency is promised until measured against real Kick live starts.

## PostgreSQL policy

PostgreSQL **19 is the required runtime major version** for VoxyKick, local development, CI and container deployments. The database remains internal to the container; do not expose port `5432`. Persist the configured data directory across restarts and upgrades.

## Kick application configuration

The initial Pelican Egg will expose only the Kick application credentials and the public HTTPS callback URL. OAuth App Access Tokens and Kick's webhook public key will be obtained and refreshed automatically by the service. No per-streamer credentials are intended.

## License

Apache-2.0. See [LICENSE](LICENSE).
