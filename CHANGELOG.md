# Changelog

## 1.0.0-rc.1

First release candidate of VoxyKick.

### Added
- Official Kick webhook receiver for livestream status updates, forwarding live-start events only.
- Kick App Access Token acquisition and automatic refresh.
- Dynamic Kick RSA public-key retrieval and signature verification.
- Official API polling fallback every 30 seconds, batched by up to 100 broadcaster IDs per request.
- Automatic subscription reconciliation for configured broadcasters, with local confirmation retained when Kick omits accepted subscriptions from its listing.
- Cold-start polling baselines streams that were already live to avoid false start notifications.
- PostgreSQL 19 persistence, inbox idempotency, canonical event IDs and durable delivery outbox.
- Concurrent outbound webhook delivery with jittered exponential retries.
- 30-day webhook inbox retention while preserving pending deliveries.
- Low-memory PostgreSQL 19 profile, bounded DB acquisition, dependency-layer Docker build caching and container process supervision.
- ARM64 cross-build validation on pull requests in addition to the AMD64 runtime smoke test.
- Pelican Egg, Docker image, health endpoint and container smoke tests.

### Reliability and validation
- Regression coverage for RSA signature verification and payload tampering.
- PostgreSQL integration coverage for batched state persistence and signed-webhook subscription observation.
- End-to-end test for signed webhook ingestion, durable outbox creation, actual outbound HTTP delivery, duplicate webhook handling and webhook/API deduplication.
- CI checks for formatting, compilation, tests, Clippy and PostgreSQL 19.
- Docker build and container smoke test passing.

### Known validation gap
- A real Kick live-start event has not yet been observed end-to-end. Actual delivery latency and live production behavior must still be measured before treating this candidate as production-ready.
- Delivery is at-least-once. Destinations must deduplicate using `X-VoxyKick-Event-Id`.
- The official API polling path is recovery only and may take up to one polling interval plus API processing time.
