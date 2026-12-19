use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, SecondsFormat, Utc};
use rsa::{
    pkcs1v15::{Signature, VerifyingKey},
    pkcs8::DecodePublicKey,
    RsaPublicKey,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;
use signature::Verifier;
use sqlx::{postgres::PgPoolOptions, FromRow, PgPool};
use std::{
    env,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{Mutex, Notify, RwLock};
use tracing::{error, info, warn};

const KICK_PUBLIC_KEY_URL: &str = "https://api.kick.com/public/v1/public-key";
const MAX_BODY_BYTES: usize = 1024 * 1024;
const MAX_CLOCK_SKEW_SECONDS: i64 = 300;
const FORCED_KEY_REFRESH_COOLDOWN: Duration = Duration::from_secs(30);

#[derive(Clone)]
struct Config {
    port: u16,
    target_url: String,
    target_token: Option<String>,
    kick_client_id: String,
    kick_client_secret: String,
    api_token: String,
    public_url: String,
    pg_password: String,
    pg_user: String,
    pg_database: String,
    pg_host: String,
    pg_port: u16,
}

fn required_https_url(name: &str) -> Result<String, String> {
    let value = env::var(name).map_err(|_| format!("{name} is required"))?;
    let parsed =
        reqwest::Url::parse(&value).map_err(|error| format!("{name} is invalid: {error}"))?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(format!(
            "{name} must be an HTTPS URL without embedded credentials"
        ));
    }
    Ok(value)
}

impl Config {
    fn from_env() -> Result<Self, String> {
        let api_token = env::var("API_TOKEN")
            .map_err(|_| "API_TOKEN is required to protect the management API".to_string())?;
        if api_token.len() < 32 {
            return Err("API_TOKEN must contain at least 32 characters".into());
        }

        Ok(Self {
            port: env::var("PORT")
                .unwrap_or_else(|_| "8080".into())
                .parse()
                .map_err(|e| format!("invalid PORT: {e}"))?,
            target_url: required_https_url("TARGET_WEBHOOK_URL")?,
            target_token: env::var("TARGET_WEBHOOK_TOKEN")
                .ok()
                .filter(|value| !value.trim().is_empty()),
            kick_client_id: env::var("KICK_CLIENT_ID")
                .map_err(|_| "KICK_CLIENT_ID is required".to_string())?,
            kick_client_secret: env::var("KICK_CLIENT_SECRET")
                .map_err(|_| "KICK_CLIENT_SECRET is required".to_string())?,
            api_token,
            public_url: required_https_url("PUBLIC_URL")?,
            pg_password: env::var("POSTGRES_PASSWORD")
                .map_err(|_| "POSTGRES_PASSWORD is required".to_string())?,
            pg_user: env::var("POSTGRES_USER").unwrap_or_else(|_| "voxykick".into()),
            pg_database: env::var("POSTGRES_DB").unwrap_or_else(|_| "voxykick".into()),
            pg_host: env::var("POSTGRES_HOST").unwrap_or_else(|_| "127.0.0.1".into()),
            pg_port: env::var("POSTGRES_PORT")
                .unwrap_or_else(|_| "5432".into())
                .parse()
                .map_err(|e| format!("invalid POSTGRES_PORT: {e}"))?,
        })
    }
}

#[derive(Clone)]
struct AppState {
    pool: PgPool,
    client: reqwest::Client,
    target_url: String,
    target_token: Option<String>,
    kick_client_id: String,
    kick_client_secret: String,
    api_token: String,
    broadcaster_ids: Arc<std::sync::RwLock<std::collections::HashSet<i64>>>,
    public_url: String,
    token_cache: Arc<Mutex<Option<CachedToken>>>,
    public_key: Arc<RwLock<Option<(RsaPublicKey, Instant)>>>,
    public_key_refresh: Arc<Mutex<()>>,
    public_key_forced_refresh_at: Arc<Mutex<Option<Instant>>>,
    delivery_notify: Arc<Notify>,
    subscription_notify: Arc<Notify>,
    polling_notify: Arc<Notify>,
}

#[derive(Deserialize)]
struct LiveStatus {
    broadcaster: Broadcaster,
    is_live: bool,
    title: Option<String>,
    started_at: String,
}

#[derive(Deserialize)]
struct Broadcaster {
    user_id: i64,
    username: String,
    channel_slug: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(env::var("RUST_LOG").unwrap_or_else(|_| "info,sqlx=warn".into()))
        .init();

    let config = Config::from_env().map_err(std::io::Error::other)?;
    let pool = PgPoolOptions::new()
        .max_connections(20)
        .acquire_timeout(Duration::from_secs(5))
        .connect_with(
            sqlx::postgres::PgConnectOptions::new()
                .host(&config.pg_host)
                .port(config.pg_port)
                .username(&config.pg_user)
                .password(&config.pg_password)
                .database(&config.pg_database),
        )
        .await?;

    sqlx::migrate!("./migrations").run(&pool).await?;

    let broadcaster_ids: std::collections::HashSet<i64> = sqlx::query_scalar(
        "SELECT broadcaster_user_id FROM kick_broadcasters ORDER BY broadcaster_user_id",
    )
    .fetch_all(&pool)
    .await?
    .into_iter()
    .collect();
    let state = AppState {
        pool,
        client: reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .pool_idle_timeout(Duration::from_secs(90))
            .pool_max_idle_per_host(10)
            .tcp_nodelay(true)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("VoxyKick/", env!("CARGO_PKG_VERSION")))
            .build()?,
        target_url: config.target_url,
        target_token: config.target_token,
        kick_client_id: config.kick_client_id,
        kick_client_secret: config.kick_client_secret,
        api_token: config.api_token,
        broadcaster_ids: Arc::new(std::sync::RwLock::new(broadcaster_ids)),
        public_url: config.public_url,
        token_cache: Arc::new(Mutex::new(None)),
        public_key: Arc::new(RwLock::new(None)),
        public_key_refresh: Arc::new(Mutex::new(())),
        public_key_forced_refresh_at: Arc::new(Mutex::new(None)),
        delivery_notify: Arc::new(Notify::new()),
        subscription_notify: Arc::new(Notify::new()),
        polling_notify: Arc::new(Notify::new()),
    };

    tokio::spawn(delivery_worker(state.clone()));
    tokio::spawn(retention_worker(state.pool.clone()));
    tokio::spawn(subscription_worker(state.clone()));
    tokio::spawn(polling_worker(state.clone()));
    let app = Router::new()
        .route("/health", get(health))
        .route("/webhooks/kick", post(kick_webhook))
        .route(
            "/api/v1/broadcasters",
            get(list_broadcasters).post(add_broadcaster),
        )
        .route(
            "/api/v1/broadcasters/{broadcaster_id}",
            delete(remove_broadcaster),
        )
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(state);

    let addr = SocketAddr::from(([0, 0, 0, 0], config.port));
    info!(%addr, "VoxyKick HTTP server starting");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

async fn health(State(state): State<AppState>) -> impl IntoResponse {
    match sqlx::query("SELECT 1").execute(&state.pool).await {
        Ok(_) => (
            StatusCode::OK,
            Json(json!({"status":"ok","service":"VoxyKick","database":"ok"})),
        ),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"status":"degraded","service":"VoxyKick","database":"unavailable"})),
        ),
    }
}

fn authorized(state: &AppState, headers: &HeaderMap) -> bool {
    let Some(value) = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let Some(token) = value.strip_prefix("Bearer ") else {
        return false;
    };
    let expected = state.api_token.as_bytes();
    let supplied = token.as_bytes();
    if expected.len() != supplied.len() {
        return false;
    }
    expected
        .iter()
        .zip(supplied)
        .fold(0_u8, |diff, (a, b)| diff | (a ^ b))
        == 0
}

#[derive(Debug, Deserialize)]
struct AddBroadcaster {
    broadcaster_id: i64,
}

#[derive(Debug, Serialize, FromRow)]
struct BroadcasterRecord {
    broadcaster_user_id: i64,
    added_at: chrono::DateTime<Utc>,
}

async fn add_broadcaster(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<AddBroadcaster>,
) -> Result<(StatusCode, Json<Value>), StatusCode> {
    if !authorized(&state, &headers) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if input.broadcaster_id <= 0 {
        return Err(StatusCode::BAD_REQUEST);
    }
    sqlx::query(
        "INSERT INTO kick_broadcasters (broadcaster_user_id) VALUES ($1) ON CONFLICT (broadcaster_user_id) DO NOTHING",
    )
    .bind(input.broadcaster_id)
    .execute(&state.pool)
    .await
    .map_err(|err| {
        error!(error = %err, "could not add Kick broadcaster");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    state
        .broadcaster_ids
        .write()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .insert(input.broadcaster_id);
    state.subscription_notify.notify_one();
    state.polling_notify.notify_one();
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "broadcaster_id": input.broadcaster_id,
            "message": "Broadcaster added; Kick webhook subscription is reconciled asynchronously."
        })),
    ))
}

async fn list_broadcasters(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<BroadcasterRecord>>, StatusCode> {
    if !authorized(&state, &headers) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let rows = sqlx::query_as::<_, BroadcasterRecord>(
        "SELECT broadcaster_user_id, added_at FROM kick_broadcasters ORDER BY added_at",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(|err| {
        error!(error = %err, "could not list Kick broadcasters");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    Ok(Json(rows))
}

async fn remove_broadcaster(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::extract::Path(broadcaster_id): axum::extract::Path<i64>,
) -> Result<StatusCode, StatusCode> {
    if !authorized(&state, &headers) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if broadcaster_id <= 0 {
        return Err(StatusCode::BAD_REQUEST);
    }
    sqlx::query("DELETE FROM kick_broadcasters WHERE broadcaster_user_id = $1")
        .bind(broadcaster_id)
        .execute(&state.pool)
        .await
        .map_err(|err| {
            error!(error = %err, "could not remove Kick broadcaster");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    state
        .broadcaster_ids
        .write()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .remove(&broadcaster_id);
    state.subscription_notify.notify_one();
    state.polling_notify.notify_one();
    Ok(StatusCode::ACCEPTED)
}

async fn kick_webhook(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    if body.len() > MAX_BODY_BYTES {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }

    let event_type = header(&headers, "Kick-Event-Type").unwrap_or_default();
    if event_type == "webhook_callback_verification" {
        let value: Value = match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(_) => return StatusCode::BAD_REQUEST.into_response(),
        };
        return value
            .get("challenge")
            .and_then(Value::as_str)
            .map(|challenge| {
                (
                    [(
                        axum::http::header::CONTENT_TYPE,
                        "text/plain; charset=utf-8",
                    )],
                    challenge.to_owned(),
                )
                    .into_response()
            })
            .unwrap_or_else(|| StatusCode::BAD_REQUEST.into_response());
    }

    let message_id = match header(&headers, "Kick-Event-Message-Id") {
        Some(v) if !v.is_empty() => v,
        _ => return StatusCode::BAD_REQUEST.into_response(),
    };
    let timestamp = match header(&headers, "Kick-Event-Message-Timestamp") {
        Some(v) => v,
        None => return StatusCode::BAD_REQUEST.into_response(),
    };
    let signature = match header(&headers, "Kick-Event-Signature") {
        Some(v) => v,
        None => return StatusCode::BAD_REQUEST.into_response(),
    };
    let subscription_id = header(&headers, "Kick-Event-Subscription-Id");

    if !timestamp_is_fresh(&timestamp) {
        warn!(%message_id, "Rejected stale Kick webhook");
        return StatusCode::UNAUTHORIZED.into_response();
    }

    if let Err(err) =
        verify_kick_signature(&state, &message_id, &timestamp, &body, &signature).await
    {
        warn!(%message_id, error = %err, "Rejected invalid Kick webhook signature");
        return StatusCode::UNAUTHORIZED.into_response();
    }

    let payload: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return StatusCode::BAD_REQUEST.into_response(),
    };

    let mut queued_live_event = false;
    let mut tx = match state.pool.begin().await {
        Ok(tx) => tx,
        Err(err) => {
            error!(%message_id, error = %err, "Could not start webhook transaction");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };
    let inserted = match sqlx::query(
        "INSERT INTO webhook_inbox (message_id, subscription_id, event_type, payload) VALUES ($1,$2,$3,$4) ON CONFLICT (message_id) DO NOTHING"
    )
    .bind(&message_id)
    .bind(&subscription_id)
    .bind(&event_type)
    .bind(&payload)
    .execute(&mut *tx)
    .await {
        Ok(result) => result.rows_affected() == 1,
        Err(err) => {
            error!(%message_id, error = %err, "Could not persist Kick webhook");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };

    if !inserted {
        let _ = tx.commit().await;
        return StatusCode::OK.into_response();
    }

    // A real signed delivery is stronger evidence than the subscription listing,
    // which can temporarily omit subscriptions that Kick accepted.
    if let Some(subscription_id) = subscription_id.as_deref() {
        if let Err(err) = sqlx::query(
            "UPDATE kick_subscriptions SET last_webhook_at=NOW() WHERE subscription_id=$1",
        )
        .bind(subscription_id)
        .execute(&mut *tx)
        .await
        {
            error!(%message_id, error = %err, "Could not record observed Kick subscription");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    }

    if event_type == "livestream.status.updated" {
        match serde_json::from_value::<LiveStatus>(payload.clone()) {
            Ok(live)
                if live.is_live
                    && state
                        .broadcaster_ids
                        .read()
                        .map(|ids| ids.contains(&live.broadcaster.user_id))
                        .unwrap_or(false) =>
            {
                if DateTime::parse_from_rfc3339(&live.started_at).is_err() {
                    warn!(%message_id, started_at = %live.started_at, "Ignoring Kick live-start event with invalid started_at");
                    return StatusCode::BAD_REQUEST.into_response();
                }
                let event_id = canonical_live_event_id(
                    live.broadcaster.user_id,
                    Some(&live.started_at),
                    &message_id,
                );
                let normalized = json!({
                    "provider": "kick",
                    "event": "live.started",
                    "event_id": event_id,
                    "broadcaster": {
                        "id": live.broadcaster.user_id,
                        "username": live.broadcaster.username,
                        "slug": live.broadcaster.channel_slug
                    },
                    "title": live.title,
                    "started_at": live.started_at,
                    "received_at": Utc::now()
                });
                if let Err(err) = sqlx::query(
                    "INSERT INTO live_state (broadcaster_user_id, is_live, started_at) VALUES ($1, TRUE, $2) ON CONFLICT (broadcaster_user_id) DO UPDATE SET is_live=TRUE, started_at=COALESCE(EXCLUDED.started_at, live_state.started_at), updated_at=NOW()"
                )
                .bind(live.broadcaster.user_id)
                .bind(Some(live.started_at.as_str()))
                .execute(&mut *tx)
                .await {
                    error!(%message_id, error = %err, "Could not update live state");
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                }
                let event_inserted = match sqlx::query(
                    "INSERT INTO webhook_inbox (message_id, event_type, payload) VALUES ($1,'live.started',$2) ON CONFLICT (message_id) DO NOTHING"
                )
                .bind(&event_id)
                .bind(&normalized)
                .execute(&mut *tx)
                .await {
                    Ok(result) => result.rows_affected() == 1,
                    Err(err) => {
                        error!(%message_id, error = %err, "Could not persist normalized live event");
                        return StatusCode::SERVICE_UNAVAILABLE.into_response();
                    }
                };
                if event_inserted {
                    queued_live_event = true;
                    if let Err(err) = sqlx::query(
                        "INSERT INTO deliveries (message_id, target_url, payload) VALUES ($1,$2,$3) ON CONFLICT (message_id) DO NOTHING"
                    )
                    .bind(&event_id)
                    .bind(&state.target_url)
                    .bind(normalized)
                    .execute(&mut *tx)
                    .await {
                        error!(%message_id, error = %err, "Could not queue live-start notification");
                        return StatusCode::SERVICE_UNAVAILABLE.into_response();
                    }
                }
            }
            Ok(_) => {}
            Err(err) => {
                warn!(%message_id, error = %err, "Ignoring malformed livestream status payload")
            }
        }
    }

    if let Err(err) = tx.commit().await {
        error!(%message_id, error = %err, "Could not commit webhook transaction");
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    if queued_live_event {
        info!(%message_id, "Queued live-start notification from signed Kick webhook");
        state.delivery_notify.notify_one();
    }
    StatusCode::OK.into_response()
}

fn header(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get(name)?.to_str().ok().map(str::to_owned)
}

fn timestamp_is_fresh(timestamp: &str) -> bool {
    let Ok(parsed) = DateTime::parse_from_rfc3339(timestamp) else {
        return false;
    };
    Utc::now()
        .signed_duration_since(parsed.with_timezone(&Utc))
        .num_seconds()
        .abs()
        <= MAX_CLOCK_SKEW_SECONDS
}

async fn verify_kick_signature(
    state: &AppState,
    message_id: &str,
    timestamp: &str,
    body: &[u8],
    signature_b64: &str,
) -> Result<(), String> {
    let key = {
        let cached = state.public_key.read().await;
        match cached.as_ref() {
            Some((key, fetched_at)) if fetched_at.elapsed() < Duration::from_secs(6 * 60 * 60) => {
                key.clone()
            }
            _ => {
                drop(cached);
                refresh_public_key(state, false).await?
            }
        }
    };
    if verify_signature_with_key(&key, message_id, timestamp, body, signature_b64).is_ok() {
        return Ok(());
    }

    // Kick can rotate its signing key at any time; refresh once before rejecting.
    let refreshed_key = refresh_public_key(state, true).await?;
    verify_signature_with_key(&refreshed_key, message_id, timestamp, body, signature_b64)
        .map_err(|_| "signature mismatch after public-key refresh".to_string())
}

fn verify_signature_with_key(
    key: &RsaPublicKey,
    message_id: &str,
    timestamp: &str,
    body: &[u8],
    signature_b64: &str,
) -> Result<(), String> {
    let signature_bytes = STANDARD
        .decode(signature_b64)
        .map_err(|e| format!("invalid base64 signature: {e}"))?;
    let signature = Signature::try_from(signature_bytes.as_slice())
        .map_err(|e| format!("invalid signature: {e}"))?;
    let mut signed = Vec::with_capacity(message_id.len() + timestamp.len() + body.len() + 2);
    signed.extend_from_slice(message_id.as_bytes());
    signed.push(b'.');
    signed.extend_from_slice(timestamp.as_bytes());
    signed.push(b'.');
    signed.extend_from_slice(body);
    VerifyingKey::<Sha256>::new(key.clone())
        .verify(&signed, &signature)
        .map_err(|_| "signature mismatch".to_string())
}

async fn refresh_public_key(state: &AppState, force: bool) -> Result<RsaPublicKey, String> {
    // Serialize refreshes and rate-limit forced refreshes so invalid requests cannot
    // turn signature failures into an outbound request for every webhook.
    let _refresh_guard = state.public_key_refresh.lock().await;
    let cached = state.public_key.read().await.clone();
    if force {
        let last_forced_refresh = *state.public_key_forced_refresh_at.lock().await;
        let cooldown_active =
            forced_key_refresh_cooldown_active(last_forced_refresh, Instant::now());
        if cooldown_active {
            if let Some((key, _)) = cached {
                return Ok(key);
            }
        }
    } else if let Some((key, fetched_at)) = cached {
        if fetched_at.elapsed() < Duration::from_secs(6 * 60 * 60) {
            return Ok(key);
        }
    }
    let response = state
        .client
        .get(KICK_PUBLIC_KEY_URL)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !response.status().is_success() {
        return Err(format!(
            "Kick public-key endpoint returned {}",
            response.status()
        ));
    }
    let value: Value = response
        .json()
        .await
        .map_err(|e| format!("invalid Kick public-key response: {e}"))?;
    let pem = value
        .pointer("/data/public_key")
        .and_then(Value::as_str)
        .ok_or_else(|| "Kick public-key response did not contain data.public_key".to_string())?;
    let key = RsaPublicKey::from_public_key_pem(pem)
        .map_err(|e| format!("could not parse Kick public key: {e}"))?;
    *state.public_key.write().await = Some((key.clone(), Instant::now()));
    if force {
        *state.public_key_forced_refresh_at.lock().await = Some(Instant::now());
    }
    Ok(key)
}

fn forced_key_refresh_cooldown_active(last_refresh: Option<Instant>, now: Instant) -> bool {
    last_refresh
        .is_some_and(|last| now.saturating_duration_since(last) < FORCED_KEY_REFRESH_COOLDOWN)
}

fn stream_start_is_recent(started_at: &str, now: DateTime<Utc>) -> bool {
    let Ok(started_at) = DateTime::parse_from_rfc3339(started_at) else {
        return false;
    };
    let age_seconds = now
        .signed_duration_since(started_at.with_timezone(&Utc))
        .num_seconds();
    (-MAX_CLOCK_SKEW_SECONDS..=60).contains(&age_seconds)
}

fn canonical_live_event_id(
    broadcaster_id: i64,
    started_at: Option<&str>,
    fallback: &str,
) -> String {
    let canonical_time = started_at
        .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
        .map(|value| {
            value
                .with_timezone(&Utc)
                .to_rfc3339_opts(SecondsFormat::Nanos, true)
        });
    match canonical_time {
        Some(value) => format!("live-start:{broadcaster_id}:{value}"),
        None => format!("live-start:{broadcaster_id}:{fallback}"),
    }
}

async fn polling_worker(state: AppState) {
    let mut interval_seconds = 30_u64;
    loop {
        match poll_active_streams(&state).await {
            Ok(()) => interval_seconds = 30,
            Err(err) => {
                warn!(error = %err, "Kick API live-state reconciliation failed");
                interval_seconds = (interval_seconds * 2).min(300);
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(interval_seconds)) => {},
            _ = state.polling_notify.notified() => {},
        }
    }
}

async fn poll_active_streams(state: &AppState) -> Result<(), String> {
    let token = app_access_token(state).await?;
    let broadcaster_ids: Vec<i64> = sqlx::query_scalar(
        "SELECT broadcaster_user_id FROM kick_broadcasters ORDER BY broadcaster_user_id",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(|e| e.to_string())?;
    for chunk in broadcaster_ids.chunks(100) {
        let params: Vec<(String, String)> = chunk
            .iter()
            .map(|id| ("user_id".to_string(), id.to_string()))
            .collect();
        let response = state
            .client
            .get("https://api.kick.com/public/v1/users/livestreams")
            .bearer_auth(&token)
            .query(&params)
            .send()
            .await
            .map_err(|e| format!("Kick livestream poll failed: {e}"))?;
        if response.status() == StatusCode::UNAUTHORIZED {
            *state.token_cache.lock().await = None;
            return Err(
                "Kick rejected the cached App Access Token while polling livestreams".into(),
            );
        }
        if !response.status().is_success() {
            return Err(format!(
                "Kick livestream poll returned {}",
                response.status()
            ));
        }
        let response: Value = response
            .json()
            .await
            .map_err(|e| format!("invalid Kick livestream response: {e}"))?;
        let streams = response
            .get("data")
            .and_then(Value::as_array)
            .cloned()
            .ok_or_else(|| "Kick livestream response did not contain a data array".to_string())?;
        let previous_rows = sqlx::query_as::<_, (i64, bool, Option<String>, Option<String>)>(
            "SELECT broadcaster_user_id, is_live, live_stream_id, started_at FROM live_state WHERE broadcaster_user_id = ANY($1)"
        ).bind(chunk.to_vec()).fetch_all(&state.pool).await.map_err(|e| e.to_string())?;
        let previous_states: std::collections::HashMap<
            i64,
            (bool, Option<String>, Option<String>),
        > = previous_rows
            .into_iter()
            .map(|(id, is_live, stream_id, started_at)| (id, (is_live, stream_id, started_at)))
            .collect();
        let mut state_ids = Vec::with_capacity(chunk.len());
        let mut state_live = Vec::with_capacity(chunk.len());
        let mut state_stream_ids = Vec::with_capacity(chunk.len());
        let mut state_started_at = Vec::with_capacity(chunk.len());

        for broadcaster_id in chunk {
            let stream = streams.iter().find(|stream| {
                stream
                    .pointer("/broadcaster_user/id")
                    .and_then(Value::as_i64)
                    == Some(*broadcaster_id)
            });
            let previous = previous_states.get(broadcaster_id);

            if let Some(stream) = stream {
                let stream_id = stream.get("id").and_then(Value::as_str)
                    .ok_or_else(|| format!("Kick livestream response omitted stream id for broadcaster {broadcaster_id}"))?;
                let started_at = stream.get("started_at").and_then(Value::as_str)
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| format!("Kick livestream response omitted started_at for broadcaster {broadcaster_id}"))?;
                DateTime::parse_from_rfc3339(started_at)
                    .map_err(|error| format!("Kick returned invalid started_at for broadcaster {broadcaster_id}: {error}"))?;
                let first_observation = previous.is_none();
                let was_live = previous.map(|(is_live, _, _)| *is_live).unwrap_or(false);
                let changed_stream =
                    previous.is_some_and(|(_, previous_id, previous_started_at)| {
                        previous_id
                            .as_deref()
                            .is_some_and(|previous_id| previous_id != stream_id)
                            || previous_started_at
                                .as_deref()
                                .is_some_and(|previous_started_at| {
                                    previous_started_at != started_at
                                })
                    });
                // A cold start must establish a baseline instead of announcing every
                // broadcaster who was already live before this instance started.
                let should_emit = if first_observation {
                    stream_start_is_recent(started_at, Utc::now())
                } else {
                    !was_live || changed_stream
                };

                if should_emit {
                    let username = stream
                        .pointer("/broadcaster_user/username")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let slug = stream
                        .pointer("/channel/slug")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let event_id =
                        canonical_live_event_id(*broadcaster_id, Some(started_at), stream_id);
                    let normalized = json!({
                        "provider": "kick",
                        "event": "live.started",
                        "event_id": event_id,
                        "broadcaster": {
                            "id": broadcaster_id,
                            "username": username,
                            "slug": slug
                        },
                        "title": stream.get("title").and_then(Value::as_str),
                        "started_at": started_at,
                        "detected_by": "api_reconciliation",
                        "received_at": Utc::now()
                    });
                    enqueue_polled_event(
                        state,
                        &event_id,
                        *broadcaster_id,
                        stream_id,
                        started_at,
                        &normalized,
                    )
                    .await?;
                }

                state_ids.push(*broadcaster_id);
                state_live.push(true);
                state_stream_ids.push(Some(stream_id.to_owned()));
                state_started_at.push(Some(started_at.to_owned()));
            } else {
                state_ids.push(*broadcaster_id);
                state_live.push(false);
                state_stream_ids.push(None);
                state_started_at.push(None);
            }
        }

        sqlx::query(
            "INSERT INTO live_state (broadcaster_user_id, is_live, live_stream_id, started_at) SELECT * FROM UNNEST($1::BIGINT[], $2::BOOLEAN[], $3::TEXT[], $4::TEXT[]) ON CONFLICT (broadcaster_user_id) DO UPDATE SET is_live=EXCLUDED.is_live, live_stream_id=EXCLUDED.live_stream_id, started_at=EXCLUDED.started_at, updated_at=NOW()"
        ).bind(&state_ids).bind(&state_live).bind(&state_stream_ids).bind(&state_started_at)
            .execute(&state.pool).await.map_err(|e| e.to_string())?;
    }
    Ok(())
}

async fn enqueue_polled_event(
    state: &AppState,
    event_id: &str,
    broadcaster_id: i64,
    stream_id: &str,
    started_at: &str,
    payload: &Value,
) -> Result<(), String> {
    let mut tx = state.pool.begin().await.map_err(|e| e.to_string())?;
    let inserted = sqlx::query(
        "INSERT INTO webhook_inbox (message_id, event_type, payload) VALUES ($1,'live.started',$2) ON CONFLICT (message_id) DO NOTHING"
    ).bind(event_id).bind(payload).execute(&mut *tx).await.map_err(|e| e.to_string())?.rows_affected() == 1;

    if inserted {
        sqlx::query(
            "INSERT INTO deliveries (message_id, target_url, payload) VALUES ($1,$2,$3) ON CONFLICT (message_id) DO NOTHING"
        ).bind(event_id).bind(&state.target_url).bind(payload)
            .execute(&mut *tx).await.map_err(|e| e.to_string())?;
        info!(
            broadcaster_id,
            stream_id, started_at, "Queued live-start event from Kick API reconciliation"
        );
    }
    tx.commit().await.map_err(|e| e.to_string())?;
    if inserted {
        state.delivery_notify.notify_one();
    }
    Ok(())
}

#[derive(Clone)]
struct CachedToken {
    access_token: String,
    expires_at: Instant,
}

#[derive(Deserialize)]
struct AppTokenResponse {
    access_token: String,
    expires_in: u64,
}

async fn app_access_token(state: &AppState) -> Result<String, String> {
    // Hold the mutex through refresh so concurrent poll/subscription workers share one token request.
    let mut cached = state.token_cache.lock().await;
    if let Some(token) = cached.as_ref() {
        if token.expires_at > Instant::now() + Duration::from_secs(30) {
            return Ok(token.access_token.clone());
        }
    }

    let response = state
        .client
        .post("https://id.kick.com/oauth/token")
        .form(&[
            ("grant_type", "client_credentials"),
            ("client_id", state.kick_client_id.as_str()),
            ("client_secret", state.kick_client_secret.as_str()),
        ])
        .send()
        .await
        .map_err(|e| format!("Kick OAuth request failed: {e}"))?;
    if !response.status().is_success() {
        return Err(format!("Kick OAuth returned {}", response.status()));
    }
    let token: AppTokenResponse = response
        .json()
        .await
        .map_err(|e| format!("invalid Kick OAuth response: {e}"))?;
    let expires_in = token.expires_in.saturating_sub(30).max(1);
    *cached = Some(CachedToken {
        access_token: token.access_token.clone(),
        expires_at: Instant::now() + Duration::from_secs(expires_in),
    });
    Ok(token.access_token)
}

async fn subscription_worker(state: AppState) {
    let mut retry_seconds = 15_u64;
    loop {
        match sync_subscriptions(&state).await {
            Ok(()) => {
                retry_seconds = 15;
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(15 * 60)) => {},
                    _ = state.subscription_notify.notified() => {},
                }
            }
            Err(err) => {
                warn!(error = %err, retry_seconds, "Kick subscription synchronization failed");
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(retry_seconds)) => {},
                    _ = state.subscription_notify.notified() => {},
                }
                retry_seconds = (retry_seconds * 2).min(300);
            }
        }
    }
}

async fn sync_subscriptions(state: &AppState) -> Result<(), String> {
    let token = app_access_token(state).await?;
    info!(callback = %format!("{}/webhooks/kick", state.public_url.trim_end_matches('/')), "Synchronizing Kick live-start subscriptions");

    let response = state
        .client
        .get("https://api.kick.com/public/v1/events/subscriptions")
        .bearer_auth(&token)
        .send()
        .await
        .map_err(|e| format!("Kick subscription listing failed: {e}"))?;
    if response.status() == StatusCode::UNAUTHORIZED {
        *state.token_cache.lock().await = None;
        return Err("Kick rejected the cached App Access Token while listing subscriptions".into());
    }
    if !response.status().is_success() {
        return Err(format!(
            "Kick subscription listing returned {}",
            response.status()
        ));
    }
    let listing: Value = response
        .json()
        .await
        .map_err(|e| format!("invalid Kick subscription listing: {e}"))?;
    let subscriptions = listing
        .get("data")
        .and_then(Value::as_array)
        .ok_or_else(|| "Kick subscription listing did not contain a data array".to_string())?;

    let mut existing = std::collections::HashMap::<i64, String>::new();
    // Kick's subscription listing can lag immediately after a successful create.
    // Remember recently confirmed creates locally to avoid duplicate POSTs during
    // that consistency window; stale records are still repaired by reconciliation.
    let locally_registered_unobserved: std::collections::HashSet<i64> =
        sqlx::query_scalar::<_, i64>(
            "SELECT broadcaster_user_id FROM kick_subscriptions WHERE last_seen_at IS NULL",
        )
        .fetch_all(&state.pool)
        .await
        .map_err(|e| e.to_string())?
        .into_iter()
        .collect();

    for subscription in subscriptions {
        let is_target_event = subscription.get("event").and_then(Value::as_str)
            == Some("livestream.status.updated")
            && subscription.get("version").and_then(Value::as_i64) == Some(1)
            && subscription.get("method").and_then(Value::as_str) == Some("webhook");
        if !is_target_event {
            continue;
        }
        if let (Some(broadcaster_id), Some(subscription_id)) = (
            subscription
                .get("broadcaster_user_id")
                .and_then(Value::as_i64),
            subscription.get("id").and_then(Value::as_str),
        ) {
            existing
                .entry(broadcaster_id)
                .or_insert_with(|| subscription_id.to_owned());
        }
    }

    let desired_broadcasters: Vec<i64> = sqlx::query_scalar(
        "SELECT broadcaster_user_id FROM kick_broadcasters ORDER BY broadcaster_user_id",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(|e| e.to_string())?;
    let desired_set: std::collections::HashSet<i64> =
        desired_broadcasters.iter().copied().collect();
    let mut incomplete = false;

    // Remove remote subscriptions for broadcasters no longer managed by the bot.
    for (broadcaster_id, subscription_id) in
        existing.iter().filter(|(id, _)| !desired_set.contains(*id))
    {
        let response = state
            .client
            .delete("https://api.kick.com/public/v1/events/subscriptions")
            .bearer_auth(&token)
            .query(&[("id", subscription_id)])
            .send()
            .await
            .map_err(|e| format!("subscription removal for {broadcaster_id} failed: {e}"))?;
        if response.status() == StatusCode::UNAUTHORIZED {
            *state.token_cache.lock().await = None;
            return Err(
                "Kick rejected the cached App Access Token while removing subscriptions".into(),
            );
        }
        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            warn!(broadcaster_id, %status, %body, "Kick refused subscription removal");
            incomplete = true;
            continue;
        }
        sqlx::query("DELETE FROM kick_subscriptions WHERE broadcaster_user_id = $1")
            .bind(broadcaster_id)
            .execute(&state.pool)
            .await
            .map_err(|e| e.to_string())?;
        info!(
            broadcaster_id,
            subscription_id, "Removed stale Kick live-start subscription"
        );
    }
    let locally_tracked_stale: Vec<(i64, String)> = sqlx::query_as(
        "SELECT broadcaster_user_id, subscription_id FROM kick_subscriptions WHERE subscription_id IS NOT NULL AND NOT (broadcaster_user_id = ANY($1))",
    )
    .bind(&desired_broadcasters)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| e.to_string())?;
    for (broadcaster_id, subscription_id) in locally_tracked_stale {
        if existing.contains_key(&broadcaster_id) {
            continue;
        }
        let response = state
            .client
            .delete("https://api.kick.com/public/v1/events/subscriptions")
            .bearer_auth(&token)
            .query(&[("id", &subscription_id)])
            .send()
            .await
            .map_err(|e| format!("subscription removal for {broadcaster_id} failed: {e}"))?;
        if response.status() == StatusCode::UNAUTHORIZED {
            *state.token_cache.lock().await = None;
            return Err(
                "Kick rejected the cached App Access Token while removing subscriptions".into(),
            );
        }
        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            warn!(
                broadcaster_id,
                %status,
                %body,
                "Kick refused removal of locally tracked subscription"
            );
            incomplete = true;
            continue;
        }
        sqlx::query("DELETE FROM kick_subscriptions WHERE broadcaster_user_id = $1")
            .bind(broadcaster_id)
            .execute(&state.pool)
            .await
            .map_err(|e| e.to_string())?;
        info!(
            broadcaster_id,
            subscription_id, "Removed locally tracked Kick live-start subscription"
        );
    }

    for broadcaster_id in &desired_broadcasters {
        if let Some(subscription_id) = existing.get(broadcaster_id) {
            sqlx::query(
                "INSERT INTO kick_subscriptions (broadcaster_user_id, subscription_id, last_seen_at) VALUES ($1,$2,NOW()) ON CONFLICT (broadcaster_user_id) DO UPDATE SET subscription_id=EXCLUDED.subscription_id, last_seen_at=NOW()"
            ).bind(broadcaster_id).bind(subscription_id)
                .execute(&state.pool).await.map_err(|e| e.to_string())?;
            continue;
        }
        if locally_registered_unobserved.contains(broadcaster_id) {
            info!(broadcaster_id, "Kick accepted this subscription, but its listing is not yet observable; avoiding duplicate creation");
            continue;
        }

        let response = state
            .client
            .post("https://api.kick.com/public/v1/events/subscriptions")
            .bearer_auth(&token)
            .json(&json!({
                "broadcaster_user_id": broadcaster_id,
                "method": "webhook",
                "events": [{"name": "livestream.status.updated", "version": 1}]
            }))
            .send()
            .await
            .map_err(|e| format!("subscription request for {broadcaster_id} failed: {e}"))?;

        if response.status() == StatusCode::UNAUTHORIZED {
            *state.token_cache.lock().await = None;
            return Err(
                "Kick rejected the cached App Access Token while creating subscriptions".into(),
            );
        }
        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            warn!(broadcaster_id, %status, %body, "Kick refused live-start subscription");
            incomplete = true;
            continue;
        }

        let result: Value = response
            .json()
            .await
            .map_err(|e| format!("invalid subscription response for {broadcaster_id}: {e}"))?;
        if let Some(api_error) = result
            .pointer("/data/0/error")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
        {
            warn!(broadcaster_id, %api_error, "Kick did not create the live-start subscription");
            incomplete = true;
            continue;
        }
        let Some(subscription_id) = result
            .pointer("/data/0/subscription_id")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
        else {
            warn!(broadcaster_id, response = %result, "Kick response did not confirm a subscription ID");
            incomplete = true;
            continue;
        };

        sqlx::query(
            "INSERT INTO kick_subscriptions (broadcaster_user_id, subscription_id, last_seen_at) VALUES ($1,$2,NULL) ON CONFLICT (broadcaster_user_id) DO UPDATE SET subscription_id=EXCLUDED.subscription_id, registered_at=NOW(), last_seen_at=NULL"
        ).bind(broadcaster_id).bind(subscription_id)
            .execute(&state.pool).await.map_err(|e| e.to_string())?;

        info!(
            broadcaster_id,
            subscription_id, "Kick live-start subscription registered"
        );
    }
    if incomplete {
        Err("one or more Kick live-start subscriptions remain unregistered".into())
    } else {
        Ok(())
    }
}

async fn retention_worker(pool: PgPool) {
    loop {
        match sqlx::query(
            "DELETE FROM webhook_inbox WHERE received_at < NOW() - INTERVAL '30 days' AND NOT EXISTS (SELECT 1 FROM deliveries WHERE deliveries.message_id = webhook_inbox.message_id AND deliveries.delivered_at IS NULL)"
        ).execute(&pool).await {
            Ok(result) if result.rows_affected() > 0 => {
                info!(deleted = result.rows_affected(), "Pruned webhook inbox records older than 30 days");
            }
            Ok(_) => {}
            Err(err) => warn!(error = %err, "Webhook inbox retention cleanup failed"),
        }
        tokio::time::sleep(Duration::from_secs(24 * 60 * 60)).await;
    }
}

async fn delivery_worker(state: AppState) {
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        // Keep all delivery slots occupied without waiting for a whole batch to finish.
        // This prevents a slow destination from holding later live-start events behind it.
        while tasks.len() < 10 {
            let available = (10 - tasks.len()) as i64;
            match claim_deliveries(&state.pool, available).await {
                Ok(items) if items.is_empty() => break,
                Ok(items) => {
                    for item in items {
                        let worker_state = state.clone();
                        tasks.spawn(async move { deliver_one(&worker_state, item).await });
                    }
                }
                Err(err) => {
                    error!(error = %err, "Delivery queue query failed");
                    break;
                }
            }
        }

        if tasks.is_empty() {
            tokio::select! {
                _ = state.delivery_notify.notified() => {},
                _ = tokio::time::sleep(Duration::from_secs(1)) => {},
            }
        } else {
            tokio::select! {
                result = tasks.join_next() => {
                    if let Some(Err(err)) = result {
                        error!(error = %err, "Delivery task failed unexpectedly");
                    }
                }
                _ = state.delivery_notify.notified() => {},
            }
        }
    }
}

async fn deliver_one(state: &AppState, item: Delivery) {
    let request_started = Instant::now();
    let queue_ms = Utc::now()
        .signed_duration_since(item.created_at)
        .num_milliseconds()
        .max(0);
    let request = state
        .client
        .post(&item.target_url)
        .json(&item.payload)
        .header("X-VoxyKick-Event", "live.started")
        .header("X-VoxyKick-Event-Id", &item.message_id);
    let request = if let Some(token) = state.target_token.as_deref() {
        request.bearer_auth(token)
    } else {
        request
    };
    match request.send().await {
        Ok(response) if response.status().is_success() => {
            if let Err(err) =
                sqlx::query("UPDATE deliveries SET delivered_at=NOW(), last_error=NULL WHERE id=$1")
                    .bind(item.id)
                    .execute(&state.pool)
                    .await
            {
                error!(delivery_id=item.id, error=%err, "Could not mark delivery complete");
            } else {
                info!(
                    delivery_id = item.id,
                    event_id = %item.message_id,
                    queue_ms,
                    request_ms = request_started.elapsed().as_millis() as u64,
                    "Delivered live-start notification"
                );
            }
        }
        Ok(response) => {
            let reason = format!("destination returned {}", response.status());
            warn!(delivery_id=item.id, event_id=%item.message_id, queue_ms, request_ms=request_started.elapsed().as_millis() as u64, %reason, "Live-start delivery failed; retry scheduled");
            retry_delivery(&state.pool, item.id, item.attempts, reason).await;
        }
        Err(err) => {
            warn!(delivery_id=item.id, event_id=%item.message_id, queue_ms, request_ms=request_started.elapsed().as_millis() as u64, error=%err, "Live-start delivery failed; retry scheduled");
            retry_delivery(&state.pool, item.id, item.attempts, err.to_string()).await;
        }
    }
}

struct Delivery {
    id: i64,
    message_id: String,
    target_url: String,
    payload: Value,
    attempts: i32,
    created_at: DateTime<Utc>,
}

async fn claim_deliveries(pool: &PgPool, limit: i64) -> Result<Vec<Delivery>, sqlx::Error> {
    let rows = sqlx::query_as::<_, (i64, String, String, Value, i32, DateTime<Utc>)>(
        "WITH selected AS (SELECT id FROM deliveries WHERE delivered_at IS NULL AND next_attempt_at <= NOW() ORDER BY next_attempt_at, created_at LIMIT $1 FOR UPDATE SKIP LOCKED) UPDATE deliveries d SET attempts=d.attempts+1 FROM selected s WHERE d.id=s.id RETURNING d.id,d.message_id,d.target_url,d.payload,d.attempts,d.created_at"
    ).bind(limit).fetch_all(pool).await?;
    Ok(rows
        .into_iter()
        .map(
            |(id, message_id, target_url, payload, attempts, created_at)| Delivery {
                id,
                message_id,
                target_url,
                payload,
                attempts,
                created_at,
            },
        )
        .collect())
}

async fn retry_delivery(pool: &PgPool, id: i64, attempts: i32, reason: String) {
    let exponent = attempts.clamp(1, 12) as u32;
    let delay = 2_i64.pow(exponent).min(3600);
    if let Err(err) = sqlx::query(
        "UPDATE deliveries SET last_error=$2, next_attempt_at=NOW() + (INTERVAL '1 second' * ($3::DOUBLE PRECISION * (0.8 + random() * 0.4))) WHERE id=$1"
    ).bind(id).bind(reason).bind(delay).execute(pool).await {
        error!(delivery_id=id, error=%err, "Could not schedule delivery retry");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kick_rsa_signature_accepts_original_payload_and_rejects_tampering() {
        use rsa::{pkcs1v15::SigningKey, pkcs8::DecodePrivateKey, RsaPrivateKey};
        use signature::{SignatureEncoding, Signer};

        let private =
            RsaPrivateKey::from_pkcs8_pem(include_str!("../tests/fixtures/test-private.pem"))
                .unwrap();
        let public = RsaPublicKey::from(&private);
        let message_id = "01JTESTMESSAGEID000000000000";
        let timestamp = "2026-12-11T12:00:00Z";
        let body = br#"{"is_live":true}"#;
        let mut signed = Vec::new();
        signed.extend_from_slice(message_id.as_bytes());
        signed.push(b'.');
        signed.extend_from_slice(timestamp.as_bytes());
        signed.push(b'.');
        signed.extend_from_slice(body);
        let signature = SigningKey::<Sha256>::new(private).sign(&signed);
        let encoded = STANDARD.encode(signature.to_bytes());

        assert!(verify_signature_with_key(&public, message_id, timestamp, body, &encoded).is_ok());
        assert!(verify_signature_with_key(
            &public,
            message_id,
            timestamp,
            br#"{"is_live":false}"#,
            &encoded
        )
        .is_err());
    }

    #[tokio::test]
    async fn batched_live_state_upsert_round_trips_postgres_arrays() {
        let (Ok(host), Ok(password), Ok(user), Ok(database)) = (
            env::var("POSTGRES_HOST"),
            env::var("POSTGRES_PASSWORD"),
            env::var("POSTGRES_USER"),
            env::var("POSTGRES_DB"),
        ) else {
            return;
        };
        let port = env::var("POSTGRES_PORT")
            .unwrap_or_else(|_| "5432".into())
            .parse()
            .unwrap();
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect_with(
                sqlx::postgres::PgConnectOptions::new()
                    .host(&host)
                    .port(port)
                    .username(&user)
                    .password(&password)
                    .database(&database),
            )
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();

        let ids = vec![9876543210123_i64, 9876543210124_i64];
        let live = vec![true, false];
        let stream_ids = vec![Some("test-stream-id".to_owned()), None];
        let started_at = vec![Some("2026-12-11T12:00:00Z".to_owned()), None];
        sqlx::query(
            "INSERT INTO live_state (broadcaster_user_id, is_live, live_stream_id, started_at) SELECT * FROM UNNEST($1::BIGINT[], $2::BOOLEAN[], $3::TEXT[], $4::TEXT[]) ON CONFLICT (broadcaster_user_id) DO UPDATE SET is_live=EXCLUDED.is_live, live_stream_id=EXCLUDED.live_stream_id, started_at=EXCLUDED.started_at, updated_at=NOW()"
        ).bind(&ids).bind(&live).bind(&stream_ids).bind(&started_at)
            .execute(&pool).await.unwrap();

        let rows = sqlx::query_as::<_, (i64, bool, Option<String>, Option<String>)>(
            "SELECT broadcaster_user_id, is_live, live_stream_id, started_at FROM live_state WHERE broadcaster_user_id = ANY($1)"
        ).bind(&ids).fetch_all(&pool).await.unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().any(|(id, is_live, stream_id, start)| {
            *id == ids[0]
                && *is_live
                && stream_id.as_deref() == Some("test-stream-id")
                && start.as_deref() == Some("2026-12-11T12:00:00Z")
        }));
        assert!(rows.iter().any(|(id, is_live, stream_id, start)| {
            *id == ids[1] && !*is_live && stream_id.is_none() && start.is_none()
        }));
        sqlx::query("DELETE FROM live_state WHERE broadcaster_user_id = ANY($1)")
            .bind(&ids)
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;
    }

    #[tokio::test]
    async fn signed_kick_webhook_is_durable_and_deduplicates_api_fallback() {
        use axum::http::HeaderValue;
        use rsa::{pkcs1v15::SigningKey, pkcs8::DecodePrivateKey, RsaPrivateKey};
        use signature::{SignatureEncoding, Signer};

        let (Ok(host), Ok(password), Ok(user), Ok(database)) = (
            env::var("POSTGRES_HOST"),
            env::var("POSTGRES_PASSWORD"),
            env::var("POSTGRES_USER"),
            env::var("POSTGRES_DB"),
        ) else {
            return;
        };
        let port = env::var("POSTGRES_PORT")
            .unwrap_or_else(|_| "5432".into())
            .parse()
            .unwrap();
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .connect_with(
                sqlx::postgres::PgConnectOptions::new()
                    .host(&host)
                    .port(port)
                    .username(&user)
                    .password(&password)
                    .database(&database),
            )
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();

        let broadcaster_id = 9876543210456_i64;
        let message_id = format!("test-webhook-{}", Utc::now().timestamp_nanos_opt().unwrap());
        let started_at = Utc::now().to_rfc3339_opts(SecondsFormat::Nanos, true);
        let timestamp = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
        let payload = json!({
            "broadcaster": {
                "user_id": broadcaster_id,
                "username": "voxykick-test",
                "channel_slug": "voxykick-test",
                "is_verified": false,
                "is_anonymous": false
            },
            "is_live": true,
            "title": "VoxyKick integration test",
            "started_at": started_at,
            "ended_at": null
        });
        let body = serde_json::to_vec(&payload).unwrap();

        let private =
            RsaPrivateKey::from_pkcs8_pem(include_str!("../tests/fixtures/test-private.pem"))
                .unwrap();
        let public = RsaPublicKey::from(&private);
        let mut signed = Vec::new();
        signed.extend_from_slice(message_id.as_bytes());
        signed.push(b'.');
        signed.extend_from_slice(timestamp.as_bytes());
        signed.push(b'.');
        signed.extend_from_slice(&body);
        let signature = SigningKey::<Sha256>::new(private).sign(&signed);
        let encoded_signature = STANDARD.encode(signature.to_bytes());

        let mut headers = HeaderMap::new();
        headers.insert(
            "Kick-Event-Type",
            HeaderValue::from_static("livestream.status.updated"),
        );
        headers.insert(
            "Kick-Event-Message-Id",
            HeaderValue::from_str(&message_id).unwrap(),
        );
        headers.insert(
            "Kick-Event-Message-Timestamp",
            HeaderValue::from_str(&timestamp).unwrap(),
        );
        headers.insert(
            "Kick-Event-Signature",
            HeaderValue::from_str(&encoded_signature).unwrap(),
        );
        headers.insert(
            "Kick-Event-Subscription-Id",
            HeaderValue::from_static("test-subscription"),
        );

        let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_address = target_listener.local_addr().unwrap();
        let target_server = tokio::spawn(async move {
            axum::serve(
                target_listener,
                Router::new()
                    .route(
                        "/event",
                        axum::routing::post(|| async { StatusCode::NO_CONTENT }),
                    )
                    .route(
                        "/fail",
                        axum::routing::post(|| async { StatusCode::SERVICE_UNAVAILABLE }),
                    ),
            )
            .await
            .unwrap();
        });

        let state = AppState {
            pool: pool.clone(),
            client: reqwest::Client::new(),
            target_url: format!("http://{target_address}/event"),
            target_token: None,
            kick_client_id: "test-client".into(),
            kick_client_secret: "test-secret".into(),
            api_token: "test-api-token-012345678901234567890123456789".into(),
            broadcaster_ids: Arc::new(std::sync::RwLock::new(
                [broadcaster_id].into_iter().collect(),
            )),
            public_url: "https://example.invalid".into(),
            token_cache: Arc::new(Mutex::new(None)),
            public_key: Arc::new(RwLock::new(Some((public, Instant::now())))),
            public_key_refresh: Arc::new(Mutex::new(())),
            public_key_forced_refresh_at: Arc::new(Mutex::new(None)),
            delivery_notify: Arc::new(Notify::new()),
            subscription_notify: Arc::new(Notify::new()),
            polling_notify: Arc::new(Notify::new()),
        };

        sqlx::query(
            "INSERT INTO kick_subscriptions (broadcaster_user_id, subscription_id, last_seen_at) VALUES ($1,'test-subscription',NULL) ON CONFLICT (broadcaster_user_id) DO UPDATE SET subscription_id=EXCLUDED.subscription_id, last_seen_at=NULL"
        ).bind(broadcaster_id).execute(&pool).await.unwrap();

        let first = kick_webhook(
            State(state.clone()),
            headers.clone(),
            Bytes::from(body.clone()),
        )
        .await;
        assert_eq!(first.status(), StatusCode::OK);

        let subscription_observed: bool = sqlx::query_scalar(
            "SELECT last_webhook_at IS NOT NULL FROM kick_subscriptions WHERE broadcaster_user_id=$1"
        ).bind(broadcaster_id).fetch_one(&pool).await.unwrap();
        assert!(subscription_observed);

        let event_id = canonical_live_event_id(broadcaster_id, Some(&started_at), &message_id);
        let delivery_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM deliveries WHERE message_id=$1")
                .bind(&event_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(delivery_count, 1);

        let mut claimed = claim_deliveries(&pool, 10).await.unwrap();
        assert_eq!(claimed.len(), 1);
        let delivery = claimed.remove(0);
        assert_eq!(delivery.message_id, event_id);
        deliver_one(&state, delivery).await;
        let delivered: bool = sqlx::query_scalar(
            "SELECT delivered_at IS NOT NULL FROM deliveries WHERE message_id=$1",
        )
        .bind(&event_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(delivered);

        let retry_id = format!("test-retry-{}", Utc::now().timestamp_nanos_opt().unwrap());
        let retry_payload = json!({"provider":"kick","event":"live.started","event_id":retry_id});
        let retry_url = format!("http://{target_address}/fail");
        sqlx::query(
            "INSERT INTO webhook_inbox (message_id,event_type,payload) VALUES ($1,'live.started',$2)"
        ).bind(&retry_id).bind(&retry_payload).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO deliveries (message_id,target_url,payload) VALUES ($1,$2,$3)")
            .bind(&retry_id)
            .bind(&retry_url)
            .bind(&retry_payload)
            .execute(&pool)
            .await
            .unwrap();

        let mut retry_queue = claim_deliveries(&pool, 10).await.unwrap();
        assert_eq!(retry_queue.len(), 1);
        let retry_delivery = retry_queue.remove(0);
        assert_eq!(retry_delivery.message_id, retry_id);
        deliver_one(&state, retry_delivery).await;

        let retry_scheduled: bool = sqlx::query_scalar(
            "SELECT delivered_at IS NULL AND last_error IS NOT NULL AND next_attempt_at > NOW() FROM deliveries WHERE message_id=$1"
        ).bind(&retry_id).fetch_one(&pool).await.unwrap();
        assert!(retry_scheduled);
        target_server.abort();

        let duplicate = kick_webhook(State(state.clone()), headers, Bytes::from(body)).await;
        assert_eq!(duplicate.status(), StatusCode::OK);

        let polled_payload = json!({
            "provider": "kick",
            "event": "live.started",
            "event_id": event_id
        });
        enqueue_polled_event(
            &state,
            &event_id,
            broadcaster_id,
            "test-stream-id",
            &started_at,
            &polled_payload,
        )
        .await
        .unwrap();

        let final_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM deliveries WHERE message_id=$1")
                .bind(&event_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(final_count, 1);

        let live_state: bool =
            sqlx::query_scalar("SELECT is_live FROM live_state WHERE broadcaster_user_id=$1")
                .bind(broadcaster_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(live_state);

        sqlx::query("DELETE FROM webhook_inbox WHERE message_id = ANY($1)")
            .bind(vec![message_id, event_id, retry_id])
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM live_state WHERE broadcaster_user_id=$1")
            .bind(broadcaster_id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM kick_subscriptions WHERE broadcaster_user_id=$1")
            .bind(broadcaster_id)
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;
    }

    #[test]
    fn forced_key_refresh_cooldown_is_independent_of_key_cache_age() {
        let now = Instant::now();
        assert!(!forced_key_refresh_cooldown_active(None, now));
        assert!(forced_key_refresh_cooldown_active(
            Some(now - Duration::from_secs(10)),
            now
        ));
        assert!(!forced_key_refresh_cooldown_active(
            Some(now - FORCED_KEY_REFRESH_COOLDOWN),
            now
        ));
    }

    #[test]
    fn timestamp_rejects_invalid_values() {
        assert!(!timestamp_is_fresh("not-a-timestamp"));
    }

    #[test]
    fn live_start_payload_requires_true() {
        let live: LiveStatus = serde_json::from_value(json!({
            "broadcaster":{"user_id":42,"username":"streamer","channel_slug":"streamer"},
            "is_live":true,
            "started_at":"2026-12-11T11:00:00Z"
        }))
        .unwrap();
        assert!(live.is_live);
    }

    #[test]
    fn kick_started_at_must_be_rfc3339() {
        assert!(DateTime::parse_from_rfc3339("2026-12-11T11:00:00Z").is_ok());
        assert!(DateTime::parse_from_rfc3339("not-a-time").is_err());
    }

    #[test]
    fn first_poll_only_emits_recent_stream_starts() {
        let now = Utc::now();
        let recent = (now - chrono::Duration::seconds(30)).to_rfc3339();
        let old = (now - chrono::Duration::minutes(10)).to_rfc3339();
        assert!(stream_start_is_recent(&recent, now));
        assert!(!stream_start_is_recent(&old, now));
    }

    #[test]
    fn canonical_event_id_normalizes_equivalent_timestamps() {
        let first = canonical_live_event_id(42, Some("2026-12-11T12:00:00+01:00"), "fallback-a");
        let second = canonical_live_event_id(42, Some("2026-12-11T11:00:00Z"), "fallback-b");
        assert_eq!(first, second);
    }
}
