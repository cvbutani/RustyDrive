use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;

use crate::db;
use crate::state::AppState;

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct HealthResponse {
    status: String,
    db: String,
    version: String,
}

pub fn routes() -> Router<AppState> {
    Router::new().route("/", get(health_check))
}

#[utoipa::path(
    get,
    path = "/api/health",
    tag = "system",
    responses((
        status = 200,
        body = HealthResponse,
        description = "Server status, database connectivity and server version"
    ))
)]
pub(crate) async fn health_check(State(state): State<AppState>) -> Json<HealthResponse> {
    let db_ok = db::interact(&state.db, |conn| {
        conn.execute_batch("SELECT 1")?;
        Ok(())
    })
    .await
    .is_ok();

    let version = env!("CARGO_PKG_VERSION").to_string();
    if db_ok {
        Json(HealthResponse {
            status: "ok".into(),
            db: "connected".into(),
            version,
        })
    } else {
        tracing::error!("Health check: database unreachable");
        Json(HealthResponse {
            status: "degraded".into(),
            db: "unreachable".into(),
            version,
        })
    }
}
