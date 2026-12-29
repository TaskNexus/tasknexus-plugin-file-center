use std::sync::Arc;

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{FileCenterState, auth::verify_internal_token, error_response};

pub const AUDIT_LOGS_PROVIDER_KEY: &str = "audit_logs";
const DEFAULT_RETENTION_DAYS: i64 = 90;
const MIN_RETENTION_DAYS: i64 = 7;
const MAX_RETENTION_DAYS: i64 = 3650;
const DEFAULT_BATCH_SIZE: usize = 500;
const DEFAULT_MAX_ITEMS: i64 = 10_000;

pub fn cleanup_provider_descriptors() -> Value {
    json!([
        {
            "key": AUDIT_LOGS_PROVIDER_KEY,
            "name_zh": "文件中心操作审计日志",
            "name_en": "File Center Audit Logs",
            "description_zh": "清理超过保留天数的文件上传、编辑、移动与删除审计记录。",
            "description_en": "Delete file center operation audit logs past retention.",
            "default_enabled": true,
            "default_retention_days": DEFAULT_RETENTION_DAYS,
            "min_retention_days": MIN_RETENTION_DAYS,
            "max_retention_days": MAX_RETENTION_DAYS,
            "supports_keep_min": false,
            "default_keep_min": 0,
            "min_keep_min": 0,
            "max_keep_min": 10000,
            "keep_min_label_zh": "",
            "keep_min_label_en": "",
            "guard_note_zh": "仅清理历史操作审计日志，不会删除文件服务器中的实际文件。",
            "guard_note_en": "Only deletes historical audit records; remote files remain untouched."
        }
    ])
}

#[derive(Deserialize)]
pub struct CleanupPreviewPayload {
    #[serde(default)]
    pub provider_key: Option<String>,
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub retention_days: Option<i64>,
    #[serde(default)]
    pub keep_min: Option<i64>,
    #[serde(default)]
    pub max_items: Option<i64>,
}

#[derive(Deserialize)]
pub struct CleanupRunPayload {
    #[serde(default)]
    pub provider_key: Option<String>,
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub retention_days: Option<i64>,
    #[serde(default)]
    pub keep_min: Option<i64>,
    #[serde(default)]
    pub batch_size: Option<usize>,
    #[serde(default)]
    pub max_items: Option<i64>,
}

fn resolve_provider_key(
    provider_key: Option<&str>,
    key: Option<&str>,
) -> Result<&'static str, (StatusCode, String)> {
    let selected = provider_key
        .or(key)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(AUDIT_LOGS_PROVIDER_KEY);
    if selected != AUDIT_LOGS_PROVIDER_KEY {
        return Err((
            StatusCode::NOT_FOUND,
            format!("未知的数据清理项：{selected}。"),
        ));
    }
    Ok(AUDIT_LOGS_PROVIDER_KEY)
}

fn resolve_retention_days(raw: Option<i64>) -> Result<i64, (StatusCode, String)> {
    let days = raw.unwrap_or(DEFAULT_RETENTION_DAYS);
    if !(1..=MAX_RETENTION_DAYS).contains(&days) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("保留天数必须在 1 到 {MAX_RETENTION_DAYS} 之间。"),
        ));
    }
    Ok(days)
}

fn resolve_max_items(raw: Option<i64>) -> Result<i64, (StatusCode, String)> {
    let max_items = raw.unwrap_or(DEFAULT_MAX_ITEMS);
    if max_items < 1 {
        return Err((
            StatusCode::BAD_REQUEST,
            "单次最大清理数量必须为正整数。".to_string(),
        ));
    }
    Ok(max_items)
}

pub async fn internal_cleanup_providers(
    State(state): State<Arc<FileCenterState>>,
    headers: HeaderMap,
) -> Response {
    if let Err((status, message)) = verify_internal_token(&headers, &state.internal_token) {
        return error_response(status, message);
    }
    Json(json!({
        "plugin_id": "file_center",
        "providers": cleanup_provider_descriptors()
    }))
    .into_response()
}

pub async fn internal_cleanup_preview(
    State(state): State<Arc<FileCenterState>>,
    headers: HeaderMap,
    Json(payload): Json<CleanupPreviewPayload>,
) -> Response {
    if let Err((status, message)) = verify_internal_token(&headers, &state.internal_token) {
        return error_response(status, message);
    }
    let provider_key = match resolve_provider_key(
        payload.provider_key.as_deref(),
        payload.key.as_deref(),
    ) {
        Ok(key) => key,
        Err((status, message)) => return error_response(status, message),
    };
    let retention_days = match resolve_retention_days(payload.retention_days) {
        Ok(days) => days,
        Err((status, message)) => return error_response(status, message),
    };
    let max_items = match resolve_max_items(payload.max_items) {
        Ok(limit) => limit,
        Err((status, message)) => return error_response(status, message),
    };
    let _keep_min = payload.keep_min.unwrap_or(0);
    let cutoff = Utc::now() - Duration::days(retention_days);
    let candidate_ids: Vec<i64> = match sqlx::query_scalar(
        "SELECT id::bigint
         FROM public.file_center_fileauditlog
         WHERE created_at < $1
         ORDER BY created_at ASC, id ASC
         LIMIT $2",
    )
    .bind(cutoff)
    .bind(max_items)
    .fetch_all(&state.pool)
    .await
    {
        Ok(ids) => ids,
        Err(error) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("预估文件中心审计日志清理范围失败：{error}"),
            );
        }
    };
    let deleted_count = candidate_ids.len() as i64;
    Json(json!({
        "plugin_id": "file_center",
        "provider_key": provider_key,
        "retention_days": retention_days,
        "cutoff": cutoff,
        "deleted_count": deleted_count,
        "freed_bytes": 0,
        "skipped_count": 0,
        "detail": {}
    }))
    .into_response()
}

pub async fn internal_cleanup_run(
    State(state): State<Arc<FileCenterState>>,
    headers: HeaderMap,
    Json(payload): Json<CleanupRunPayload>,
) -> Response {
    if let Err((status, message)) = verify_internal_token(&headers, &state.internal_token) {
        return error_response(status, message);
    }
    let provider_key = match resolve_provider_key(
        payload.provider_key.as_deref(),
        payload.key.as_deref(),
    ) {
        Ok(key) => key,
        Err((status, message)) => return error_response(status, message),
    };
    let retention_days = match resolve_retention_days(payload.retention_days) {
        Ok(days) => days,
        Err((status, message)) => return error_response(status, message),
    };
    let max_items = match resolve_max_items(payload.max_items) {
        Ok(limit) => limit,
        Err((status, message)) => return error_response(status, message),
    };
    let batch_size = payload.batch_size.unwrap_or(DEFAULT_BATCH_SIZE).max(1);
    let _keep_min = payload.keep_min.unwrap_or(0);
    let cutoff = Utc::now() - Duration::days(retention_days);
    let candidate_ids: Vec<i64> = match sqlx::query_scalar(
        "SELECT id::bigint
         FROM public.file_center_fileauditlog
         WHERE created_at < $1
         ORDER BY created_at ASC, id ASC
         LIMIT $2",
    )
    .bind(cutoff)
    .bind(max_items)
    .fetch_all(&state.pool)
    .await
    {
        Ok(ids) => ids,
        Err(error) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("查询待清理文件中心审计日志失败：{error}"),
            );
        }
    };
    let mut deleted_count: i64 = 0;
    for chunk in candidate_ids.chunks(batch_size) {
        let mut transaction = match state.pool.begin().await {
            Ok(active) => active,
            Err(error) => {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("开启审计日志清理事务失败：{error}"),
                );
            }
        };
        let result = sqlx::query(
            "DELETE FROM public.file_center_fileauditlog WHERE id = ANY($1)",
        )
        .bind(chunk)
        .execute(&mut *transaction)
        .await;
        match result {
            Ok(outcome) => {
                if let Err(error) = transaction.commit().await {
                    return error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("提交审计日志清理事务失败：{error}"),
                    );
                }
                deleted_count += outcome.rows_affected() as i64;
            }
            Err(error) => {
                let _ = transaction.rollback().await;
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("删除过期审计日志失败：{error}"),
                );
            }
        }
    }
    Json(json!({
        "plugin_id": "file_center",
        "provider_key": provider_key,
        "retention_days": retention_days,
        "cutoff": cutoff,
        "deleted_count": deleted_count,
        "freed_bytes": 0,
        "skipped_count": 0,
        "detail": {}
    }))
    .into_response()
}
