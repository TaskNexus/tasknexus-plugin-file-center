pub mod auth;
pub mod cleanup;
pub mod drivers;
pub mod path;
pub mod storage_service;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Multipart, Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use tower::Layer;
use tower_http::cors::CorsLayer;
use tower_http::normalize_path::{NormalizePath, NormalizePathLayer};

pub use auth::{
    ActionRule, CallerContext, PERMISSION_DELETE, PERMISSION_MANAGE, PERMISSION_VIEW,
    PERMISSION_WRITE, PluginAccessPolicy, authenticate_and_authorize, decode_http_header_value,
    evaluate_platform_permission, extract_caller_user_id, extract_caller_username,
    extract_optional_caller_user_id, verify_internal_token,
};
pub use drivers::{FileEntryItem, FileStatInfo};
pub use path::{
    DEFAULT_ENTRIES_PAGE_SIZE, MAX_ENTRIES_PAGE_SIZE, MAX_TEXT_EDIT_BYTES, build_browser_link,
    build_dufs_url, build_public_url, guess_content_type, join_relative_path,
    normalize_relative_path, parse_positive_int, parse_positive_int_from_json,
    percent_encode_segment,
};

pub const DEFAULT_MAX_TEXT_PREVIEW_BYTES: usize = 64 * 1024;
const MASKED_SECRET_SENTINEL: &str = "__TASKNEXUS_SECRET_KEEP__";
const DEFAULT_DL_GEM_SLUG: &str = "dl-gem-io";

#[derive(Debug, Clone)]
pub struct FileSourceRow {
    pub id: i64,
    pub name: String,
    pub slug: String,
    pub driver: String,
    pub base_url: String,
    pub host: String,
    pub port: i32,
    pub username: String,
    pub encrypted_secret: String,
    pub root_path: String,
    pub public_url_prefix: String,
    pub allow_write: bool,
    pub allow_delete: bool,
    pub is_default: bool,
    pub enabled: bool,
    pub description: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl FileSourceRow {
    fn from_pg_row(row: &sqlx::postgres::PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            name: row.try_get("name")?,
            slug: row.try_get("slug")?,
            driver: row.try_get("driver")?,
            base_url: row.try_get("base_url")?,
            host: row.try_get("host")?,
            port: row.try_get("port")?,
            username: row.try_get("username")?,
            encrypted_secret: row.try_get("encrypted_secret")?,
            root_path: row.try_get("root_path")?,
            public_url_prefix: row.try_get("public_url_prefix")?,
            allow_write: row.try_get("allow_write")?,
            allow_delete: row.try_get("allow_delete")?,
            is_default: row.try_get("is_default")?,
            enabled: row.try_get("enabled")?,
            description: row.try_get("description")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        })
    }

    pub fn to_api_json(&self) -> Value {
        json!({
            "id": self.id,
            "name": self.name,
            "slug": self.slug,
            "driver": self.driver,
            "base_url": self.base_url,
            "host": self.host,
            "port": self.port,
            "username": self.username,
            "has_secret": !self.encrypted_secret.is_empty(),
            "root_path": self.root_path,
            "public_url_prefix": self.public_url_prefix,
            "allow_write": self.allow_write,
            "allow_delete": self.allow_delete,
            "is_default": self.is_default,
            "enabled": self.enabled,
            "description": self.description,
            "created_at": self.created_at,
            "updated_at": self.updated_at
        })
    }

    pub fn effective_public_prefix(&self) -> String {
        let prefix = self.public_url_prefix.trim().trim_end_matches('/');
        if !prefix.is_empty() {
            return prefix.to_string();
        }
        if self.driver == "dufs" {
            return build_dufs_url(&self.base_url, &self.root_path, "", false)
                .unwrap_or_default()
                .trim_end_matches('/')
                .to_string();
        }
        String::new()
    }
}

pub struct FileCenterState {
    pub pool: PgPool,
    pub host_url: String,
    pub internal_token: String,
    pub data_dir: PathBuf,
    pub http_client: reqwest::Client,
    pub stream_http_client: reqwest::Client,
}

pub struct AuditRecord<'a> {
    pub source: Option<&'a FileSourceRow>,
    pub operator_id: Option<i64>,
    pub action: &'a str,
    pub path: &'a str,
    pub target_path: &'a str,
    pub size_bytes: i64,
    pub succeeded: bool,
    pub error_message: &'a str,
}

impl FileCenterState {
    pub fn new(pool: PgPool, host_url: String, internal_token: String, data_dir: PathBuf) -> Self {
        let http_client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        let stream_http_client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .read_timeout(Duration::from_secs(600))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            pool,
            host_url: host_url.trim_end_matches('/').to_string(),
            internal_token,
            data_dir,
            http_client,
            stream_http_client,
        }
    }

    pub async fn encrypt_secret(&self, plaintext: &str) -> Result<String, (StatusCode, String)> {
        if plaintext.is_empty() {
            return Ok(String::new());
        }
        if self.host_url.is_empty() {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                "未配置宿主服务地址 TASKNEXUS_HOST_URL，无法加密凭据".to_string(),
            ));
        }
        let endpoint = format!("{}/_internal/host/crypto/encrypt", self.host_url);
        let mut request = self
            .http_client
            .post(&endpoint)
            .json(&json!({ "plaintext": plaintext }));
        if !self.internal_token.trim().is_empty() {
            request = request.header("x-tasknexus-plugin-token", self.internal_token.trim());
        }
        let response = request.send().await.map_err(|error| {
            (
                StatusCode::BAD_GATEWAY,
                format!("调用宿主加密接口失败：{error}"),
            )
        })?;
        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err((
                StatusCode::BAD_GATEWAY,
                format!("宿主加密接口返回异常（HTTP {status}）：{body}"),
            ));
        }
        let body: Value = response.json().await.map_err(|error| {
            (
                StatusCode::BAD_GATEWAY,
                format!("解析宿主加密响应失败：{error}"),
            )
        })?;
        body.get("ciphertext")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| {
                (
                    StatusCode::BAD_GATEWAY,
                    "宿主加密接口响应缺少 ciphertext 字段".to_string(),
                )
            })
    }

    pub async fn decrypt_secret(&self, ciphertext: &str) -> Result<String, (StatusCode, String)> {
        if ciphertext.is_empty() {
            return Ok(String::new());
        }
        if self.host_url.is_empty() {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                "未配置宿主服务地址 TASKNEXUS_HOST_URL，无法解密凭据".to_string(),
            ));
        }
        let endpoint = format!("{}/_internal/host/crypto/decrypt", self.host_url);
        let mut request = self
            .http_client
            .post(&endpoint)
            .json(&json!({ "ciphertext": ciphertext }));
        if !self.internal_token.trim().is_empty() {
            request = request.header("x-tasknexus-plugin-token", self.internal_token.trim());
        }
        let response = request.send().await.map_err(|error| {
            (
                StatusCode::BAD_GATEWAY,
                format!("调用宿主解密接口失败：{error}"),
            )
        })?;
        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err((
                StatusCode::BAD_GATEWAY,
                format!("宿主解密接口返回异常（HTTP {status}）：{body}"),
            ));
        }
        let body: Value = response.json().await.map_err(|error| {
            (
                StatusCode::BAD_GATEWAY,
                format!("解析宿主解密响应失败：{error}"),
            )
        })?;
        body.get("plaintext")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| {
                (
                    StatusCode::BAD_GATEWAY,
                    "宿主解密接口响应缺少 plaintext 字段".to_string(),
                )
            })
    }

    pub async fn record_audit(&self, record: AuditRecord<'_>) {
        let source_id = record.source.map(|item| item.id);
        let source_slug = record.source.map(|item| item.slug.as_str()).unwrap_or("");
        let truncated_path: String = record.path.chars().take(1024).collect();
        let truncated_target: String = record.target_path.chars().take(1024).collect();
        let truncated_error: String = record.error_message.chars().take(2000).collect();
        let _ = sqlx::query(
            "INSERT INTO public.file_center_fileauditlog
             (source_id, source_slug, operator_id, action, path, target_path,
              size_bytes, succeeded, error_message, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NOW())",
        )
        .bind(source_id)
        .bind(source_slug)
        .bind(record.operator_id)
        .bind(record.action)
        .bind(&truncated_path)
        .bind(&truncated_target)
        .bind(record.size_bytes.max(0))
        .bind(record.succeeded)
        .bind(&truncated_error)
        .execute(&self.pool)
        .await;
    }
}

pub fn error_response(status: StatusCode, message: impl Into<String>) -> Response {
    let text = message.into();
    (status, Json(json!({ "detail": text, "error": text }))).into_response()
}

fn format_user_display_name(first_name: &str, username: &str, empty_label: &str) -> String {
    let trimmed_first = first_name.trim();
    if !trimmed_first.is_empty() {
        return trimmed_first.to_string();
    }
    let trimmed_username = username.trim();
    if !trimmed_username.is_empty() {
        return trimmed_username.to_string();
    }
    empty_label.to_string()
}

pub fn format_user_avatar_url(user_id: Option<i64>, avatar_file: &str) -> String {
    let Some(id) = user_id else {
        return String::new();
    };
    let trimmed = avatar_file.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let stem = std::path::Path::new(trimmed)
        .file_stem()
        .and_then(|value| value.to_str())
        .unwrap_or("");
    let version = stem.rsplit('_').next().unwrap_or("");
    if version.is_empty() {
        format!("/api/auth/users/{id}/avatar/")
    } else {
        format!("/api/auth/users/{id}/avatar/?v={version}")
    }
}

pub fn paginate_entries(
    entries: Vec<FileEntryItem>,
    page: usize,
    page_size: usize,
) -> (Vec<FileEntryItem>, Value) {
    let clamped_size = page_size.clamp(1, MAX_ENTRIES_PAGE_SIZE);
    let total = entries.len();
    let total_pages = std::cmp::max(1, total.div_ceil(clamped_size));
    let current_page = std::cmp::min(std::cmp::max(1, page), total_pages);
    let start = (current_page - 1) * clamped_size;
    let slice = entries
        .into_iter()
        .skip(start)
        .take(clamped_size)
        .collect::<Vec<_>>();
    let pagination = json!({
        "page": current_page,
        "page_size": clamped_size,
        "total": total,
        "total_pages": total_pages,
        "has_next": current_page < total_pages,
        "has_previous": current_page > 1
    });
    (slice, pagination)
}

fn validate_source_fields(
    driver: &str,
    base_url: &str,
    host: &str,
    port: i32,
    root_path: &str,
) -> Result<(), String> {
    match driver {
        "dufs" => {
            let trimmed = base_url.trim();
            if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
                return Err("dufs 文件源必须填写 http:// 或 https:// 开头的服务地址。".to_string());
            }
        }
        "sftp" => {
            if host.trim().is_empty() {
                return Err("SFTP 文件源必须填写服务器主机地址。".to_string());
            }
            if !(1..=65535).contains(&port) {
                return Err("SFTP 端口号必须在 1 到 65535 之间。".to_string());
            }
            drivers::sftp::normalize_sftp_root(root_path)?;
        }
        "local" => {
            if root_path.trim().is_empty() {
                return Err("本地文件源必须填写根目录路径。".to_string());
            }
        }
        other => {
            return Err(format!("不支持的文件源驱动类型：{other}"));
        }
    }
    Ok(())
}

async fn fetch_source_by_id(
    pool: &PgPool,
    source_id: i64,
) -> Result<FileSourceRow, (StatusCode, String)> {
    let row = sqlx::query(
        "SELECT id::bigint AS id, name, slug, driver, base_url, host, port, username,
                encrypted_secret, root_path, public_url_prefix, allow_write, allow_delete,
                is_default, enabled, description, created_at, updated_at
         FROM public.file_center_filesource
         WHERE id = $1",
    )
    .bind(source_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, format!("查询文件源失败：{error}")))?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "文件源不存在。".to_string()))?;
    FileSourceRow::from_pg_row(&row).map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("解析文件源记录失败：{error}"),
        )
    })
}

async fn fetch_enabled_source_optional(
    pool: &PgPool,
    source_slug: Option<&str>,
) -> Result<Option<FileSourceRow>, (StatusCode, String)> {
    let cleaned = source_slug.unwrap_or("").trim();
    let row = if !cleaned.is_empty() {
        sqlx::query(
            "SELECT id::bigint AS id, name, slug, driver, base_url, host, port, username,
                    encrypted_secret, root_path, public_url_prefix, allow_write, allow_delete,
                    is_default, enabled, description, created_at, updated_at
             FROM public.file_center_filesource
             WHERE slug = $1 AND enabled = TRUE
             LIMIT 1",
        )
        .bind(cleaned)
        .fetch_optional(pool)
        .await
        .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, format!("查询文件源失败：{error}")))?
    } else {
        sqlx::query(
            "SELECT id::bigint AS id, name, slug, driver, base_url, host, port, username,
                    encrypted_secret, root_path, public_url_prefix, allow_write, allow_delete,
                    is_default, enabled, description, created_at, updated_at
             FROM public.file_center_filesource
             WHERE enabled = TRUE
             ORDER BY is_default DESC, id ASC
             LIMIT 1",
        )
        .fetch_optional(pool)
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("查询默认文件源失败：{error}"),
            )
        })?
    };
    match row {
        Some(record) => FileSourceRow::from_pg_row(&record)
            .map(Some)
            .map_err(|error| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("解析文件源记录失败：{error}"),
                )
            }),
        None => Ok(None),
    }
}

async fn fetch_source_by_slug_or_default(
    pool: &PgPool,
    source_slug: Option<&str>,
) -> Result<FileSourceRow, (StatusCode, String)> {
    let cleaned = source_slug.unwrap_or("").trim();
    let source = fetch_enabled_source_optional(pool, source_slug).await?;
    source.ok_or_else(|| {
        if cleaned.is_empty() {
            (
                StatusCode::NOT_FOUND,
                "尚未配置可用的文件中心文件源，请先在文件中心添加或初始化文件源。".to_string(),
            )
        } else {
            (StatusCode::NOT_FOUND, format!("文件源不存在或未启用：{cleaned}"))
        }
    })
}

async fn resolve_service_source(
    pool: &PgPool,
    payload: &Value,
) -> Result<FileSourceRow, (StatusCode, String)> {
    if let Some(source_id) = payload.get("source_id").and_then(Value::as_i64) {
        let source = fetch_source_by_id(pool, source_id).await?;
        if !source.enabled {
            return Err((StatusCode::FORBIDDEN, "该文件源已停用。".to_string()));
        }
        return Ok(source);
    }
    let slug = payload
        .get("source_slug")
        .or_else(|| payload.get("source"))
        .and_then(Value::as_str);
    fetch_source_by_slug_or_default(pool, slug).await
}

pub fn build_router(state: Arc<FileCenterState>) -> Router {
    Router::new()
        .route("/_internal/health", get(internal_health))
        .route("/_internal/manifest", get(internal_manifest))
        .route("/_internal/hooks/{hook_name}", post(internal_hook))
        .route(
            "/_internal/components/{component_code}/execute",
            post(internal_execute_component),
        )
        .route("/_internal/mcp/{tool_name}/call", post(internal_call_mcp))
        .route(
            "/_internal/services/{service_name}/call",
            post(internal_call_service),
        )
        .route(
            "/_internal/cleanup/providers",
            get(cleanup::internal_cleanup_providers),
        )
        .route(
            "/_internal/cleanup/preview",
            post(cleanup::internal_cleanup_preview),
        )
        .route(
            "/_internal/cleanup/run",
            post(cleanup::internal_cleanup_run),
        )
        .route(
            "/api/file-center/sources",
            get(list_sources).post(create_source),
        )
        .route(
            "/api/file-center/sources/seed-default",
            post(seed_default_source),
        )
        .route(
            "/api/file-center/sources/{source_id}",
            get(get_source)
                .put(update_source)
                .patch(update_source)
                .delete(delete_source),
        )
        .route("/api/file-center/sources/{source_id}/test", post(test_source))
        .route(
            "/api/file-center/sources/{source_id}/entries",
            get(list_entries).delete(delete_entry),
        )
        .route(
            "/api/file-center/sources/{source_id}/mkdir",
            post(create_directory_handler),
        )
        .route(
            "/api/file-center/sources/{source_id}/upload",
            post(upload_files),
        )
        .route(
            "/api/file-center/sources/{source_id}/download",
            get(download_file),
        )
        .route(
            "/api/file-center/sources/{source_id}/content",
            get(read_text_content).put(write_text_content),
        )
        .route("/api/file-center/sources/{source_id}/move", post(move_entry))
        .route("/api/file-center/audit-logs", get(list_audit_logs))
        .layer(DefaultBodyLimit::disable())
        .layer(CorsLayer::permissive())
        .with_state(state)
}

pub fn build_service(state: Arc<FileCenterState>) -> NormalizePath<Router> {
    NormalizePathLayer::trim_trailing_slash().layer(build_router(state))
}

async fn internal_health() -> Json<Value> {
    Json(json!({
        "ok": true,
        "plugin_id": "file_center",
        "version": env!("CARGO_PKG_VERSION")
    }))
}

async fn internal_manifest(
    State(state): State<Arc<FileCenterState>>,
    headers: HeaderMap,
) -> Response {
    if let Err((status, message)) = verify_internal_token(&headers, &state.internal_token) {
        return error_response(status, message);
    }
    let manifest: Value = serde_json::from_str(include_str!("../plugin.json"))
        .unwrap_or_else(|_| json!({ "id": "file_center" }));
    Json(manifest).into_response()
}

async fn internal_hook(
    State(state): State<Arc<FileCenterState>>,
    headers: HeaderMap,
) -> Response {
    if let Err((status, message)) = verify_internal_token(&headers, &state.internal_token) {
        return error_response(status, message);
    }
    Json(json!({ "ok": true })).into_response()
}

async fn list_sources(
    State(state): State<Arc<FileCenterState>>,
    headers: HeaderMap,
) -> Response {
    if let Err((status, message)) =
        authenticate_and_authorize(&state.pool, &headers, PERMISSION_VIEW).await
    {
        return error_response(status, message);
    }
    let rows = match sqlx::query(
        "SELECT id::bigint AS id, name, slug, driver, base_url, host, port, username,
                encrypted_secret, root_path, public_url_prefix, allow_write, allow_delete,
                is_default, enabled, description, created_at, updated_at
         FROM public.file_center_filesource
         ORDER BY is_default DESC, name ASC, id ASC",
    )
    .fetch_all(&state.pool)
    .await
    {
        Ok(items) => items,
        Err(error) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("查询文件源列表失败：{error}"),
            );
        }
    };
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        match FileSourceRow::from_pg_row(&row) {
            Ok(source) => items.push(source.to_api_json()),
            Err(error) => {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("解析文件源列表失败：{error}"),
                );
            }
        }
    }
    Json(Value::Array(items)).into_response()
}

async fn get_source(
    State(state): State<Arc<FileCenterState>>,
    headers: HeaderMap,
    Path(source_id): Path<i64>,
) -> Response {
    if let Err((status, message)) =
        authenticate_and_authorize(&state.pool, &headers, PERMISSION_VIEW).await
    {
        return error_response(status, message);
    }
    match fetch_source_by_id(&state.pool, source_id).await {
        Ok(source) => Json(source.to_api_json()).into_response(),
        Err((status, message)) => error_response(status, message),
    }
}

#[derive(Deserialize)]
struct CreateSourcePayload {
    name: String,
    #[serde(default)]
    slug: String,
    #[serde(default = "default_driver")]
    driver: String,
    #[serde(default)]
    base_url: String,
    #[serde(default)]
    host: String,
    #[serde(default = "default_sftp_port")]
    port: i32,
    #[serde(default)]
    username: String,
    #[serde(default)]
    secret: String,
    #[serde(default = "default_root_path")]
    root_path: String,
    #[serde(default)]
    public_url_prefix: String,
    #[serde(default = "default_true")]
    allow_write: bool,
    #[serde(default = "default_true")]
    allow_delete: bool,
    #[serde(default)]
    is_default: bool,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    description: String,
}

fn default_driver() -> String {
    "dufs".to_string()
}

fn default_sftp_port() -> i32 {
    22
}

fn default_root_path() -> String {
    "/".to_string()
}

fn default_true() -> bool {
    true
}

async fn create_source(
    State(state): State<Arc<FileCenterState>>,
    headers: HeaderMap,
    Json(payload): Json<CreateSourcePayload>,
) -> Response {
    if let Err((status, message)) =
        authenticate_and_authorize(&state.pool, &headers, PERMISSION_MANAGE).await
    {
        return error_response(status, message);
    }
    let name = payload.name.trim().to_string();
    if name.is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "文件源名称不能为空。");
    }
    if let Err(message) = validate_source_fields(
        payload.driver.trim(),
        &payload.base_url,
        &payload.host,
        payload.port,
        &payload.root_path,
    ) {
        return error_response(StatusCode::BAD_REQUEST, message);
    }
    let slug = if payload.slug.trim().is_empty() {
        format!("files-{}", uuid::Uuid::now_v7().simple())
    } else {
        payload.slug.trim().to_string()
    };
    let encrypted_secret = match state.encrypt_secret(&payload.secret).await {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    let existing_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM public.file_center_filesource")
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0);
    let is_default = payload.is_default || existing_count == 0;
    if is_default
        && let Err(error) = sqlx::query(
            "UPDATE public.file_center_filesource SET is_default = FALSE WHERE is_default = TRUE",
        )
        .execute(&state.pool)
        .await
    {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("重置默认文件源标记失败：{error}"),
        );
    }
    let row = match sqlx::query(
        "INSERT INTO public.file_center_filesource
         (name, slug, driver, base_url, host, port, username, encrypted_secret, root_path,
          public_url_prefix, allow_write, allow_delete, is_default, enabled, description,
          created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, NOW(), NOW())
         RETURNING id::bigint AS id, name, slug, driver, base_url, host, port, username,
                   encrypted_secret, root_path, public_url_prefix, allow_write, allow_delete,
                   is_default, enabled, description, created_at, updated_at",
    )
    .bind(&name)
    .bind(&slug)
    .bind(payload.driver.trim())
    .bind(payload.base_url.trim())
    .bind(payload.host.trim())
    .bind(payload.port)
    .bind(payload.username.trim())
    .bind(&encrypted_secret)
    .bind(payload.root_path.trim())
    .bind(payload.public_url_prefix.trim())
    .bind(payload.allow_write)
    .bind(payload.allow_delete)
    .bind(is_default)
    .bind(payload.enabled)
    .bind(&payload.description)
    .fetch_one(&state.pool)
    .await
    {
        Ok(record) => record,
        Err(error) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                format!("创建文件源失败：{error}"),
            );
        }
    };
    let source = match FileSourceRow::from_pg_row(&row) {
        Ok(record) => record,
        Err(error) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("解析新建文件源失败：{error}"),
            );
        }
    };
    (StatusCode::CREATED, Json(source.to_api_json())).into_response()
}

async fn seed_default_source(
    State(state): State<Arc<FileCenterState>>,
    headers: HeaderMap,
) -> Response {
    if let Err((status, message)) =
        authenticate_and_authorize(&state.pool, &headers, PERMISSION_MANAGE).await
    {
        return error_response(status, message);
    }
    let existing = sqlx::query(
        "SELECT id::bigint AS id, name, slug, driver, base_url, host, port, username,
                encrypted_secret, root_path, public_url_prefix, allow_write, allow_delete,
                is_default, enabled, description, created_at, updated_at
         FROM public.file_center_filesource
         WHERE slug = $1
         LIMIT 1",
    )
    .bind(DEFAULT_DL_GEM_SLUG)
    .fetch_optional(&state.pool)
    .await;
    match existing {
        Ok(Some(row)) => match FileSourceRow::from_pg_row(&row) {
            Ok(source) => {
                return (
                    StatusCode::OK,
                    Json(json!({ "created": false, "source": source.to_api_json() })),
                )
                    .into_response();
            }
            Err(error) => {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("解析默认文件源失败：{error}"),
                );
            }
        },
        Ok(None) => {}
        Err(error) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("查询默认文件源失败：{error}"),
            );
        }
    }
    let has_default: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM public.file_center_filesource WHERE is_default = TRUE)",
    )
    .fetch_one(&state.pool)
    .await
    .unwrap_or(false);
    let row = match sqlx::query(
        "INSERT INTO public.file_center_filesource
         (name, slug, driver, base_url, host, port, username, encrypted_secret, root_path,
          public_url_prefix, allow_write, allow_delete, is_default, enabled, description,
          created_at, updated_at)
         VALUES ($1, $2, 'dufs', 'http://dl.gem.io/', '', 22, '', '', '/', 'http://dl.gem.io',
                 TRUE, TRUE, $3, TRUE, $4, NOW(), NOW())
         RETURNING id::bigint AS id, name, slug, driver, base_url, host, port, username,
                   encrypted_secret, root_path, public_url_prefix, allow_write, allow_delete,
                   is_default, enabled, description, created_at, updated_at",
    )
    .bind("内网文件服务 (dl.gem.io)")
    .bind(DEFAULT_DL_GEM_SLUG)
    .bind(!has_default)
    .bind("局域网 dufs 文件服务器（http://dl.gem.io/），支持浏览、上传、修改、删除与自动化测试产物直传。")
    .fetch_one(&state.pool)
    .await
    {
        Ok(record) => record,
        Err(error) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("初始化默认文件源失败：{error}"),
            );
        }
    };
    match FileSourceRow::from_pg_row(&row) {
        Ok(source) => (
            StatusCode::CREATED,
            Json(json!({ "created": true, "source": source.to_api_json() })),
        )
            .into_response(),
        Err(error) => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("解析新建默认文件源失败：{error}"),
        ),
    }
}

async fn update_source(
    State(state): State<Arc<FileCenterState>>,
    headers: HeaderMap,
    Path(source_id): Path<i64>,
    Json(payload): Json<Value>,
) -> Response {
    if let Err((status, message)) =
        authenticate_and_authorize(&state.pool, &headers, PERMISSION_MANAGE).await
    {
        return error_response(status, message);
    }
    let existing = match fetch_source_by_id(&state.pool, source_id).await {
        Ok(source) => source,
        Err((status, message)) => return error_response(status, message),
    };
    let name = payload
        .get("name")
        .and_then(Value::as_str)
        .map(|value| value.trim().to_string())
        .unwrap_or(existing.name);
    let slug = payload
        .get("slug")
        .and_then(Value::as_str)
        .map(|value| value.trim().to_string())
        .unwrap_or(existing.slug);
    let driver = payload
        .get("driver")
        .and_then(Value::as_str)
        .map(|value| value.trim().to_string())
        .unwrap_or(existing.driver);
    let base_url = payload
        .get("base_url")
        .and_then(Value::as_str)
        .map(|value| value.trim().to_string())
        .unwrap_or(existing.base_url);
    let host = payload
        .get("host")
        .and_then(Value::as_str)
        .map(|value| value.trim().to_string())
        .unwrap_or(existing.host);
    let port = payload
        .get("port")
        .and_then(Value::as_i64)
        .map(|value| value as i32)
        .unwrap_or(existing.port);
    let username = payload
        .get("username")
        .and_then(Value::as_str)
        .map(|value| value.trim().to_string())
        .unwrap_or(existing.username);
    let root_path = payload
        .get("root_path")
        .and_then(Value::as_str)
        .map(|value| value.trim().to_string())
        .unwrap_or(existing.root_path);
    let public_url_prefix = payload
        .get("public_url_prefix")
        .and_then(Value::as_str)
        .map(|value| value.trim().to_string())
        .unwrap_or(existing.public_url_prefix);
    let allow_write = payload
        .get("allow_write")
        .and_then(Value::as_bool)
        .unwrap_or(existing.allow_write);
    let allow_delete = payload
        .get("allow_delete")
        .and_then(Value::as_bool)
        .unwrap_or(existing.allow_delete);
    let is_default = payload
        .get("is_default")
        .and_then(Value::as_bool)
        .unwrap_or(existing.is_default);
    let enabled = payload
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(existing.enabled);
    let description = payload
        .get("description")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or(existing.description);

    if let Err(message) = validate_source_fields(&driver, &base_url, &host, port, &root_path) {
        return error_response(StatusCode::BAD_REQUEST, message);
    }

    let encrypted_secret = match payload.get("secret").and_then(Value::as_str) {
        Some(raw_secret) if raw_secret != MASKED_SECRET_SENTINEL => {
            match state.encrypt_secret(raw_secret).await {
                Ok(value) => value,
                Err((status, message)) => return error_response(status, message),
            }
        }
        _ => existing.encrypted_secret,
    };

    if is_default
        && let Err(error) = sqlx::query(
            "UPDATE public.file_center_filesource SET is_default = FALSE WHERE is_default = TRUE AND id <> $1",
        )
        .bind(source_id)
        .execute(&state.pool)
        .await
    {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("更新默认文件源标记失败：{error}"),
        );
    }

    let row = match sqlx::query(
        "UPDATE public.file_center_filesource
         SET name = $2, slug = $3, driver = $4, base_url = $5, host = $6, port = $7,
             username = $8, encrypted_secret = $9, root_path = $10, public_url_prefix = $11,
             allow_write = $12, allow_delete = $13, is_default = $14, enabled = $15,
             description = $16, updated_at = NOW()
         WHERE id = $1
         RETURNING id::bigint AS id, name, slug, driver, base_url, host, port, username,
                   encrypted_secret, root_path, public_url_prefix, allow_write, allow_delete,
                   is_default, enabled, description, created_at, updated_at",
    )
    .bind(source_id)
    .bind(&name)
    .bind(&slug)
    .bind(&driver)
    .bind(&base_url)
    .bind(&host)
    .bind(port)
    .bind(&username)
    .bind(&encrypted_secret)
    .bind(&root_path)
    .bind(&public_url_prefix)
    .bind(allow_write)
    .bind(allow_delete)
    .bind(is_default)
    .bind(enabled)
    .bind(&description)
    .fetch_one(&state.pool)
    .await
    {
        Ok(record) => record,
        Err(error) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                format!("更新文件源失败：{error}"),
            );
        }
    };
    match FileSourceRow::from_pg_row(&row) {
        Ok(source) => Json(source.to_api_json()).into_response(),
        Err(error) => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("解析更新后的文件源失败：{error}"),
        ),
    }
}

async fn delete_source(
    State(state): State<Arc<FileCenterState>>,
    headers: HeaderMap,
    Path(source_id): Path<i64>,
) -> Response {
    if let Err((status, message)) =
        authenticate_and_authorize(&state.pool, &headers, PERMISSION_MANAGE).await
    {
        return error_response(status, message);
    }
    let mut transaction = match state.pool.begin().await {
        Ok(active) => active,
        Err(error) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("开启删除文件源事务失败：{error}"),
            );
        }
    };
    if let Err(error) = sqlx::query(
        "UPDATE public.file_center_fileauditlog SET source_id = NULL WHERE source_id = $1",
    )
    .bind(source_id)
    .execute(&mut *transaction)
    .await
    {
        let _ = transaction.rollback().await;
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("解除审计日志关联失败：{error}"),
        );
    }
    if let Err(error) = sqlx::query("DELETE FROM public.file_center_filesource WHERE id = $1")
        .bind(source_id)
        .execute(&mut *transaction)
        .await
    {
        let _ = transaction.rollback().await;
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("删除文件源失败：{error}"),
        );
    }
    if let Err(error) = transaction.commit().await {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("提交删除文件源事务失败：{error}"),
        );
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn test_source(
    State(state): State<Arc<FileCenterState>>,
    headers: HeaderMap,
    Path(source_id): Path<i64>,
) -> Response {
    if let Err((status, message)) =
        authenticate_and_authorize(&state.pool, &headers, PERMISSION_VIEW).await
    {
        return error_response(status, message);
    }
    let source = match fetch_source_by_id(&state.pool, source_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    match drivers::test_connection(&state, &source).await {
        Ok(result) => Json(result).into_response(),
        Err((status, message)) => error_response(status, message),
    }
}

#[derive(Deserialize)]
struct EntryQuery {
    path: Option<String>,
    search: Option<String>,
    page: Option<String>,
    page_size: Option<String>,
    archive: Option<String>,
    inline: Option<String>,
}

async fn list_entries(
    State(state): State<Arc<FileCenterState>>,
    headers: HeaderMap,
    Path(source_id): Path<i64>,
    Query(query): Query<EntryQuery>,
) -> Response {
    if let Err((status, message)) =
        authenticate_and_authorize(&state.pool, &headers, PERMISSION_VIEW).await
    {
        return error_response(status, message);
    }
    let page = match parse_positive_int(query.page.as_deref(), 1, "页码") {
        Ok(value) => value,
        Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
    };
    let page_size = match parse_positive_int(
        query.page_size.as_deref(),
        DEFAULT_ENTRIES_PAGE_SIZE,
        "每页条数",
    ) {
        Ok(value) => value,
        Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
    };
    let source = match fetch_source_by_id(&state.pool, source_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    if !source.enabled {
        return error_response(StatusCode::FORBIDDEN, "该文件源已停用。");
    }
    let listing = match drivers::list_directory(
        &state,
        &source,
        query.path.as_deref().unwrap_or(""),
        query.search.as_deref().unwrap_or(""),
    )
    .await
    {
        Ok(result) => result,
        Err((status, message)) => return error_response(status, message),
    };
    let (page_entries, pagination) = paginate_entries(listing.entries, page, page_size);
    Json(json!({
        "source": source.to_api_json(),
        "path": listing.path,
        "capabilities": listing.capabilities,
        "entries": page_entries,
        "pagination": pagination
    }))
    .into_response()
}

#[derive(Deserialize)]
struct PathPayload {
    path: String,
}

async fn create_directory_handler(
    State(state): State<Arc<FileCenterState>>,
    headers: HeaderMap,
    Path(source_id): Path<i64>,
    Json(payload): Json<PathPayload>,
) -> Response {
    let caller = match authenticate_and_authorize(&state.pool, &headers, PERMISSION_WRITE).await {
        Ok(user) => user,
        Err((status, message)) => return error_response(status, message),
    };
    let source = match fetch_source_by_id(&state.pool, source_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    if !source.enabled || !source.allow_write {
        return error_response(StatusCode::FORBIDDEN, "当前文件源未开启写入权限。");
    }
    let relative = match normalize_relative_path(&payload.path, false) {
        Ok(value) => value,
        Err(message) => {
            state
                .record_audit(AuditRecord {
                    source: Some(&source),
                    operator_id: Some(caller.user_id),
                    action: "mkdir",
                    path: &payload.path,
                    target_path: "",
                    size_bytes: 0,
                    succeeded: false,
                    error_message: &message,
                })
                .await;
            return error_response(StatusCode::BAD_REQUEST, message);
        }
    };
    match drivers::create_directory(&state, &source, &relative).await {
        Ok(()) => {
            state
                .record_audit(AuditRecord {
                    source: Some(&source),
                    operator_id: Some(caller.user_id),
                    action: "mkdir",
                    path: &relative,
                    target_path: "",
                    size_bytes: 0,
                    succeeded: true,
                    error_message: "",
                })
                .await;
            (StatusCode::CREATED, Json(json!({ "ok": true, "path": relative }))).into_response()
        }
        Err((status, message)) => {
            state
                .record_audit(AuditRecord {
                    source: Some(&source),
                    operator_id: Some(caller.user_id),
                    action: "mkdir",
                    path: &relative,
                    target_path: "",
                    size_bytes: 0,
                    succeeded: false,
                    error_message: &message,
                })
                .await;
            error_response(status, message)
        }
    }
}

async fn upload_files(
    State(state): State<Arc<FileCenterState>>,
    headers: HeaderMap,
    Path(source_id): Path<i64>,
    mut multipart: Multipart,
) -> Response {
    let caller = match authenticate_and_authorize(&state.pool, &headers, PERMISSION_WRITE).await {
        Ok(user) => user,
        Err((status, message)) => return error_response(status, message),
    };
    let source = match fetch_source_by_id(&state.pool, source_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    if !source.enabled || !source.allow_write {
        return error_response(StatusCode::FORBIDDEN, "当前文件源未开启写入权限。");
    }
    let public_prefix = source.effective_public_prefix();
    let mut base_path = String::new();
    let mut uploaded_items = Vec::new();
    loop {
        let field = match multipart.next_field().await {
            Ok(Some(item)) => item,
            Ok(None) => break,
            Err(error) => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    format!("解析上传表单失败：{error}"),
                );
            }
        };
        let field_name = field.name().unwrap_or_default().to_string();
        if field_name == "path" {
            base_path = match field.text().await {
                Ok(value) => value,
                Err(error) => {
                    return error_response(
                        StatusCode::BAD_REQUEST,
                        format!("读取目标目录参数失败：{error}"),
                    );
                }
            };
            continue;
        }
        if field_name != "files" && field_name != "file" && field.file_name().is_none() {
            continue;
        }
        let file_name = field
            .file_name()
            .unwrap_or("file.bin")
            .replace('\\', "/")
            .rsplit('/')
            .next()
            .unwrap_or("file.bin")
            .trim()
            .to_string();
        let content_type = field.content_type().unwrap_or("").to_string();
        let clean_directory = match normalize_relative_path(&base_path, true) {
            Ok(value) => value,
            Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
        };
        let safe_relative = match join_relative_path(&clean_directory, &file_name) {
            Ok(value) => value,
            Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
        };
        match drivers::upload_multipart_field(&state, &source, &safe_relative, &content_type, field)
            .await
        {
            Ok(written) => {
                state
                    .record_audit(AuditRecord {
                        source: Some(&source),
                        operator_id: Some(caller.user_id),
                        action: "upload",
                        path: &safe_relative,
                        target_path: "",
                        size_bytes: written as i64,
                        succeeded: true,
                        error_message: "",
                    })
                    .await;
                uploaded_items.push(json!({
                    "name": file_name,
                    "path": safe_relative,
                    "size_bytes": written,
                    "public_url": build_public_url(&public_prefix, &safe_relative, false)
                        .unwrap_or_default()
                }));
            }
            Err((status, message)) => {
                state
                    .record_audit(AuditRecord {
                        source: Some(&source),
                        operator_id: Some(caller.user_id),
                        action: "upload",
                        path: &safe_relative,
                        target_path: "",
                        size_bytes: 0,
                        succeeded: false,
                        error_message: &message,
                    })
                    .await;
                return error_response(status, message);
            }
        }
    }
    if uploaded_items.is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "请选择至少一个待上传文件。");
    }
    (StatusCode::CREATED, Json(json!({ "items": uploaded_items }))).into_response()
}

async fn download_file(
    State(state): State<Arc<FileCenterState>>,
    headers: HeaderMap,
    Path(source_id): Path<i64>,
    Query(query): Query<EntryQuery>,
) -> Response {
    if let Err((status, message)) =
        authenticate_and_authorize(&state.pool, &headers, PERMISSION_VIEW).await
    {
        return error_response(status, message);
    }
    let source = match fetch_source_by_id(&state.pool, source_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    if !source.enabled {
        return error_response(StatusCode::FORBIDDEN, "该文件源已停用。");
    }
    let archive = matches!(
        query
            .archive
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes"
    );
    let inline = matches!(
        query
            .inline
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes"
    );
    let stream_download = match drivers::download_stream(
        &state,
        &source,
        query.path.as_deref().unwrap_or(""),
        archive,
    )
    .await
    {
        Ok(result) => result,
        Err((status, message)) => return error_response(status, message),
    };

    let mut response_headers = HeaderMap::new();
    if let Ok(value) = HeaderValue::from_str(&stream_download.content_type) {
        response_headers.insert(header::CONTENT_TYPE, value);
    }
    if let Some(length) = stream_download.content_length
        && let Ok(value) = HeaderValue::from_str(&length.to_string())
    {
        response_headers.insert(header::CONTENT_LENGTH, value);
    }
    let disposition = if inline && !archive {
        "inline"
    } else {
        "attachment"
    };
    let encoded_name = percent_encode_segment(&stream_download.file_name);
    if let Ok(value) = HeaderValue::from_str(&format!(
        "{disposition}; filename=\"{encoded_name}\"; filename*=UTF-8''{encoded_name}"
    )) {
        response_headers.insert(header::CONTENT_DISPOSITION, value);
    }
    let lower_name = stream_download.file_name.to_ascii_lowercase();
    if lower_name.ends_with(".html") || lower_name.ends_with(".htm") {
        response_headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("sandbox allow-scripts"),
        );
    }
    (StatusCode::OK, response_headers, stream_download.body).into_response()
}

async fn read_text_content(
    State(state): State<Arc<FileCenterState>>,
    headers: HeaderMap,
    Path(source_id): Path<i64>,
    Query(query): Query<EntryQuery>,
) -> Response {
    if let Err((status, message)) =
        authenticate_and_authorize(&state.pool, &headers, PERMISSION_VIEW).await
    {
        return error_response(status, message);
    }
    let source = match fetch_source_by_id(&state.pool, source_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    if !source.enabled {
        return error_response(StatusCode::FORBIDDEN, "该文件源已停用。");
    }
    let relative = match normalize_relative_path(query.path.as_deref().unwrap_or(""), false) {
        Ok(value) => value,
        Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
    };
    let content = match drivers::read_text(&state, &source, &relative).await {
        Ok(text) => text,
        Err((status, message)) => return error_response(status, message),
    };
    let public_prefix = source.effective_public_prefix();
    Json(json!({
        "path": relative,
        "content": content,
        "public_url": build_public_url(&public_prefix, &relative, false).unwrap_or_default()
    }))
    .into_response()
}

async fn write_text_content(
    State(state): State<Arc<FileCenterState>>,
    headers: HeaderMap,
    Path(source_id): Path<i64>,
    Query(query): Query<EntryQuery>,
    Json(payload): Json<Value>,
) -> Response {
    let caller = match authenticate_and_authorize(&state.pool, &headers, PERMISSION_WRITE).await {
        Ok(user) => user,
        Err((status, message)) => return error_response(status, message),
    };
    let content = match payload.get("content").and_then(Value::as_str) {
        Some(text) => text.to_string(),
        None => return error_response(StatusCode::BAD_REQUEST, "文件内容必须是字符串。"),
    };
    let raw_path = payload
        .get("path")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .or(query.path.as_deref())
        .unwrap_or("");
    let source = match fetch_source_by_id(&state.pool, source_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    if !source.enabled || !source.allow_write {
        return error_response(StatusCode::FORBIDDEN, "当前文件源未开启写入权限。");
    }
    let relative = match normalize_relative_path(raw_path, false) {
        Ok(value) => value,
        Err(message) => {
            state
                .record_audit(AuditRecord {
                    source: Some(&source),
                    operator_id: Some(caller.user_id),
                    action: "edit",
                    path: raw_path,
                    target_path: "",
                    size_bytes: 0,
                    succeeded: false,
                    error_message: &message,
                })
                .await;
            return error_response(StatusCode::BAD_REQUEST, message);
        }
    };
    match drivers::write_text(&state, &source, &relative, content).await {
        Ok(written) => {
            state
                .record_audit(AuditRecord {
                    source: Some(&source),
                    operator_id: Some(caller.user_id),
                    action: "edit",
                    path: &relative,
                    target_path: "",
                    size_bytes: written as i64,
                    succeeded: true,
                    error_message: "",
                })
                .await;
            Json(json!({ "ok": true, "path": relative, "size_bytes": written })).into_response()
        }
        Err((status, message)) => {
            state
                .record_audit(AuditRecord {
                    source: Some(&source),
                    operator_id: Some(caller.user_id),
                    action: "edit",
                    path: &relative,
                    target_path: "",
                    size_bytes: 0,
                    succeeded: false,
                    error_message: &message,
                })
                .await;
            error_response(status, message)
        }
    }
}

#[derive(Deserialize)]
struct MovePayload {
    source_path: String,
    target_path: String,
}

async fn move_entry(
    State(state): State<Arc<FileCenterState>>,
    headers: HeaderMap,
    Path(source_id): Path<i64>,
    Json(payload): Json<MovePayload>,
) -> Response {
    let caller = match authenticate_and_authorize(&state.pool, &headers, PERMISSION_WRITE).await {
        Ok(user) => user,
        Err((status, message)) => return error_response(status, message),
    };
    let source = match fetch_source_by_id(&state.pool, source_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    if !source.enabled || !source.allow_write {
        return error_response(StatusCode::FORBIDDEN, "当前文件源未开启写入权限。");
    }
    let source_relative = match normalize_relative_path(&payload.source_path, false) {
        Ok(value) => value,
        Err(message) => {
            state
                .record_audit(AuditRecord {
                    source: Some(&source),
                    operator_id: Some(caller.user_id),
                    action: "move",
                    path: &payload.source_path,
                    target_path: &payload.target_path,
                    size_bytes: 0,
                    succeeded: false,
                    error_message: &message,
                })
                .await;
            return error_response(StatusCode::BAD_REQUEST, message);
        }
    };
    let target_relative = match normalize_relative_path(&payload.target_path, false) {
        Ok(value) => value,
        Err(message) => {
            state
                .record_audit(AuditRecord {
                    source: Some(&source),
                    operator_id: Some(caller.user_id),
                    action: "move",
                    path: &source_relative,
                    target_path: &payload.target_path,
                    size_bytes: 0,
                    succeeded: false,
                    error_message: &message,
                })
                .await;
            return error_response(StatusCode::BAD_REQUEST, message);
        }
    };
    match drivers::move_entry(&state, &source, &source_relative, &target_relative).await {
        Ok(()) => {
            state
                .record_audit(AuditRecord {
                    source: Some(&source),
                    operator_id: Some(caller.user_id),
                    action: "move",
                    path: &source_relative,
                    target_path: &target_relative,
                    size_bytes: 0,
                    succeeded: true,
                    error_message: "",
                })
                .await;
            Json(json!({
                "ok": true,
                "source_path": source_relative,
                "target_path": target_relative
            }))
            .into_response()
        }
        Err((status, message)) => {
            state
                .record_audit(AuditRecord {
                    source: Some(&source),
                    operator_id: Some(caller.user_id),
                    action: "move",
                    path: &source_relative,
                    target_path: &target_relative,
                    size_bytes: 0,
                    succeeded: false,
                    error_message: &message,
                })
                .await;
            error_response(status, message)
        }
    }
}

async fn delete_entry(
    State(state): State<Arc<FileCenterState>>,
    headers: HeaderMap,
    Path(source_id): Path<i64>,
    Query(query): Query<EntryQuery>,
    body_bytes: Bytes,
) -> Response {
    let caller = match authenticate_and_authorize(&state.pool, &headers, PERMISSION_DELETE).await {
        Ok(user) => user,
        Err((status, message)) => return error_response(status, message),
    };
    let body_path = if query.path.as_deref().unwrap_or("").trim().is_empty() && !body_bytes.is_empty()
    {
        serde_json::from_slice::<Value>(&body_bytes)
            .ok()
            .and_then(|value| value.get("path").and_then(Value::as_str).map(str::to_string))
    } else {
        None
    };
    let raw_path = query
        .path
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .or(body_path.as_deref())
        .unwrap_or("");
    let source = match fetch_source_by_id(&state.pool, source_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    if !source.enabled || !source.allow_delete {
        return error_response(StatusCode::FORBIDDEN, "当前文件源未开启删除权限。");
    }
    let relative = match normalize_relative_path(raw_path, false) {
        Ok(value) => value,
        Err(message) => {
            state
                .record_audit(AuditRecord {
                    source: Some(&source),
                    operator_id: Some(caller.user_id),
                    action: "delete",
                    path: raw_path,
                    target_path: "",
                    size_bytes: 0,
                    succeeded: false,
                    error_message: &message,
                })
                .await;
            return error_response(StatusCode::BAD_REQUEST, message);
        }
    };
    match drivers::delete_entry(&state, &source, &relative).await {
        Ok(()) => {
            state
                .record_audit(AuditRecord {
                    source: Some(&source),
                    operator_id: Some(caller.user_id),
                    action: "delete",
                    path: &relative,
                    target_path: "",
                    size_bytes: 0,
                    succeeded: true,
                    error_message: "",
                })
                .await;
            Json(json!({ "ok": true, "path": relative })).into_response()
        }
        Err((status, message)) => {
            state
                .record_audit(AuditRecord {
                    source: Some(&source),
                    operator_id: Some(caller.user_id),
                    action: "delete",
                    path: &relative,
                    target_path: "",
                    size_bytes: 0,
                    succeeded: false,
                    error_message: &message,
                })
                .await;
            error_response(status, message)
        }
    }
}

#[derive(Deserialize)]
struct AuditLogQuery {
    source_id: Option<i64>,
}

async fn list_audit_logs(
    State(state): State<Arc<FileCenterState>>,
    headers: HeaderMap,
    Query(query): Query<AuditLogQuery>,
) -> Response {
    if let Err((status, message)) =
        authenticate_and_authorize(&state.pool, &headers, PERMISSION_VIEW).await
    {
        return error_response(status, message);
    }
    let rows = match sqlx::query(
        "SELECT l.id::bigint AS id,
                l.source_id::bigint AS source_id,
                l.source_slug,
                COALESCE(s.name, '') AS source_name,
                l.operator_id::bigint AS operator_id,
                COALESCE(u.first_name, '') AS operator_first_name,
                COALESCE(u.username, '') AS operator_username,
                COALESCE(u.avatar_file, '') AS operator_avatar_file,
                l.action,
                l.path,
                l.target_path,
                l.size_bytes::bigint AS size_bytes,
                l.succeeded,
                l.error_message,
                l.created_at
         FROM public.file_center_fileauditlog l
         LEFT JOIN public.file_center_filesource s ON s.id = l.source_id
         LEFT JOIN public.users_user u ON u.id = l.operator_id
         WHERE ($1::bigint IS NULL OR l.source_id = $1)
         ORDER BY l.created_at DESC, l.id DESC
         LIMIT 100",
    )
    .bind(query.source_id)
    .fetch_all(&state.pool)
    .await
    {
        Ok(items) => items,
        Err(error) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("查询文件中心审计日志失败：{error}"),
            );
        }
    };
    let items: Vec<Value> = rows
        .into_iter()
        .map(|row| {
            let operator_id: Option<i64> = row.try_get("operator_id").ok().flatten();
            let first_name: String = row.try_get("operator_first_name").unwrap_or_default();
            let username: String = row.try_get("operator_username").unwrap_or_default();
            let avatar_file: String = row.try_get("operator_avatar_file").unwrap_or_default();
            let operator_name = if operator_id.is_some() {
                format_user_display_name(&first_name, &username, "系统")
            } else {
                "系统".to_string()
            };
            json!({
                "id": row.try_get::<i64, _>("id").unwrap_or_default(),
                "source": row.try_get::<Option<i64>, _>("source_id").ok().flatten(),
                "source_slug": row.try_get::<String, _>("source_slug").unwrap_or_default(),
                "source_name": row.try_get::<String, _>("source_name").unwrap_or_default(),
                "operator": operator_id,
                "operator_name": operator_name,
                "operator_avatar_url": format_user_avatar_url(operator_id, &avatar_file),
                "action": row.try_get::<String, _>("action").unwrap_or_default(),
                "path": row.try_get::<String, _>("path").unwrap_or_default(),
                "target_path": row.try_get::<String, _>("target_path").unwrap_or_default(),
                "size_bytes": row.try_get::<i64, _>("size_bytes").unwrap_or(0),
                "succeeded": row.try_get::<bool, _>("succeeded").unwrap_or(true),
                "error_message": row.try_get::<String, _>("error_message").unwrap_or_default(),
                "created_at": row.try_get::<DateTime<Utc>, _>("created_at").ok()
            })
        })
        .collect();
    Json(Value::Array(items)).into_response()
}

async fn internal_execute_component(
    State(state): State<Arc<FileCenterState>>,
    headers: HeaderMap,
    Path(component_code): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    if let Err((status, message)) = verify_internal_token(&headers, &state.internal_token) {
        return error_response(status, message);
    }
    let operator_id = extract_optional_caller_user_id(&headers);
    let inputs = body.get("inputs").cloned().unwrap_or_else(|| json!({}));
    let source_slug = inputs.get("source_slug").and_then(Value::as_str);
    let source = match fetch_source_by_slug_or_default(&state.pool, source_slug).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    let public_prefix = source.effective_public_prefix();
    match component_code.as_str() {
        "file_center_list" => {
            let raw_path = inputs
                .get("relative_path")
                .or_else(|| inputs.get("path"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let search = inputs.get("search").and_then(Value::as_str).unwrap_or("");
            let page = match parse_positive_int_from_json(inputs.get("page"), 1, "页码") {
                Ok(value) => value,
                Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
            };
            let page_size = match parse_positive_int_from_json(
                inputs.get("page_size"),
                DEFAULT_ENTRIES_PAGE_SIZE,
                "每页条数",
            ) {
                Ok(value) => value,
                Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
            };
            match drivers::list_directory(&state, &source, raw_path, search).await {
                Ok(listing) => {
                    let (page_entries, pagination) =
                        paginate_entries(listing.entries, page, page_size);
                    Json(json!({
                        "source_slug": source.slug,
                        "path": listing.path,
                        "entries": page_entries,
                        "pagination": pagination
                    }))
                    .into_response()
                }
                Err((status, message)) => error_response(status, message),
            }
        }
        "file_center_upload" => {
            if !source.allow_write {
                return error_response(StatusCode::FORBIDDEN, "当前文件源未开启写入权限。");
            }
            let raw_path = inputs
                .get("relative_path")
                .or_else(|| inputs.get("path"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let clean_path = match normalize_relative_path(raw_path, false) {
                Ok(value) => value,
                Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
            };
            let content = inputs
                .get("content")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            match drivers::write_text(&state, &source, &clean_path, content).await {
                Ok(written) => {
                    state
                        .record_audit(AuditRecord {
                            source: Some(&source),
                            operator_id,
                            action: "upload",
                            path: &clean_path,
                            target_path: "",
                            size_bytes: written as i64,
                            succeeded: true,
                            error_message: "",
                        })
                        .await;
                    Json(json!({
                        "ok": true,
                        "source_slug": source.slug,
                        "path": clean_path,
                        "size_bytes": written,
                        "public_url": build_public_url(&public_prefix, &clean_path, false)
                            .unwrap_or_default()
                    }))
                    .into_response()
                }
                Err((status, message)) => {
                    state
                        .record_audit(AuditRecord {
                            source: Some(&source),
                            operator_id,
                            action: "upload",
                            path: &clean_path,
                            target_path: "",
                            size_bytes: 0,
                            succeeded: false,
                            error_message: &message,
                        })
                        .await;
                    error_response(status, message)
                }
            }
        }
        "file_center_download" => {
            let raw_path = inputs
                .get("relative_path")
                .or_else(|| inputs.get("path"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let clean_path = match normalize_relative_path(raw_path, false) {
                Ok(value) => value,
                Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
            };
            match drivers::read_text(&state, &source, &clean_path).await {
                Ok(content) => Json(json!({
                    "source_slug": source.slug,
                    "path": clean_path,
                    "content": content,
                    "public_url": build_public_url(&public_prefix, &clean_path, false)
                        .unwrap_or_default()
                }))
                .into_response(),
                Err((status, message)) => error_response(status, message),
            }
        }
        other => error_response(StatusCode::NOT_FOUND, format!("未知文件中心组件：{other}")),
    }
}

async fn internal_call_mcp(
    State(state): State<Arc<FileCenterState>>,
    headers: HeaderMap,
    Path(tool_name): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    if let Err((status, message)) = verify_internal_token(&headers, &state.internal_token) {
        return error_response(status, message);
    }
    if let Err((status, message)) =
        authenticate_and_authorize(&state.pool, &headers, PERMISSION_VIEW).await
    {
        return error_response(status, message);
    }
    let arguments = body.get("arguments").cloned().unwrap_or_else(|| json!({}));
    let source_slug = arguments
        .get("source_slug")
        .or_else(|| arguments.get("source"))
        .and_then(Value::as_str);
    let source = match fetch_source_by_slug_or_default(&state.pool, source_slug).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    let public_prefix = source.effective_public_prefix();
    let raw_path = arguments.get("path").and_then(Value::as_str).unwrap_or("");
    match tool_name.as_str() {
        "file_center_list" => {
            let search = arguments
                .get("search")
                .and_then(Value::as_str)
                .unwrap_or("");
            let page = match parse_positive_int_from_json(arguments.get("page"), 1, "页码") {
                Ok(value) => value,
                Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
            };
            let page_size = match parse_positive_int_from_json(
                arguments.get("page_size"),
                MAX_ENTRIES_PAGE_SIZE,
                "每页条数",
            ) {
                Ok(value) => value,
                Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
            };
            match drivers::list_directory(&state, &source, raw_path, search).await {
                Ok(listing) => {
                    let (page_entries, pagination) =
                        paginate_entries(listing.entries, page, page_size);
                    Json(json!({
                        "source_slug": source.slug,
                        "path": listing.path,
                        "entries": page_entries,
                        "pagination": pagination
                    }))
                    .into_response()
                }
                Err((status, message)) => error_response(status, message),
            }
        }
        "file_center_read_text" => {
            let clean_path = match normalize_relative_path(raw_path, false) {
                Ok(value) => value,
                Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
            };
            match drivers::read_text(&state, &source, &clean_path).await {
                Ok(content) => Json(json!({
                    "source_slug": source.slug,
                    "path": clean_path,
                    "public_url": build_public_url(&public_prefix, &clean_path, false)
                        .unwrap_or_default(),
                    "content": content
                }))
                .into_response(),
                Err((status, message)) => error_response(status, message),
            }
        }
        "file_center_get_url" => {
            let clean_path = match normalize_relative_path(raw_path, true) {
                Ok(value) => value,
                Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
            };
            match build_public_url(&public_prefix, &clean_path, false) {
                Ok(public_url) => Json(json!({
                    "source_slug": source.slug,
                    "path": clean_path,
                    "public_url": public_url
                }))
                .into_response(),
                Err(message) => error_response(StatusCode::BAD_REQUEST, message),
            }
        }
        other => error_response(
            StatusCode::NOT_FOUND,
            format!("未知文件中心 MCP 工具：{other}"),
        ),
    }
}

async fn internal_call_service(
    State(state): State<Arc<FileCenterState>>,
    headers: HeaderMap,
    Path(service_name): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    if let Err((status, message)) = verify_internal_token(&headers, &state.internal_token) {
        return error_response(status, message);
    }
    if service_name != "file_center.storage" {
        return error_response(
            StatusCode::NOT_FOUND,
            format!("未知文件中心跨插件服务：{service_name}"),
        );
    }
    let method = body
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let payload = body.get("payload").cloned().unwrap_or_else(|| json!({}));
    match method {
        "list_sources" => {
            let rows = match sqlx::query(
                "SELECT id::bigint AS id, name, slug, driver, base_url, public_url_prefix,
                        allow_write, allow_delete, is_default
                 FROM public.file_center_filesource
                 WHERE enabled = TRUE
                 ORDER BY is_default DESC, name ASC, id ASC",
            )
            .fetch_all(&state.pool)
            .await
            {
                Ok(items) => items,
                Err(error) => {
                    return error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("查询可用文件源失败：{error}"),
                    );
                }
            };
            let items: Vec<Value> = rows
                .into_iter()
                .map(|row| {
                    json!({
                        "id": row.try_get::<i64, _>("id").unwrap_or_default(),
                        "name": row.try_get::<String, _>("name").unwrap_or_default(),
                        "slug": row.try_get::<String, _>("slug").unwrap_or_default(),
                        "driver": row.try_get::<String, _>("driver").unwrap_or_default(),
                        "base_url": row.try_get::<String, _>("base_url").unwrap_or_default(),
                        "public_url_prefix": row.try_get::<String, _>("public_url_prefix").unwrap_or_default(),
                        "allow_write": row.try_get::<bool, _>("allow_write").unwrap_or(true),
                        "allow_delete": row.try_get::<bool, _>("allow_delete").unwrap_or(true),
                        "is_default": row.try_get::<bool, _>("is_default").unwrap_or(false)
                    })
                })
                .collect();
            Json(Value::Array(items)).into_response()
        }
        "resolve_source_slug" => {
            let slug = payload.get("source_slug").and_then(Value::as_str);
            match fetch_source_by_slug_or_default(&state.pool, slug).await {
                Ok(source) => Json(json!({ "source_slug": source.slug })).into_response(),
                Err((status, message)) => error_response(status, message),
            }
        }
        "get_browser_link" => {
            let raw_path = payload
                .get("relative_path")
                .or_else(|| payload.get("path"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let explicit_slug = payload
                .get("source_slug")
                .or_else(|| payload.get("source"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty());
            let resolved_slug = match explicit_slug {
                Some(slug) => slug.to_string(),
                None => match fetch_source_by_slug_or_default(&state.pool, None).await {
                    Ok(source) => source.slug,
                    Err((status, message)) => return error_response(status, message),
                },
            };
            match build_browser_link(&resolved_slug, raw_path) {
                Ok(link) => Json(link).into_response(),
                Err(message) => error_response(StatusCode::BAD_REQUEST, message),
            }
        }
        "delete" => {
            let explicit_slug = payload
                .get("source_slug")
                .or_else(|| payload.get("source"))
                .and_then(Value::as_str);
            let source = match fetch_enabled_source_optional(&state.pool, explicit_slug).await {
                Ok(Some(record)) => record,
                Ok(None) => {
                    return Json(json!({ "ok": true, "deleted": false })).into_response();
                }
                Err((status, message)) => return error_response(status, message),
            };
            match storage_service::execute_storage_source_method(&state, &source, "delete", &payload)
                .await
            {
                Ok(value) => Json(value).into_response(),
                Err((status, message)) => error_response(status, message),
            }
        }
        "get_public_url" => {
            let explicit_slug = payload
                .get("source_slug")
                .or_else(|| payload.get("source"))
                .and_then(Value::as_str);
            let source = if payload.get("source_id").and_then(Value::as_i64).is_some() {
                match resolve_service_source(&state.pool, &payload).await {
                    Ok(record) => Some(record),
                    Err((status, message)) => return error_response(status, message),
                }
            } else {
                match fetch_enabled_source_optional(&state.pool, explicit_slug).await {
                    Ok(record) => record,
                    Err((status, message)) => return error_response(status, message),
                }
            };
            let Some(record) = source else {
                return Json(json!({
                    "public_url": "",
                    "url": "",
                    "source_slug": explicit_slug.unwrap_or("")
                }))
                .into_response();
            };
            match storage_service::execute_storage_source_method(
                &state,
                &record,
                "get_public_url",
                &payload,
            )
            .await
            {
                Ok(value) => Json(value).into_response(),
                Err((status, message)) => error_response(status, message),
            }
        }
        _ => {
            let source = match resolve_service_source(&state.pool, &payload).await {
                Ok(record) => record,
                Err((status, message)) => return error_response(status, message),
            };
            match storage_service::execute_storage_source_method(&state, &source, method, &payload)
                .await
            {
                Ok(value) => Json(value).into_response(),
                Err((status, message)) => error_response(status, message),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::fs;
    use std::io::Cursor;

    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
    use sqlx::postgres::PgPoolOptions;
    use tower::ServiceExt;
    use zip::ZipArchive;

    struct TemporaryDirectory {
        path: PathBuf,
    }

    impl TemporaryDirectory {
        fn new(label: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "tasknexus-fc-{label}-{}",
                uuid::Uuid::now_v7().simple()
            ));
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TemporaryDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn create_test_state(data_dir: PathBuf, internal_token: &str) -> Arc<FileCenterState> {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://postgres:postgres@127.0.0.1:5432/postgres")
            .unwrap();
        Arc::new(FileCenterState::new(
            pool,
            String::new(),
            internal_token.to_string(),
            data_dir,
        ))
    }

    fn create_local_source(root_path: &std::path::Path, public_prefix: &str) -> FileSourceRow {
        let now = Utc::now();
        FileSourceRow {
            id: 7,
            name: "测试本地目录".to_string(),
            slug: "local-test".to_string(),
            driver: "local".to_string(),
            base_url: String::new(),
            host: String::new(),
            port: 22,
            username: String::new(),
            encrypted_secret: String::new(),
            root_path: root_path.to_string_lossy().to_string(),
            public_url_prefix: public_prefix.to_string(),
            allow_write: true,
            allow_delete: true,
            is_default: true,
            enabled: true,
            description: String::new(),
            created_at: now,
            updated_at: now,
        }
    }

    fn create_dufs_source(base_url: &str, public_prefix: &str) -> FileSourceRow {
        let now = Utc::now();
        FileSourceRow {
            id: 8,
            name: "测试 dufs".to_string(),
            slug: "dl-gem-io".to_string(),
            driver: "dufs".to_string(),
            base_url: base_url.to_string(),
            host: String::new(),
            port: 22,
            username: String::new(),
            encrypted_secret: String::new(),
            root_path: "/".to_string(),
            public_url_prefix: public_prefix.to_string(),
            allow_write: true,
            allow_delete: true,
            is_default: true,
            enabled: true,
            description: String::new(),
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn normalizes_paths_and_blocks_traversal() {
        assert_eq!(normalize_relative_path("/a/b/c.txt", true).unwrap(), "a/b/c.txt");
        assert_eq!(normalize_relative_path("a\\b\\./c", false).unwrap(), "a/b/c");
        assert_eq!(normalize_relative_path("", true).unwrap(), "");
        assert!(normalize_relative_path("", false).is_err());
        assert!(normalize_relative_path("../../secret.txt", true).is_err());
        assert!(normalize_relative_path("foo/../../bar", true).is_err());
        assert!(normalize_relative_path("C:\\windows\\system.ini", true).is_err());
        assert!(normalize_relative_path("bad\0path", true).is_err());
    }

    #[test]
    fn builds_public_and_dufs_urls_matching_python() {
        assert_eq!(build_public_url("", "videos/demo.mp4", false).unwrap(), "");
        assert_eq!(build_public_url("   ", "videos/demo.mp4", true).unwrap(), "");
        assert_eq!(
            build_public_url("http://dl.gem.io/", "", true).unwrap(),
            "http://dl.gem.io/"
        );
        assert_eq!(
            build_public_url("http://dl.gem.io/", "android/dev/app 1.apk", false).unwrap(),
            "http://dl.gem.io/android/dev/app%201.apk"
        );
        assert_eq!(
            build_public_url("http://dl.gem.io/", "android/dev", true).unwrap(),
            "http://dl.gem.io/android/dev/"
        );
        assert_eq!(
            build_dufs_url("http://dl.gem.io/", "/", "build-cache/android", true).unwrap(),
            "http://dl.gem.io/build-cache/android/"
        );
        assert!(build_dufs_url("ftp://dl.gem.io", "/", "", false).is_err());
    }

    #[test]
    fn decodes_percent_encoded_username_and_enforces_internal_token() {
        assert_eq!(
            decode_http_header_value("%E6%9E%97%E7%BA%AF%E6%9D%B0"),
            "林纯杰"
        );
        assert_eq!(decode_http_header_value("alice%20chen"), "alice chen");

        let mut headers = HeaderMap::new();
        headers.insert(
            "x-tasknexus-username",
            HeaderValue::from_static("%E6%9E%97%E7%BA%AF%E6%9D%B0"),
        );
        assert_eq!(extract_caller_username(&headers).as_deref(), Some("林纯杰"));
        assert!(extract_caller_user_id(&headers).is_err());

        assert!(verify_internal_token(&headers, "").is_err());
        assert!(verify_internal_token(&headers, "secret-token").is_err());
        headers.insert(
            "x-tasknexus-plugin-token",
            HeaderValue::from_static("wrong-token"),
        );
        assert!(verify_internal_token(&headers, "secret-token").is_err());
        headers.insert(
            "x-tasknexus-plugin-token",
            HeaderValue::from_static("secret-token"),
        );
        assert!(verify_internal_token(&headers, "secret-token").is_ok());
    }

    #[test]
    fn evaluates_rbac_permissions_and_overrides() {
        let empty_policy = PluginAccessPolicy::default();
        let empty_matrix = BTreeMap::new();

        let reporter = CallerContext {
            user_id: 10,
            username: "reporter".to_string(),
            platform_role: "REPORTER".to_string(),
            is_superuser: false,
            is_active: true,
        };
        assert!(evaluate_platform_permission(&reporter, PERMISSION_VIEW, &empty_policy, &empty_matrix).is_ok());
        assert!(evaluate_platform_permission(&reporter, PERMISSION_WRITE, &empty_policy, &empty_matrix).is_err());
        assert!(evaluate_platform_permission(&reporter, PERMISSION_DELETE, &empty_policy, &empty_matrix).is_err());
        assert!(evaluate_platform_permission(&reporter, PERMISSION_MANAGE, &empty_policy, &empty_matrix).is_err());

        let developer = CallerContext {
            user_id: 11,
            username: "dev".to_string(),
            platform_role: "DEVELOPER".to_string(),
            is_superuser: false,
            is_active: true,
        };
        assert!(evaluate_platform_permission(&developer, PERMISSION_VIEW, &empty_policy, &empty_matrix).is_ok());
        assert!(evaluate_platform_permission(&developer, PERMISSION_WRITE, &empty_policy, &empty_matrix).is_ok());
        assert!(evaluate_platform_permission(&developer, PERMISSION_DELETE, &empty_policy, &empty_matrix).is_err());
        assert!(evaluate_platform_permission(&developer, PERMISSION_MANAGE, &empty_policy, &empty_matrix).is_err());

        let maintainer = CallerContext {
            user_id: 12,
            username: "maintainer".to_string(),
            platform_role: "MAINTAINER".to_string(),
            is_superuser: false,
            is_active: true,
        };
        assert!(evaluate_platform_permission(&maintainer, PERMISSION_DELETE, &empty_policy, &empty_matrix).is_ok());
        assert!(evaluate_platform_permission(&maintainer, PERMISSION_MANAGE, &empty_policy, &empty_matrix).is_err());

        let owner = CallerContext {
            user_id: 13,
            username: "owner".to_string(),
            platform_role: "OWNER".to_string(),
            is_superuser: false,
            is_active: true,
        };
        assert!(evaluate_platform_permission(&owner, PERMISSION_MANAGE, &empty_policy, &empty_matrix).is_ok());

        let inactive = CallerContext {
            user_id: 14,
            username: "disabled".to_string(),
            platform_role: "OWNER".to_string(),
            is_superuser: true,
            is_active: false,
        };
        assert_eq!(
            evaluate_platform_permission(&inactive, PERMISSION_VIEW, &empty_policy, &empty_matrix)
                .unwrap_err()
                .0,
            StatusCode::UNAUTHORIZED
        );

        let mut action_permissions = BTreeMap::new();
        action_permissions.insert(
            PERMISSION_WRITE.to_string(),
            ActionRule {
                allowed_roles: vec!["MAINTAINER".to_string()],
                allowed_user_ids: vec![10],
            },
        );
        let custom_policy = PluginAccessPolicy {
            allowed_roles: vec!["REPORTER".to_string(), "DEVELOPER".to_string()],
            allowed_user_ids: vec![],
            action_permissions,
        };
        assert!(evaluate_platform_permission(&reporter, PERMISSION_WRITE, &custom_policy, &empty_matrix).is_ok());
        assert!(evaluate_platform_permission(&developer, PERMISSION_WRITE, &custom_policy, &empty_matrix).is_err());

        let mut matrix_override = BTreeMap::new();
        matrix_override.insert(PERMISSION_VIEW.to_string(), "DEVELOPER".to_string());
        assert!(evaluate_platform_permission(&reporter, PERMISSION_VIEW, &empty_policy, &matrix_override).is_err());
        assert!(evaluate_platform_permission(&developer, PERMISSION_VIEW, &empty_policy, &matrix_override).is_ok());
    }

    #[test]
    fn guards_text_size_and_utf8_encoding() {
        let valid = drivers::decode_utf8_text_checked(b"hello utf8".to_vec(), MAX_TEXT_EDIT_BYTES);
        assert_eq!(valid.unwrap(), "hello utf8");

        let invalid_utf8 =
            drivers::decode_utf8_text_checked(vec![0xFF, 0xFE, 0x00], MAX_TEXT_EDIT_BYTES);
        assert_eq!(invalid_utf8.unwrap_err().0, StatusCode::BAD_REQUEST);

        let oversized = vec![b'a'; MAX_TEXT_EDIT_BYTES + 1];
        let too_large = drivers::decode_utf8_text_checked(oversized, MAX_TEXT_EDIT_BYTES);
        assert_eq!(too_large.unwrap_err().0, StatusCode::PAYLOAD_TOO_LARGE);

        let oversized_string = "x".repeat(MAX_TEXT_EDIT_BYTES + 1);
        assert_eq!(
            drivers::validate_text_write_size(&oversized_string, MAX_TEXT_EDIT_BYTES)
                .unwrap_err()
                .0,
            StatusCode::PAYLOAD_TOO_LARGE
        );
    }

    #[tokio::test]
    async fn blocks_local_symlink_escape_and_disables_read_auto_mkdir() {
        let root_temp = TemporaryDirectory::new("symlink-root");
        let outside_temp = TemporaryDirectory::new("symlink-outside");
        let secret_file = outside_temp.path.join("secret.txt");
        fs::write(&secret_file, b"top-secret").unwrap();

        let missing_dir = root_temp.path.join("does-not-exist");
        assert_eq!(
            drivers::local::test_connection(&missing_dir).unwrap_err().0,
            StatusCode::NOT_FOUND
        );
        assert!(!missing_dir.exists());
        assert_eq!(
            drivers::local::list_directory(&root_temp.path, "", "missing-sub", "")
                .unwrap_err()
                .0,
            StatusCode::NOT_FOUND
        );
        assert!(!root_temp.path.join("missing-sub").exists());

        let symlink_file = root_temp.path.join("escape-file.txt");
        let symlink_dir = root_temp.path.join("escape-dir");
        let dangling_symlink = root_temp.path.join("dangling-escape.txt");
        let inside_dir = root_temp.path.join("inside");
        fs::create_dir_all(&inside_dir).unwrap();
        let inside_file = inside_dir.join("ok.txt");
        fs::write(&inside_file, b"inside-ok").unwrap();
        let safe_symlink = root_temp.path.join("safe-link.txt");
        let safe_dir_symlink = root_temp.path.join("safe-dir-link");

        #[cfg(unix)]
        let symlink_created = std::os::unix::fs::symlink(&secret_file, &symlink_file).is_ok()
            && std::os::unix::fs::symlink(&outside_temp.path, &symlink_dir).is_ok()
            && std::os::unix::fs::symlink(
                outside_temp.path.join("nonexistent.txt"),
                &dangling_symlink,
            )
            .is_ok()
            && std::os::unix::fs::symlink(&inside_file, &safe_symlink).is_ok()
            && std::os::unix::fs::symlink(&inside_dir, &safe_dir_symlink).is_ok();
        #[cfg(windows)]
        let symlink_created = std::os::windows::fs::symlink_file(&secret_file, &symlink_file)
            .is_ok()
            && std::os::windows::fs::symlink_dir(&outside_temp.path, &symlink_dir).is_ok()
            && std::os::windows::fs::symlink_file(
                outside_temp.path.join("nonexistent.txt"),
                &dangling_symlink,
            )
            .is_ok()
            && std::os::windows::fs::symlink_file(&inside_file, &safe_symlink).is_ok()
            && std::os::windows::fs::symlink_dir(&inside_dir, &safe_dir_symlink).is_ok();

        assert!(symlink_created);

        assert_eq!(
            drivers::local::read_bytes(&root_temp.path, "escape-file.txt", None)
                .await
                .unwrap_err()
                .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            drivers::local::read_bytes(&root_temp.path, "escape-dir/secret.txt", None)
                .await
                .unwrap_err()
                .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            drivers::local::upload_bytes(&root_temp.path, "escape-dir/pwn.txt", b"evil")
                .await
                .unwrap_err()
                .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            drivers::local::upload_bytes(&root_temp.path, "dangling-escape.txt", b"evil")
                .await
                .unwrap_err()
                .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            drivers::local::delete_entry(&root_temp.path, "escape-file.txt")
                .unwrap_err()
                .0,
            StatusCode::BAD_REQUEST
        );
        assert!(!outside_temp.path.join("pwn.txt").exists());
        assert!(!outside_temp.path.join("nonexistent.txt").exists());
        assert!(secret_file.exists());

        assert_eq!(
            drivers::local::read_bytes(&root_temp.path, "safe-link.txt", None)
                .await
                .unwrap(),
            b"inside-ok"
        );
        drivers::local::delete_entry(&root_temp.path, "safe-dir-link").unwrap();
        assert!(inside_file.exists());

        let listing = drivers::local::list_directory(&root_temp.path, "", "", "").unwrap();
        assert!(
            listing
                .entries
                .iter()
                .all(|entry| !entry.name.contains("escape"))
        );

        let zip_stream = drivers::local::download_stream(&root_temp.path, "", true)
            .await
            .unwrap();
        let zip_bytes = to_bytes(zip_stream.body, 1024 * 1024).await.unwrap();
        let mut archive = ZipArchive::new(Cursor::new(zip_bytes)).unwrap();
        for index in 0..archive.len() {
            let name = archive.by_index(index).unwrap().name().to_string();
            assert!(!name.contains("secret"));
            assert!(!name.contains("escape"));
        }
    }

    #[tokio::test]
    async fn guards_large_and_binary_files_on_disk_and_streams_over_two_mib() {
        let root_temp = TemporaryDirectory::new("text-and-stream");
        let state = create_test_state(root_temp.path.clone(), "secret");
        let source = create_local_source(&root_temp.path, "");

        let three_mib = vec![b'z'; 3 * 1024 * 1024];
        let written = drivers::upload_bytes(
            &state,
            &source,
            "large.bin",
            three_mib.clone(),
            "application/octet-stream",
        )
        .await
        .unwrap();
        assert_eq!(written, 3 * 1024 * 1024);

        let stream = drivers::download_stream(&state, &source, "large.bin", false)
            .await
            .unwrap();
        assert_eq!(stream.content_length, Some(3 * 1024 * 1024));
        let downloaded = to_bytes(stream.body, 4 * 1024 * 1024).await.unwrap();
        assert_eq!(downloaded.len(), 3 * 1024 * 1024);

        let over_five_mib = vec![b'a'; MAX_TEXT_EDIT_BYTES + 1];
        drivers::local::upload_bytes(&root_temp.path, "huge.txt", &over_five_mib)
            .await
            .unwrap();
        assert_eq!(
            drivers::read_text(&state, &source, "huge.txt")
                .await
                .unwrap_err()
                .0,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(
            drivers::write_text(&state, &source, "huge-write.txt", "a".repeat(MAX_TEXT_EDIT_BYTES + 1))
                .await
                .unwrap_err()
                .0,
            StatusCode::PAYLOAD_TOO_LARGE
        );

        drivers::local::upload_bytes(&root_temp.path, "binary.dat", &[0x80, 0xFF, 0x00, 0xFE])
            .await
            .unwrap();
        assert_eq!(
            drivers::read_text(&state, &source, "binary.dat")
                .await
                .unwrap_err()
                .0,
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn exercises_dufs_driver_against_mock_http_server() {
        use std::sync::Mutex;

        let files = Arc::new(Mutex::new(BTreeMap::<String, Vec<u8>>::new()));
        let files_clone = Arc::clone(&files);

        let app = Router::new().fallback(move |request: axum::extract::Request| {
            let store = Arc::clone(&files_clone);
            async move {
                let method = request.method().as_str().to_string();
                let path = request.uri().path().trim_matches('/').to_string();
                let query = request.uri().query().unwrap_or("").to_string();
                let destination = request
                    .headers()
                    .get("destination")
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_string);
                match method.as_str() {
                    "GET" if query.contains("json") => {
                        let map = store.lock().unwrap();
                        let paths: Vec<Value> = map
                            .iter()
                            .map(|(name, data)| {
                                json!({
                                    "path_type": "File",
                                    "name": name,
                                    "size": data.len(),
                                    "mtime": 1700000000000i64
                                })
                            })
                            .collect();
                        Json(json!({
                            "allow_upload": true,
                            "allow_delete": true,
                            "allow_search": true,
                            "allow_archive": true,
                            "auth": false,
                            "paths": paths
                        }))
                        .into_response()
                    }
                    "GET" if query.contains("zip") => (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/zip")],
                        b"PK-MOCK-ZIP".to_vec(),
                    )
                        .into_response(),
                    "GET" => {
                        let map = store.lock().unwrap();
                        match map.get(&path) {
                            Some(data) => (
                                StatusCode::OK,
                                [(header::CONTENT_LENGTH, data.len().to_string())],
                                data.clone(),
                            )
                                .into_response(),
                            None => StatusCode::NOT_FOUND.into_response(),
                        }
                    }
                    "HEAD" => {
                        let map = store.lock().unwrap();
                        match map.get(&path) {
                            Some(data) => (
                                StatusCode::OK,
                                [
                                    (header::CONTENT_LENGTH, data.len().to_string()),
                                    (header::CONTENT_TYPE, "text/plain".to_string()),
                                ],
                            )
                                .into_response(),
                            None => StatusCode::NOT_FOUND.into_response(),
                        }
                    }
                    "PUT" => {
                        let body = to_bytes(request.into_body(), 16 * 1024 * 1024)
                            .await
                            .unwrap()
                            .to_vec();
                        store.lock().unwrap().insert(path, body);
                        StatusCode::CREATED.into_response()
                    }
                    "MKCOL" => StatusCode::CREATED.into_response(),
                    "MOVE" => {
                        let mut map = store.lock().unwrap();
                        let target_key = destination
                            .as_deref()
                            .and_then(|url| url.split("://").nth(1))
                            .and_then(|rest| rest.split_once('/'))
                            .map(|(_, suffix)| suffix.trim_matches('/').to_string())
                            .unwrap_or_default();
                        if let Some(data) = map.remove(&path) {
                            map.insert(target_key, data);
                            StatusCode::NO_CONTENT.into_response()
                        } else {
                            StatusCode::NOT_FOUND.into_response()
                        }
                    }
                    "DELETE" => {
                        store.lock().unwrap().remove(&path);
                        StatusCode::NO_CONTENT.into_response()
                    }
                    _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
                }
            }
        });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let temp_directory = TemporaryDirectory::new("mock-dufs");
        let state = create_test_state(temp_directory.path.clone(), "secret");
        let base_url = format!("http://{address}/");
        let source = create_dufs_source(&base_url, "");

        let connection = drivers::test_connection(&state, &source).await.unwrap();
        assert_eq!(connection["ok"], json!(true));
        assert_eq!(connection["driver"], json!("dufs"));

        drivers::create_directory(&state, &source, "runs/1").await.unwrap();
        let written = drivers::upload_bytes(
            &state,
            &source,
            "runs/1/log.txt",
            b"0123456789abcdef".to_vec(),
            "text/plain",
        )
        .await
        .unwrap();
        assert_eq!(written, 16);

        let disk_file = temp_directory.path.join("stream.bin");
        fs::write(&disk_file, b"streamed-from-disk").unwrap();
        let uploaded_file = drivers::upload_file_path(
            &state,
            &source,
            "runs/1/stream.bin",
            &disk_file,
            "application/octet-stream",
        )
        .await
        .unwrap();
        assert_eq!(uploaded_file, 18);

        let capped = drivers::read_bytes(&state, &source, "runs/1/log.txt", Some(6))
            .await
            .unwrap();
        assert_eq!(capped, b"012345");

        let stat = drivers::stat_entry(&state, &source, "runs/1/log.txt")
            .await
            .unwrap();
        assert!(stat.exists);
        assert_eq!(stat.size, 16);

        let downloaded = drivers::download_stream(&state, &source, "runs/1/stream.bin", false)
            .await
            .unwrap();
        assert_eq!(downloaded.content_length, Some(18));
        let downloaded_bytes = to_bytes(downloaded.body, 1024).await.unwrap();
        assert_eq!(&downloaded_bytes[..], b"streamed-from-disk");

        let zip_download = drivers::download_stream(&state, &source, "runs/1", true)
            .await
            .unwrap();
        assert_eq!(zip_download.content_type, "application/zip");
        assert_eq!(zip_download.file_name, "1.zip");

        let listing = drivers::list_directory(&state, &source, "", "").await.unwrap();
        assert_eq!(listing.entries.len(), 2);

        drivers::move_entry(&state, &source, "runs/1/log.txt", "runs/1/renamed.txt")
            .await
            .unwrap();
        assert_eq!(
            drivers::read_text(&state, &source, "runs/1/renamed.txt")
                .await
                .unwrap(),
            "0123456789abcdef"
        );

        drivers::delete_entry(&state, &source, "runs/1/renamed.txt")
            .await
            .unwrap();
        let after_delete = drivers::stat_entry(&state, &source, "runs/1/renamed.txt")
            .await
            .unwrap();
        assert!(!after_delete.exists);

        server_handle.abort();
    }

    #[tokio::test]
    async fn validates_sftp_configuration_cleanup_params_and_storage_permissions() {
        assert!(drivers::sftp::is_private_key_secret(
            "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----"
        ));
        assert!(!drivers::sftp::is_private_key_secret("plain-password"));
        assert!(validate_source_fields("sftp", "", "", 22, "/").is_err());
        assert!(validate_source_fields("sftp", "", "10.0.0.1", 0, "/").is_err());
        assert!(validate_source_fields("sftp", "", "10.0.0.1", 70000, "/").is_err());
        assert!(validate_source_fields("sftp", "", "10.0.0.1", 22, "/a/../b").is_err());
        assert!(validate_source_fields("sftp", "", "10.0.0.1", 22, "/data/files").is_ok());

        let temp_directory = TemporaryDirectory::new("sftp-and-cleanup");
        let state = create_test_state(temp_directory.path.clone(), "tok-secret-123");
        let mut sftp_source = create_local_source(&temp_directory.path, "");
        sftp_source.driver = "sftp".to_string();
        sftp_source.host = "127.0.0.1".to_string();
        assert_eq!(
            drivers::sftp::download_stream(&state, &sftp_source, "folder", true)
                .await
                .err()
                .map(|(status, _)| status),
            Some(StatusCode::BAD_REQUEST)
        );

        let mut readonly_source = create_local_source(&temp_directory.path, "");
        readonly_source.allow_write = false;
        readonly_source.allow_delete = false;
        assert_eq!(
            storage_service::execute_storage_source_method(
                &state,
                &readonly_source,
                "write_text",
                &json!({ "relative_path": "a.txt", "content": "x" })
            )
            .await
            .unwrap_err()
            .0,
            StatusCode::FORBIDDEN
        );
        let delete_ignored = storage_service::execute_storage_source_method(
            &state,
            &readonly_source,
            "delete",
            &json!({ "relative_path": "a.txt" }),
        )
        .await
        .unwrap();
        assert_eq!(delete_ignored["deleted"], json!(false));

        let router = build_router(state);
        let unknown_provider = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/cleanup/preview")
                    .header("content-type", "application/json")
                    .header("x-tasknexus-plugin-token", "tok-secret-123")
                    .body(Body::from(r#"{"provider_key":"unknown"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unknown_provider.status(), StatusCode::NOT_FOUND);

        let bad_retention = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/cleanup/run")
                    .header("content-type", "application/json")
                    .header("x-tasknexus-plugin-token", "tok-secret-123")
                    .body(Body::from(r#"{"provider_key":"audit_logs","retention_days":0}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_retention.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn supports_recursive_search_dir_size_zero_and_streaming_zip() {
        let root_temp = TemporaryDirectory::new("local-features");
        drivers::local::create_directory(&root_temp.path, "alpha/nested").unwrap();
        drivers::local::upload_bytes(&root_temp.path, "alpha/nested/report.txt", b"hello zip")
            .await
            .unwrap();
        drivers::local::upload_bytes(&root_temp.path, "alpha/summary.json", b"{\"ok\":true}")
            .await
            .unwrap();

        let root_listing = drivers::local::list_directory(&root_temp.path, "", "", "").unwrap();
        assert_eq!(root_listing.entries.len(), 1);
        assert!(root_listing.entries[0].is_dir);
        assert_eq!(root_listing.entries[0].size, 0);
        assert_eq!(root_listing.entries[0].public_url, "");
        assert_eq!(root_listing.capabilities["allow_archive"], json!(true));

        let search_listing =
            drivers::local::list_directory(&root_temp.path, "", "", "report").unwrap();
        assert_eq!(search_listing.entries.len(), 1);
        assert_eq!(search_listing.entries[0].name, "alpha/nested/report.txt");
        assert_eq!(search_listing.entries[0].path, "alpha/nested/report.txt");

        let zip_stream = drivers::local::download_stream(&root_temp.path, "alpha", true)
            .await
            .unwrap();
        assert_eq!(zip_stream.content_type, "application/zip");
        assert_eq!(zip_stream.file_name, "alpha.zip");
        let zip_bytes = to_bytes(zip_stream.body, 1024 * 1024).await.unwrap();
        let mut archive = ZipArchive::new(Cursor::new(zip_bytes)).unwrap();
        let mut names = Vec::new();
        for index in 0..archive.len() {
            names.push(archive.by_index(index).unwrap().name().to_string());
        }
        names.sort();
        assert_eq!(names, vec!["nested/report.txt", "summary.json"]);
    }

    #[tokio::test]
    async fn executes_all_file_center_storage_service_methods() {
        let root_temp = TemporaryDirectory::new("storage-service");
        let external_temp = TemporaryDirectory::new("storage-external");
        let state = create_test_state(root_temp.path.clone(), "internal-secret");
        let local_source = create_local_source(&root_temp.path, "http://dl.gem.io");
        let dufs_source = create_dufs_source("http://dl.gem.io/", "http://dl.gem.io");

        let mkdir_res = storage_service::execute_storage_source_method(
            &state,
            &local_source,
            "mkdir",
            &json!({ "path": "autotest/runs/1" }),
        )
        .await
        .unwrap();
        assert_eq!(mkdir_res["ok"], json!(true));

        let saved_bytes = storage_service::execute_storage_source_method(
            &state,
            &local_source,
            "save_bytes",
            &json!({
                "relative_path": "autotest/runs/1/hello.bin",
                "content_base64": BASE64_STANDARD.encode(b"binary-data")
            }),
        )
        .await
        .unwrap();
        assert_eq!(saved_bytes["size_bytes"], json!(11));
        assert_eq!(
            saved_bytes["public_url"],
            json!("http://dl.gem.io/autotest/runs/1/hello.bin")
        );

        let read_back = storage_service::execute_storage_source_method(
            &state,
            &local_source,
            "read_bytes",
            &json!({ "relative_path": "autotest/runs/1/hello.bin" }),
        )
        .await
        .unwrap();
        assert_eq!(
            BASE64_STANDARD
                .decode(read_back["content_base64"].as_str().unwrap())
                .unwrap(),
            b"binary-data"
        );

        let written_text = storage_service::execute_storage_source_method(
            &state,
            &local_source,
            "write_text",
            &json!({
                "relative_path": "autotest/runs/1/note.txt",
                "content": "hello text"
            }),
        )
        .await
        .unwrap();
        assert_eq!(written_text["size_bytes"], json!(10));

        let read_text_res = storage_service::execute_storage_source_method(
            &state,
            &local_source,
            "read_text",
            &json!({ "relative_path": "autotest/runs/1/note.txt" }),
        )
        .await
        .unwrap();
        assert_eq!(read_text_res["content"], json!("hello text"));

        let source_file = external_temp.path.join("upload.dat");
        fs::write(&source_file, b"from-disk-file").unwrap();
        let saved_file = storage_service::execute_storage_source_method(
            &state,
            &local_source,
            "save_file_path",
            &json!({
                "relative_path": "autotest/runs/1/copied.dat",
                "local_file_path": source_file.to_string_lossy()
            }),
        )
        .await
        .unwrap();
        assert_eq!(saved_file["size_bytes"], json!(14));

        let saved_stream = storage_service::execute_storage_source_method(
            &state,
            &local_source,
            "save_stream",
            &json!({
                "relative_path": "autotest/runs/1/streamed.dat",
                "chunks_base64": [
                    BASE64_STANDARD.encode(b"part1-"),
                    BASE64_STANDARD.encode(b"part2")
                ]
            }),
        )
        .await
        .unwrap();
        assert_eq!(saved_stream["size_bytes"], json!(11));

        let opened_stream = storage_service::execute_storage_source_method(
            &state,
            &local_source,
            "open_stream",
            &json!({ "relative_path": "autotest/runs/1/streamed.dat" }),
        )
        .await
        .unwrap();
        assert_eq!(opened_stream["content_length"], json!(11));
        assert_eq!(
            BASE64_STANDARD
                .decode(opened_stream["content_base64"].as_str().unwrap())
                .unwrap(),
            b"part1-part2"
        );

        let stat_res = storage_service::execute_storage_source_method(
            &state,
            &local_source,
            "stat",
            &json!({ "relative_path": "autotest/runs/1/streamed.dat" }),
        )
        .await
        .unwrap();
        assert_eq!(stat_res["exists"], json!(true));
        assert_eq!(stat_res["size"], json!(11));

        let list_res = storage_service::execute_storage_source_method(
            &state,
            &local_source,
            "list",
            &json!({ "path": "autotest/runs/1" }),
        )
        .await
        .unwrap();
        assert_eq!(list_res["entries"].as_array().unwrap().len(), 4);

        let url_res = storage_service::execute_storage_source_method(
            &state,
            &local_source,
            "get_url",
            &json!({ "relative_path": "autotest/runs/1/note.txt" }),
        )
        .await
        .unwrap();
        assert_eq!(
            url_res["public_url"],
            json!("http://dl.gem.io/autotest/runs/1/note.txt")
        );

        let link_res = storage_service::execute_storage_source_method(
            &state,
            &local_source,
            "get_browser_link",
            &json!({ "relative_path": "autotest/runs/1/note.txt" }),
        )
        .await
        .unwrap();
        assert_eq!(
            link_res["url"],
            json!("/file-center?source=local-test&path=autotest/runs/1")
        );

        let local_direct = storage_service::execute_storage_source_method(
            &state,
            &local_source,
            "get_direct_upload_target",
            &json!({ "relative_path": "autotest/runs/1/a.bin" }),
        )
        .await
        .unwrap();
        assert!(local_direct.is_null());

        let dufs_direct = storage_service::execute_storage_source_method(
            &state,
            &dufs_source,
            "get_direct_upload_target",
            &json!({ "relative_path": "autotest/runs/7/a.html" }),
        )
        .await
        .unwrap();
        assert_eq!(
            dufs_direct["upload_url"],
            json!("http://dl.gem.io/autotest/runs/7/a.html")
        );
        assert_eq!(dufs_direct["method"], json!("PUT"));

        let move_res = storage_service::execute_storage_source_method(
            &state,
            &local_source,
            "move",
            &json!({
                "source_path": "autotest/runs/1/note.txt",
                "target_path": "autotest/runs/1/renamed.txt"
            }),
        )
        .await
        .unwrap();
        assert_eq!(move_res["ok"], json!(true));

        let delete_res = storage_service::execute_storage_source_method(
            &state,
            &local_source,
            "delete",
            &json!({ "relative_path": "autotest/runs/1/renamed.txt" }),
        )
        .await
        .unwrap();
        assert_eq!(delete_res["deleted"], json!(true));

        let missing_stat = storage_service::execute_storage_source_method(
            &state,
            &local_source,
            "head",
            &json!({ "relative_path": "autotest/runs/1/renamed.txt" }),
        )
        .await
        .unwrap();
        assert_eq!(missing_stat["exists"], json!(false));
    }

    #[tokio::test]
    async fn enforces_fail_closed_http_and_internal_auth() {
        let temp_dir = TemporaryDirectory::new("router-auth");
        let state = create_test_state(temp_dir.path.clone(), "tok-secret-123");
        let router = build_router(state);

        let health_response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/_internal/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health_response.status(), StatusCode::OK);

        let unauthed_sources = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/file-center/sources")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauthed_sources.status(), StatusCode::UNAUTHORIZED);

        let unauthed_manifest = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/_internal/manifest")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauthed_manifest.status(), StatusCode::UNAUTHORIZED);

        let unauthed_cleanup = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/_internal/cleanup/providers")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauthed_cleanup.status(), StatusCode::UNAUTHORIZED);

        let authed_cleanup = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/_internal/cleanup/providers")
                    .header("x-tasknexus-plugin-token", "tok-secret-123")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(authed_cleanup.status(), StatusCode::OK);
        let cleanup_body = to_bytes(authed_cleanup.into_body(), 64 * 1024).await.unwrap();
        let cleanup_json: Value = serde_json::from_slice(&cleanup_body).unwrap();
        assert_eq!(cleanup_json["providers"][0]["key"], json!("audit_logs"));

        let unauthed_mcp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/mcp/file_center_get_url/call")
                    .header("content-type", "application/json")
                    .header("x-tasknexus-plugin-token", "tok-secret-123")
                    .body(Body::from(r#"{"arguments":{"path":"a.txt"}}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauthed_mcp.status(), StatusCode::UNAUTHORIZED);

        let bad_token_service = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/services/file_center.storage/call")
                    .header("content-type", "application/json")
                    .header("x-tasknexus-plugin-token", "wrong-token")
                    .body(Body::from(r#"{"method":"list_sources","payload":{}}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_token_service.status(), StatusCode::UNAUTHORIZED);

        let browser_link_service = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/services/file_center.storage/call")
                    .header("content-type", "application/json")
                    .header("x-tasknexus-plugin-token", "tok-secret-123")
                    .body(Body::from(
                        r#"{"method":"get_browser_link","payload":{"source_slug":"dl-gem-io","relative_path":"autotest/runs/7/a.html"}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(browser_link_service.status(), StatusCode::OK);
        let link_body = to_bytes(browser_link_service.into_body(), 64 * 1024)
            .await
            .unwrap();
        let link_json: Value = serde_json::from_slice(&link_body).unwrap();
        assert_eq!(
            link_json["url"],
            json!("/file-center?source=dl-gem-io&path=autotest/runs/7")
        );
    }

    #[test]
    fn serializes_source_manifest_and_sftp_paths() {
        let now = Utc::now();
        let source = FileSourceRow {
            id: 1,
            name: "内网文件服务 (dl.gem.io)".to_string(),
            slug: "dl-gem-io".to_string(),
            driver: "dufs".to_string(),
            base_url: "http://dl.gem.io/".to_string(),
            host: String::new(),
            port: 22,
            username: String::new(),
            encrypted_secret: "enc::ciphertext".to_string(),
            root_path: "/".to_string(),
            public_url_prefix: "http://dl.gem.io".to_string(),
            allow_write: true,
            allow_delete: true,
            is_default: true,
            enabled: true,
            description: String::new(),
            created_at: now,
            updated_at: now,
        };
        let payload = source.to_api_json();
        assert_eq!(payload["id"], json!(1));
        assert_eq!(payload["has_secret"], json!(true));
        assert!(payload.get("encrypted_secret").is_none());
        assert!(payload.get("secret").is_none());

        assert_eq!(
            drivers::sftp::build_sftp_remote_path("/data/files", "sub/a.txt").unwrap(),
            "/data/files/sub/a.txt"
        );
        assert_eq!(
            drivers::sftp::build_sftp_remote_path("/", "a.txt").unwrap(),
            "/a.txt"
        );
        assert!(drivers::sftp::build_sftp_remote_path("/data/../etc", "a.txt").is_err());

        let manifest: Value = serde_json::from_str(include_str!("../plugin.json")).unwrap();
        assert_eq!(manifest["permission_groups"][0]["key"], json!("file_center"));
        assert_eq!(manifest["cleanup_providers"][0]["key"], json!("audit_logs"));
        assert!(manifest["mcp_tools"][0]["input_schema"]["properties"].is_object());
        assert!(manifest["components"][0]["inputs_schema"]["properties"].is_object());
    }

    #[test]
    fn formats_user_avatar_and_paginates_entries() {
        assert_eq!(
            format_user_avatar_url(Some(2), "avatars/user_2_e7695b819db1.webp"),
            "/api/auth/users/2/avatar/?v=e7695b819db1"
        );
        assert_eq!(format_user_avatar_url(Some(2), ""), "");
        let entries = (0..5)
            .map(|index| FileEntryItem {
                name: format!("file_{index}.txt"),
                path: format!("file_{index}.txt"),
                is_dir: false,
                size: 10,
                mtime_ms: 0,
                content_type: "text/plain".to_string(),
                public_url: String::new(),
            })
            .collect::<Vec<_>>();
        let (page_items, pagination) = paginate_entries(entries, 2, 2);
        assert_eq!(page_items.len(), 2);
        assert_eq!(pagination["total"], json!(5));
        assert_eq!(pagination["total_pages"], json!(3));
        assert_eq!(pagination["has_next"], json!(true));
        assert_eq!(pagination["has_previous"], json!(true));

        assert!(parse_positive_int(Some("0"), 1, "页码").is_err());
        assert!(parse_positive_int(Some("abc"), 50, "每页条数").is_err());
        assert_eq!(parse_positive_int(Some("3"), 1, "页码").unwrap(), 3);
    }
}
