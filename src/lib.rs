use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use axum::{
    Json, Router,
    extract::{Multipart, Path, Query, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use tower::Layer;
use tower_http::cors::CorsLayer;
use tower_http::normalize_path::{NormalizePath, NormalizePathLayer};

pub const DEFAULT_MAX_TEXT_PREVIEW_BYTES: usize = 64 * 1024;
const MASKED_SECRET_SENTINEL: &str = "__TASKNEXUS_SECRET_KEEP__";
const DEFAULT_DL_GEM_SLUG: &str = "dl-gem-io";
const DEFAULT_ENTRIES_PAGE_SIZE: usize = 50;
const MAX_ENTRIES_PAGE_SIZE: usize = 200;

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

    fn effective_public_prefix(&self) -> String {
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntryItem {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub mtime_ms: i64,
    pub content_type: String,
    pub public_url: String,
}

pub struct FileCenterState {
    pub pool: PgPool,
    pub host_url: String,
    pub internal_token: String,
    pub data_dir: PathBuf,
    pub http_client: reqwest::Client,
}

impl FileCenterState {
    pub fn new(pool: PgPool, host_url: String, internal_token: String, data_dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(&data_dir);
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            pool,
            host_url: host_url.trim_end_matches('/').to_string(),
            internal_token,
            data_dir,
            http_client,
        }
    }

    fn resolve_local_root(&self, source: &FileSourceRow) -> PathBuf {
        let trimmed = source.root_path.trim();
        if !trimmed.is_empty() && trimmed != "/" {
            PathBuf::from(trimmed)
        } else {
            self.data_dir.join("storage").join(&source.slug)
        }
    }

    async fn encrypt_secret(&self, plaintext: &str) -> Result<String, (StatusCode, String)> {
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

    async fn decrypt_secret(&self, ciphertext: &str) -> Result<String, (StatusCode, String)> {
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

    async fn record_audit(
        &self,
        source: Option<&FileSourceRow>,
        operator_id: Option<i64>,
        action: &str,
        path: &str,
        target_path: &str,
        size_bytes: i64,
        succeeded: bool,
        error_message: &str,
    ) {
        let source_id = source.map(|item| item.id);
        let source_slug = source.map(|item| item.slug.as_str()).unwrap_or("");
        let truncated_path: String = path.chars().take(1024).collect();
        let truncated_target: String = target_path.chars().take(1024).collect();
        let truncated_error: String = error_message.chars().take(2000).collect();
        let _ = sqlx::query(
            "INSERT INTO public.file_center_fileauditlog
             (source_id, source_slug, operator_id, action, path, target_path,
              size_bytes, succeeded, error_message, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NOW())",
        )
        .bind(source_id)
        .bind(source_slug)
        .bind(operator_id)
        .bind(action)
        .bind(&truncated_path)
        .bind(&truncated_target)
        .bind(size_bytes.max(0))
        .bind(succeeded)
        .bind(&truncated_error)
        .execute(&self.pool)
        .await;
    }
}

fn error_response(status: StatusCode, message: impl Into<String>) -> Response {
    let text = message.into();
    (status, Json(json!({ "detail": text, "error": text }))).into_response()
}

fn caller_user_id(headers: &HeaderMap) -> Option<i64> {
    headers
        .get("x-tasknexus-user-id")
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.trim().parse::<i64>().ok())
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

pub fn normalize_relative_path(raw_path: &str) -> Result<String, String> {
    if raw_path.contains('\0') {
        return Err("文件路径包含非法空字符".to_string());
    }
    let replaced = raw_path.replace('\\', "/");
    let trimmed = replaced.trim();
    if trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':' {
        return Err("禁止使用带盘符的绝对路径".to_string());
    }
    let mut segments = Vec::new();
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return Err("路径越界：禁止包含上级目录跳转".to_string());
        }
        segments.push(segment);
    }
    Ok(segments.join("/"))
}

fn percent_encode_segment(segment: &str) -> String {
    let mut output = String::with_capacity(segment.len());
    for byte in segment.as_bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            output.push(*byte as char);
        } else {
            output.push_str(&format!("%{:02X}", byte));
        }
    }
    output
}

pub fn build_public_url(prefix: &str, raw_path: &str) -> Result<String, String> {
    let base = prefix.trim().trim_end_matches('/');
    let relative = normalize_relative_path(raw_path)?;
    if base.is_empty() {
        return Ok(format!("/{relative}"));
    }
    if relative.is_empty() {
        return Ok(base.to_string());
    }
    let encoded = relative
        .split('/')
        .map(percent_encode_segment)
        .collect::<Vec<_>>()
        .join("/");
    Ok(format!("{base}/{encoded}"))
}

pub fn build_dufs_url(
    base_url: &str,
    root_path: &str,
    relative_path: &str,
    trailing_slash: bool,
) -> Result<String, String> {
    let clean_base = base_url.trim().trim_end_matches('/');
    if !clean_base.starts_with("http://") && !clean_base.starts_with("https://") {
        return Err("dufs 文件源地址必须以 http:// 或 https:// 开头。".to_string());
    }
    let clean_root = normalize_relative_path(root_path)?;
    let clean_relative = normalize_relative_path(relative_path)?;
    let combined = match (clean_root.is_empty(), clean_relative.is_empty()) {
        (true, true) => String::new(),
        (false, true) => clean_root,
        (true, false) => clean_relative,
        (false, false) => format!("{clean_root}/{clean_relative}"),
    };
    if combined.is_empty() {
        return Ok(format!("{clean_base}/"));
    }
    let encoded = combined
        .split('/')
        .map(percent_encode_segment)
        .collect::<Vec<_>>()
        .join("/");
    let suffix = if trailing_slash { "/" } else { "" };
    Ok(format!("{clean_base}/{encoded}{suffix}"))
}

fn guess_content_type(file_name: &str) -> String {
    let lower = file_name.to_ascii_lowercase();
    if lower.ends_with(".json") {
        "application/json".to_string()
    } else if lower.ends_with(".txt") || lower.ends_with(".log") {
        "text/plain".to_string()
    } else if lower.ends_with(".md") {
        "text/markdown".to_string()
    } else if lower.ends_with(".html") || lower.ends_with(".htm") {
        "text/html".to_string()
    } else if lower.ends_with(".xml") {
        "application/xml".to_string()
    } else if lower.ends_with(".yaml") || lower.ends_with(".yml") {
        "application/x-yaml".to_string()
    } else if lower.ends_with(".png") {
        "image/png".to_string()
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg".to_string()
    } else if lower.ends_with(".webp") {
        "image/webp".to_string()
    } else if lower.ends_with(".svg") {
        "image/svg+xml".to_string()
    } else if lower.ends_with(".zip") {
        "application/zip".to_string()
    } else if lower.ends_with(".gz") || lower.ends_with(".tgz") {
        "application/gzip".to_string()
    } else if lower.ends_with(".apk") {
        "application/vnd.android.package-archive".to_string()
    } else if lower.ends_with(".ipa") {
        "application/octet-stream".to_string()
    } else {
        "application/octet-stream".to_string()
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
    FileSourceRow::from_pg_row(&row)
        .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, format!("解析文件源记录失败：{error}")))
}

async fn fetch_source_by_slug_or_default(
    pool: &PgPool,
    source_slug: Option<&str>,
) -> Result<FileSourceRow, (StatusCode, String)> {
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
        .ok_or_else(|| (StatusCode::NOT_FOUND, format!("文件源不存在或未启用：{cleaned}")))?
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
        .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, format!("查询默认文件源失败：{error}")))?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                "尚未配置可用的文件中心文件源，请先在文件中心添加或初始化文件源。".to_string(),
            )
        })?
    };
    FileSourceRow::from_pg_row(&row)
        .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, format!("解析文件源记录失败：{error}")))
}

async fn apply_dufs_auth(
    state: &FileCenterState,
    source: &FileSourceRow,
    request: reqwest::RequestBuilder,
) -> Result<reqwest::RequestBuilder, (StatusCode, String)> {
    let username = source.username.trim();
    let password = state.decrypt_secret(&source.encrypted_secret).await?;
    if !username.is_empty() || !password.is_empty() {
        Ok(request.basic_auth(username, Some(password)))
    } else {
        Ok(request)
    }
}

async fn check_dufs_response(
    response: reqwest::Response,
    action_label: &str,
) -> Result<reqwest::Response, (StatusCode, String)> {
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }
    if status == reqwest::StatusCode::NOT_FOUND {
        return Err((
            StatusCode::NOT_FOUND,
            format!("{action_label}失败：目标文件或目录不存在。"),
        ));
    }
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        return Err((
            StatusCode::FORBIDDEN,
            format!("{action_label}失败：远端文件服务拒绝访问（HTTP {status}）。"),
        ));
    }
    let snippet: String = response
        .text()
        .await
        .unwrap_or_default()
        .trim()
        .chars()
        .take(200)
        .collect();
    let mapped_status = if status.is_server_error() {
        StatusCode::BAD_GATEWAY
    } else {
        StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY)
    };
    let detail = if snippet.is_empty() {
        "服务返回异常".to_string()
    } else {
        snippet
    };
    Err((
        mapped_status,
        format!("{action_label}失败（HTTP {status}）：{detail}"),
    ))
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
        .route("/api/file-center/sources/{source_id}/mkdir", post(create_dir))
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

async fn internal_manifest() -> Json<Value> {
    let manifest: Value = serde_json::from_str(include_str!("../plugin.json"))
        .unwrap_or_else(|_| json!({ "id": "file_center" }));
    Json(manifest)
}

async fn internal_hook() -> Json<Value> {
    Json(json!({ "ok": true }))
}

async fn list_sources(State(state): State<Arc<FileCenterState>>) -> Response {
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
    Path(source_id): Path<i64>,
) -> Response {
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
    Json(payload): Json<CreateSourcePayload>,
) -> Response {
    let name = payload.name.trim().to_string();
    if name.is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "文件源名称不能为空。");
    }
    if let Err(message) = validate_source_fields(
        payload.driver.trim(),
        &payload.base_url,
        &payload.host,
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
    if is_default {
        if let Err(error) = sqlx::query(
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
    if source.driver == "local" {
        let _ = fs::create_dir_all(state.resolve_local_root(&source));
    }
    (StatusCode::CREATED, Json(source.to_api_json())).into_response()
}

async fn seed_default_source(State(state): State<Arc<FileCenterState>>) -> Response {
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
    Path(source_id): Path<i64>,
    Json(payload): Json<Value>,
) -> Response {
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

    if let Err(message) = validate_source_fields(&driver, &base_url, &host, &root_path) {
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

    if is_default {
        if let Err(error) = sqlx::query(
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
    Path(source_id): Path<i64>,
) -> Response {
    if let Err(error) = sqlx::query("DELETE FROM public.file_center_filesource WHERE id = $1")
        .bind(source_id)
        .execute(&state.pool)
        .await
    {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("删除文件源失败：{error}"),
        );
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn test_source(
    State(state): State<Arc<FileCenterState>>,
    Path(source_id): Path<i64>,
) -> Response {
    let source = match fetch_source_by_id(&state.pool, source_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    match source.driver.as_str() {
        "dufs" => {
            let url = match build_dufs_url(&source.base_url, &source.root_path, "", true) {
                Ok(value) => value,
                Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
            };
            let request = state.http_client.get(&url).query(&[("json", "")]);
            let request = match apply_dufs_auth(&state, &source, request).await {
                Ok(builder) => builder,
                Err((status, message)) => return error_response(status, message),
            };
            let response = match request.send().await {
                Ok(result) => result,
                Err(error) => {
                    return error_response(
                        StatusCode::BAD_GATEWAY,
                        format!("无法连接到文件服务 {}：{error}", source.base_url),
                    );
                }
            };
            let response = match check_dufs_response(response, "连接测试").await {
                Ok(ok_response) => ok_response,
                Err((status, message)) => return error_response(status, message),
            };
            let payload: Value = match response.json().await {
                Ok(value) => value,
                Err(error) => {
                    return error_response(
                        StatusCode::BAD_GATEWAY,
                        format!("解析 dufs 响应失败：{error}"),
                    );
                }
            };
            let item_count = payload
                .get("paths")
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0);
            Json(json!({
                "ok": true,
                "driver": "dufs",
                "url": url,
                "capabilities": {
                    "allow_upload": payload.get("allow_upload").and_then(Value::as_bool).unwrap_or(false),
                    "allow_delete": payload.get("allow_delete").and_then(Value::as_bool).unwrap_or(false),
                    "allow_search": payload.get("allow_search").and_then(Value::as_bool).unwrap_or(false),
                    "allow_archive": payload.get("allow_archive").and_then(Value::as_bool).unwrap_or(false),
                    "auth": payload.get("auth").and_then(Value::as_bool).unwrap_or(false)
                },
                "item_count": item_count
            }))
            .into_response()
        }
        "local" => {
            let root = state.resolve_local_root(&source);
            let _ = fs::create_dir_all(&root);
            let item_count = fs::read_dir(&root).map(Iterator::count).unwrap_or(0);
            Json(json!({
                "ok": true,
                "driver": "local",
                "item_count": item_count,
                "capabilities": {
                    "allow_upload": source.allow_write,
                    "allow_delete": source.allow_delete,
                    "allow_search": true,
                    "allow_archive": false
                }
            }))
            .into_response()
        }
        other => error_response(
            StatusCode::BAD_REQUEST,
            format!("当前 Worker 暂不支持 {other} 驱动连接测试。"),
        ),
    }
}

#[derive(Deserialize)]
struct EntryQuery {
    path: Option<String>,
    search: Option<String>,
    page: Option<usize>,
    page_size: Option<usize>,
    archive: Option<String>,
    inline: Option<String>,
}

async fn list_entries(
    State(state): State<Arc<FileCenterState>>,
    Path(source_id): Path<i64>,
    Query(query): Query<EntryQuery>,
) -> Response {
    let source = match fetch_source_by_id(&state.pool, source_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    if !source.enabled {
        return error_response(StatusCode::FORBIDDEN, "该文件源已停用。");
    }
    let relative = match normalize_relative_path(query.path.as_deref().unwrap_or("")) {
        Ok(value) => value,
        Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
    };
    let page = query.page.unwrap_or(1);
    let page_size = query.page_size.unwrap_or(DEFAULT_ENTRIES_PAGE_SIZE);
    let public_prefix = source.effective_public_prefix();

    let (mut entries, capabilities) = match source.driver.as_str() {
        "dufs" => {
            let url = match build_dufs_url(&source.base_url, &source.root_path, &relative, true) {
                Ok(value) => value,
                Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
            };
            let mut params = vec![("json", "")];
            let search_trimmed = query.search.as_deref().unwrap_or("").trim();
            if !search_trimmed.is_empty() {
                params.push(("q", search_trimmed));
            }
            let request = state.http_client.get(&url).query(&params);
            let request = match apply_dufs_auth(&state, &source, request).await {
                Ok(builder) => builder,
                Err((status, message)) => return error_response(status, message),
            };
            let response = match request.send().await {
                Ok(result) => result,
                Err(error) => {
                    return error_response(
                        StatusCode::BAD_GATEWAY,
                        format!("读取目录列表失败：{error}"),
                    );
                }
            };
            let response = match check_dufs_response(response, "读取目录").await {
                Ok(ok_response) => ok_response,
                Err((status, message)) => return error_response(status, message),
            };
            let payload: Value = match response.json().await {
                Ok(value) => value,
                Err(error) => {
                    return error_response(
                        StatusCode::BAD_GATEWAY,
                        format!("解析目录响应失败：{error}"),
                    );
                }
            };
            let mut items = Vec::new();
            if let Some(paths) = payload.get("paths").and_then(Value::as_array) {
                for raw in paths {
                    let raw_name = raw
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim()
                        .trim_matches('/');
                    if raw_name.is_empty() {
                        continue;
                    }
                    let path_type = raw.get("path_type").and_then(Value::as_str).unwrap_or("");
                    let is_dir = matches!(path_type, "Dir" | "SymlinkDir");
                    let item_path = if relative.is_empty() {
                        raw_name.to_string()
                    } else {
                        format!("{relative}/{raw_name}")
                    };
                    let mut public_url =
                        build_public_url(&public_prefix, &item_path).unwrap_or_default();
                    if is_dir && !public_url.is_empty() && !public_url.ends_with('/') {
                        public_url.push('/');
                    }
                    items.push(FileEntryItem {
                        name: raw_name.to_string(),
                        path: item_path,
                        is_dir,
                        size: raw.get("size").and_then(Value::as_u64).unwrap_or(0),
                        mtime_ms: raw.get("mtime").and_then(Value::as_i64).unwrap_or(0),
                        content_type: if is_dir {
                            "inode/directory".to_string()
                        } else {
                            guess_content_type(raw_name)
                        },
                        public_url,
                    });
                }
            }
            let capabilities = json!({
                "allow_upload": payload.get("allow_upload").and_then(Value::as_bool).unwrap_or(false),
                "allow_delete": payload.get("allow_delete").and_then(Value::as_bool).unwrap_or(false),
                "allow_search": payload.get("allow_search").and_then(Value::as_bool).unwrap_or(false),
                "allow_archive": payload.get("allow_archive").and_then(Value::as_bool).unwrap_or(false)
            });
            (items, capabilities)
        }
        "local" => {
            let dir = state.resolve_local_root(&source).join(&relative);
            let _ = fs::create_dir_all(&dir);
            let search_lower = query
                .search
                .as_deref()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let mut items = Vec::new();
            if let Ok(read_dir) = fs::read_dir(&dir) {
                for entry in read_dir.flatten() {
                    let name = entry.file_name().to_string_lossy().to_string();
                    if !search_lower.is_empty()
                        && !name.to_ascii_lowercase().contains(&search_lower)
                    {
                        continue;
                    }
                    let metadata = entry.metadata().ok();
                    let is_dir = metadata.as_ref().is_some_and(|meta| meta.is_dir());
                    let size = metadata.as_ref().map(|meta| meta.len()).unwrap_or(0);
                    let mtime_ms = metadata
                        .as_ref()
                        .and_then(|meta| meta.modified().ok())
                        .and_then(|modified| modified.duration_since(UNIX_EPOCH).ok())
                        .map(|duration| duration.as_millis() as i64)
                        .unwrap_or(0);
                    let entry_path = if relative.is_empty() {
                        name.clone()
                    } else {
                        format!("{relative}/{name}")
                    };
                    items.push(FileEntryItem {
                        name: name.clone(),
                        path: entry_path.clone(),
                        is_dir,
                        size,
                        mtime_ms,
                        content_type: if is_dir {
                            "inode/directory".to_string()
                        } else {
                            guess_content_type(&name)
                        },
                        public_url: build_public_url(&public_prefix, &entry_path)
                            .unwrap_or_default(),
                    });
                }
            }
            let capabilities = json!({
                "allow_upload": source.allow_write,
                "allow_delete": source.allow_delete,
                "allow_search": true,
                "allow_archive": false
            });
            (items, capabilities)
        }
        other => {
            return error_response(
                StatusCode::BAD_REQUEST,
                format!("当前 Worker 暂不支持 {other} 驱动目录列举。"),
            );
        }
    };

    entries.sort_by(|left, right| {
        (!left.is_dir)
            .cmp(&(!right.is_dir))
            .then_with(|| left.name.to_ascii_lowercase().cmp(&right.name.to_ascii_lowercase()))
    });
    let (page_entries, pagination) = paginate_entries(entries, page, page_size);
    Json(json!({
        "source": source.to_api_json(),
        "path": relative,
        "capabilities": capabilities,
        "entries": page_entries,
        "pagination": pagination
    }))
    .into_response()
}

#[derive(Deserialize)]
struct PathPayload {
    path: String,
}

async fn create_dir(
    State(state): State<Arc<FileCenterState>>,
    headers: HeaderMap,
    Path(source_id): Path<i64>,
    Json(payload): Json<PathPayload>,
) -> Response {
    let operator_id = caller_user_id(&headers);
    let source = match fetch_source_by_id(&state.pool, source_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    if !source.enabled || !source.allow_write {
        return error_response(StatusCode::FORBIDDEN, "当前文件源未开启写入权限。");
    }
    let relative = match normalize_relative_path(&payload.path) {
        Ok(value) if !value.is_empty() => value,
        Ok(_) => return error_response(StatusCode::BAD_REQUEST, "目录路径不能为空。"),
        Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
    };
    let result = match source.driver.as_str() {
        "dufs" => {
            let url = match build_dufs_url(&source.base_url, &source.root_path, &relative, true) {
                Ok(value) => value,
                Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
            };
            let method = Method::from_bytes(b"MKCOL").unwrap();
            let request = state.http_client.request(method, &url);
            let request = match apply_dufs_auth(&state, &source, request).await {
                Ok(builder) => builder,
                Err((status, message)) => return error_response(status, message),
            };
            match request.send().await {
                Ok(response) => {
                    if matches!(response.status().as_u16(), 200 | 201 | 204 | 405) {
                        Ok(())
                    } else {
                        check_dufs_response(response, "创建目录").await.map(|_| ())
                    }
                }
                Err(error) => Err((
                    StatusCode::BAD_GATEWAY,
                    format!("创建目录失败：{error}"),
                )),
            }
        }
        "local" => {
            let target = state.resolve_local_root(&source).join(&relative);
            fs::create_dir_all(&target).map_err(|error| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("创建目录失败：{error}"),
                )
            })
        }
        other => Err((
            StatusCode::BAD_REQUEST,
            format!("当前 Worker 暂不支持 {other} 驱动创建目录。"),
        )),
    };
    match result {
        Ok(()) => {
            state
                .record_audit(Some(&source), operator_id, "mkdir", &relative, "", 0, true, "")
                .await;
            (StatusCode::CREATED, Json(json!({ "ok": true, "path": relative }))).into_response()
        }
        Err((status, message)) => {
            state
                .record_audit(
                    Some(&source),
                    operator_id,
                    "mkdir",
                    &relative,
                    "",
                    0,
                    false,
                    &message,
                )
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
    let operator_id = caller_user_id(&headers);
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
    while let Ok(Some(field)) = multipart.next_field().await {
        let field_name = field.name().unwrap_or_default().to_string();
        if field_name == "path" {
            base_path = field.text().await.unwrap_or_default();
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
        let bytes = match field.bytes().await {
            Ok(data) => data,
            Err(error) => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    format!("读取上传文件失败：{error}"),
                );
            }
        };
        let combined = if base_path.trim().is_empty() {
            file_name.clone()
        } else {
            format!("{}/{}", base_path.trim_end_matches('/'), file_name)
        };
        let safe_relative = match normalize_relative_path(&combined) {
            Ok(value) => value,
            Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
        };
        let written = bytes.len() as i64;
        let write_result = match source.driver.as_str() {
            "dufs" => {
                let url = match build_dufs_url(
                    &source.base_url,
                    &source.root_path,
                    &safe_relative,
                    false,
                ) {
                    Ok(value) => value,
                    Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
                };
                let mut request = state.http_client.put(&url).body(bytes.to_vec());
                if !content_type.is_empty() {
                    request = request.header(header::CONTENT_TYPE, content_type.as_str());
                }
                let request = match apply_dufs_auth(&state, &source, request).await {
                    Ok(builder) => builder,
                    Err((status, message)) => return error_response(status, message),
                };
                match request.send().await {
                    Ok(response) => check_dufs_response(response, "上传文件").await.map(|_| ()),
                    Err(error) => Err((
                        StatusCode::BAD_GATEWAY,
                        format!("上传文件到 {safe_relative} 失败：{error}"),
                    )),
                }
            }
            "local" => {
                let destination = state.resolve_local_root(&source).join(&safe_relative);
                if let Some(parent) = destination.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                fs::write(&destination, &bytes).map_err(|error| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("保存文件失败：{error}"),
                    )
                })
            }
            other => Err((
                StatusCode::BAD_REQUEST,
                format!("当前 Worker 暂不支持 {other} 驱动上传文件。"),
            )),
        };
        match write_result {
            Ok(()) => {
                state
                    .record_audit(
                        Some(&source),
                        operator_id,
                        "upload",
                        &safe_relative,
                        "",
                        written,
                        true,
                        "",
                    )
                    .await;
                uploaded_items.push(json!({
                    "name": file_name,
                    "path": safe_relative,
                    "size_bytes": written,
                    "public_url": build_public_url(&public_prefix, &safe_relative).unwrap_or_default()
                }));
            }
            Err((status, message)) => {
                state
                    .record_audit(
                        Some(&source),
                        operator_id,
                        "upload",
                        &safe_relative,
                        "",
                        0,
                        false,
                        &message,
                    )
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
    Path(source_id): Path<i64>,
    Query(query): Query<EntryQuery>,
) -> Response {
    let source = match fetch_source_by_id(&state.pool, source_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    if !source.enabled {
        return error_response(StatusCode::FORBIDDEN, "该文件源已停用。");
    }
    let archive = matches!(
        query.archive.as_deref().unwrap_or("").to_ascii_lowercase().as_str(),
        "1" | "true" | "yes"
    );
    let inline = matches!(
        query.inline.as_deref().unwrap_or("").to_ascii_lowercase().as_str(),
        "1" | "true" | "yes"
    );
    let relative = match normalize_relative_path(query.path.as_deref().unwrap_or("")) {
        Ok(value) if !value.is_empty() || archive => value,
        Ok(_) => return error_response(StatusCode::BAD_REQUEST, "文件路径不能为空。"),
        Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
    };
    let base_name = relative.rsplit('/').next().filter(|value| !value.is_empty()).unwrap_or("root");
    let file_name = if archive {
        format!("{base_name}.zip")
    } else {
        base_name.to_string()
    };

    let (bytes, content_type) = match source.driver.as_str() {
        "dufs" => {
            let url = match build_dufs_url(&source.base_url, &source.root_path, &relative, archive) {
                Ok(value) => value,
                Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
            };
            let mut request = state.http_client.get(&url);
            if archive {
                request = request.query(&[("zip", "")]);
            }
            let request = match apply_dufs_auth(&state, &source, request).await {
                Ok(builder) => builder,
                Err((status, message)) => return error_response(status, message),
            };
            let response = match request.send().await {
                Ok(result) => result,
                Err(error) => {
                    return error_response(
                        StatusCode::BAD_GATEWAY,
                        format!("下载文件失败：{error}"),
                    );
                }
            };
            let response = match check_dufs_response(response, "下载文件").await {
                Ok(ok_response) => ok_response,
                Err((status, message)) => return error_response(status, message),
            };
            let header_type = if archive {
                "application/zip".to_string()
            } else {
                response
                    .headers()
                    .get(header::CONTENT_TYPE)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_string)
                    .unwrap_or_else(|| guess_content_type(&file_name))
            };
            let data = match response.bytes().await {
                Ok(value) => value.to_vec(),
                Err(error) => {
                    return error_response(
                        StatusCode::BAD_GATEWAY,
                        format!("读取下载内容失败：{error}"),
                    );
                }
            };
            (data, header_type)
        }
        "local" => {
            let file_path = state.resolve_local_root(&source).join(&relative);
            match fs::read(&file_path) {
                Ok(data) => (data, guess_content_type(&file_name)),
                Err(_) => return error_response(StatusCode::NOT_FOUND, "目标文件不存在。"),
            }
        }
        other => {
            return error_response(
                StatusCode::BAD_REQUEST,
                format!("当前 Worker 暂不支持 {other} 驱动下载文件。"),
            );
        }
    };

    let mut response_headers = HeaderMap::new();
    if let Ok(value) = HeaderValue::from_str(&content_type) {
        response_headers.insert(header::CONTENT_TYPE, value);
    }
    let disposition = if inline && !archive {
        "inline"
    } else {
        "attachment"
    };
    let encoded_name = percent_encode_segment(&file_name);
    if let Ok(value) = HeaderValue::from_str(&format!(
        "{disposition}; filename=\"{encoded_name}\"; filename*=UTF-8''{encoded_name}"
    )) {
        response_headers.insert(header::CONTENT_DISPOSITION, value);
    }
    if file_name.to_ascii_lowercase().ends_with(".html")
        || file_name.to_ascii_lowercase().ends_with(".htm")
    {
        response_headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("sandbox allow-scripts"),
        );
    }
    (StatusCode::OK, response_headers, bytes).into_response()
}

async fn read_text_content(
    State(state): State<Arc<FileCenterState>>,
    Path(source_id): Path<i64>,
    Query(query): Query<EntryQuery>,
) -> Response {
    let source = match fetch_source_by_id(&state.pool, source_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    if !source.enabled {
        return error_response(StatusCode::FORBIDDEN, "该文件源已停用。");
    }
    let relative = match normalize_relative_path(query.path.as_deref().unwrap_or("")) {
        Ok(value) if !value.is_empty() => value,
        Ok(_) => return error_response(StatusCode::BAD_REQUEST, "文件路径不能为空。"),
        Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
    };
    let public_prefix = source.effective_public_prefix();
    let content = match source.driver.as_str() {
        "dufs" => {
            let url = match build_dufs_url(&source.base_url, &source.root_path, &relative, false) {
                Ok(value) => value,
                Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
            };
            let request = state.http_client.get(&url);
            let request = match apply_dufs_auth(&state, &source, request).await {
                Ok(builder) => builder,
                Err((status, message)) => return error_response(status, message),
            };
            let response = match request.send().await {
                Ok(result) => result,
                Err(error) => {
                    return error_response(
                        StatusCode::BAD_GATEWAY,
                        format!("读取文件失败：{error}"),
                    );
                }
            };
            let response = match check_dufs_response(response, "读取文件").await {
                Ok(ok_response) => ok_response,
                Err((status, message)) => return error_response(status, message),
            };
            match response.text().await {
                Ok(text) => text,
                Err(error) => {
                    return error_response(
                        StatusCode::BAD_GATEWAY,
                        format!("解析文本内容失败：{error}"),
                    );
                }
            }
        }
        "local" => {
            let file_path = state.resolve_local_root(&source).join(&relative);
            match fs::read_to_string(&file_path) {
                Ok(text) => text,
                Err(_) => {
                    return error_response(
                        StatusCode::NOT_FOUND,
                        "读取文本文件失败或文件不存在。",
                    );
                }
            }
        }
        other => {
            return error_response(
                StatusCode::BAD_REQUEST,
                format!("当前 Worker 暂不支持 {other} 驱动读取文本。"),
            );
        }
    };
    Json(json!({
        "path": relative,
        "content": content,
        "public_url": build_public_url(&public_prefix, &relative).unwrap_or_default()
    }))
    .into_response()
}

#[derive(Deserialize)]
struct WriteContentPayload {
    path: String,
    content: String,
}

async fn write_text_content(
    State(state): State<Arc<FileCenterState>>,
    headers: HeaderMap,
    Path(source_id): Path<i64>,
    Json(payload): Json<WriteContentPayload>,
) -> Response {
    let operator_id = caller_user_id(&headers);
    let source = match fetch_source_by_id(&state.pool, source_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    if !source.enabled || !source.allow_write {
        return error_response(StatusCode::FORBIDDEN, "当前文件源未开启写入权限。");
    }
    let relative = match normalize_relative_path(&payload.path) {
        Ok(value) if !value.is_empty() => value,
        Ok(_) => return error_response(StatusCode::BAD_REQUEST, "文件路径不能为空。"),
        Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
    };
    let size = payload.content.len() as i64;
    let result = match source.driver.as_str() {
        "dufs" => {
            let url = match build_dufs_url(&source.base_url, &source.root_path, &relative, false) {
                Ok(value) => value,
                Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
            };
            let request = state
                .http_client
                .put(&url)
                .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
                .body(payload.content.into_bytes());
            let request = match apply_dufs_auth(&state, &source, request).await {
                Ok(builder) => builder,
                Err((status, message)) => return error_response(status, message),
            };
            match request.send().await {
                Ok(response) => check_dufs_response(response, "写入文本文件").await.map(|_| ()),
                Err(error) => Err((
                    StatusCode::BAD_GATEWAY,
                    format!("写入文本文件失败：{error}"),
                )),
            }
        }
        "local" => {
            let destination = state.resolve_local_root(&source).join(&relative);
            if let Some(parent) = destination.parent() {
                let _ = fs::create_dir_all(parent);
            }
            fs::write(&destination, payload.content.as_bytes()).map_err(|error| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("写入文本文件失败：{error}"),
                )
            })
        }
        other => Err((
            StatusCode::BAD_REQUEST,
            format!("当前 Worker 暂不支持 {other} 驱动写入文本。"),
        )),
    };
    match result {
        Ok(()) => {
            state
                .record_audit(
                    Some(&source),
                    operator_id,
                    "edit",
                    &relative,
                    "",
                    size,
                    true,
                    "",
                )
                .await;
            Json(json!({ "ok": true, "path": relative, "size_bytes": size })).into_response()
        }
        Err((status, message)) => {
            state
                .record_audit(
                    Some(&source),
                    operator_id,
                    "edit",
                    &relative,
                    "",
                    0,
                    false,
                    &message,
                )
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
    let operator_id = caller_user_id(&headers);
    let source = match fetch_source_by_id(&state.pool, source_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    if !source.enabled || !source.allow_write {
        return error_response(StatusCode::FORBIDDEN, "当前文件源未开启写入权限。");
    }
    let source_relative = match normalize_relative_path(&payload.source_path) {
        Ok(value) if !value.is_empty() => value,
        Ok(_) => return error_response(StatusCode::BAD_REQUEST, "源路径不能为空。"),
        Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
    };
    let target_relative = match normalize_relative_path(&payload.target_path) {
        Ok(value) if !value.is_empty() => value,
        Ok(_) => return error_response(StatusCode::BAD_REQUEST, "目标路径不能为空。"),
        Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
    };
    let result = match source.driver.as_str() {
        "dufs" => {
            let source_url = match build_dufs_url(
                &source.base_url,
                &source.root_path,
                &source_relative,
                false,
            ) {
                Ok(value) => value,
                Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
            };
            let target_url = match build_dufs_url(
                &source.base_url,
                &source.root_path,
                &target_relative,
                false,
            ) {
                Ok(value) => value,
                Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
            };
            let method = Method::from_bytes(b"MOVE").unwrap();
            let request = state
                .http_client
                .request(method, &source_url)
                .header("Destination", target_url)
                .header("Overwrite", "T");
            let request = match apply_dufs_auth(&state, &source, request).await {
                Ok(builder) => builder,
                Err((status, message)) => return error_response(status, message),
            };
            match request.send().await {
                Ok(response) => check_dufs_response(response, "移动或重命名").await.map(|_| ()),
                Err(error) => Err((
                    StatusCode::BAD_GATEWAY,
                    format!("移动或重命名失败：{error}"),
                )),
            }
        }
        "local" => {
            let root = state.resolve_local_root(&source);
            let source_absolute = root.join(&source_relative);
            let target_absolute = root.join(&target_relative);
            if let Some(parent) = target_absolute.parent() {
                let _ = fs::create_dir_all(parent);
            }
            fs::rename(&source_absolute, &target_absolute)
                .map_err(|error| (StatusCode::BAD_REQUEST, format!("移动文件失败：{error}")))
        }
        other => Err((
            StatusCode::BAD_REQUEST,
            format!("当前 Worker 暂不支持 {other} 驱动移动文件。"),
        )),
    };
    match result {
        Ok(()) => {
            state
                .record_audit(
                    Some(&source),
                    operator_id,
                    "move",
                    &source_relative,
                    &target_relative,
                    0,
                    true,
                    "",
                )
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
                .record_audit(
                    Some(&source),
                    operator_id,
                    "move",
                    &source_relative,
                    &target_relative,
                    0,
                    false,
                    &message,
                )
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
) -> Response {
    let operator_id = caller_user_id(&headers);
    let source = match fetch_source_by_id(&state.pool, source_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    if !source.enabled || !source.allow_delete {
        return error_response(StatusCode::FORBIDDEN, "当前文件源未开启删除权限。");
    }
    let relative = match normalize_relative_path(query.path.as_deref().unwrap_or("")) {
        Ok(value) if !value.is_empty() => value,
        Ok(_) => return error_response(StatusCode::BAD_REQUEST, "删除路径不能为空。"),
        Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
    };
    let result = match source.driver.as_str() {
        "dufs" => {
            let url = match build_dufs_url(&source.base_url, &source.root_path, &relative, false) {
                Ok(value) => value,
                Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
            };
            let request = state.http_client.delete(&url);
            let request = match apply_dufs_auth(&state, &source, request).await {
                Ok(builder) => builder,
                Err((status, message)) => return error_response(status, message),
            };
            match request.send().await {
                Ok(response) if response.status() == reqwest::StatusCode::NOT_FOUND => Ok(()),
                Ok(response) => check_dufs_response(response, "删除").await.map(|_| ()),
                Err(error) => Err((
                    StatusCode::BAD_GATEWAY,
                    format!("删除目标失败：{error}"),
                )),
            }
        }
        "local" => {
            let target = state.resolve_local_root(&source).join(&relative);
            let removed = if target.is_dir() {
                fs::remove_dir_all(&target)
            } else {
                fs::remove_file(&target)
            };
            removed.map_err(|error| (StatusCode::BAD_REQUEST, format!("删除失败：{error}")))
        }
        other => Err((
            StatusCode::BAD_REQUEST,
            format!("当前 Worker 暂不支持 {other} 驱动删除文件。"),
        )),
    };
    match result {
        Ok(()) => {
            state
                .record_audit(
                    Some(&source),
                    operator_id,
                    "delete",
                    &relative,
                    "",
                    0,
                    true,
                    "",
                )
                .await;
            Json(json!({ "ok": true, "path": relative })).into_response()
        }
        Err((status, message)) => {
            state
                .record_audit(
                    Some(&source),
                    operator_id,
                    "delete",
                    &relative,
                    "",
                    0,
                    false,
                    &message,
                )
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
    Query(query): Query<AuditLogQuery>,
) -> Response {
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
    let inputs = body.get("inputs").cloned().unwrap_or_else(|| json!({}));
    let source_slug = inputs.get("source_slug").and_then(Value::as_str);
    let source = match fetch_source_by_slug_or_default(&state.pool, source_slug).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    match component_code.as_str() {
        "file_center_list" => {
            let path = inputs
                .get("relative_path")
                .or_else(|| inputs.get("path"))
                .and_then(Value::as_str)
                .map(str::to_string);
            list_entries(
                State(state),
                Path(source.id),
                Query(EntryQuery {
                    path,
                    search: None,
                    page: None,
                    page_size: None,
                    archive: None,
                    inline: None,
                }),
            )
            .await
        }
        "file_center_upload" => {
            let path = inputs
                .get("relative_path")
                .or_else(|| inputs.get("path"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let content = inputs
                .get("content")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            write_text_content(
                State(state),
                headers,
                Path(source.id),
                Json(WriteContentPayload { path, content }),
            )
            .await
        }
        "file_center_download" => {
            let path = inputs
                .get("relative_path")
                .or_else(|| inputs.get("path"))
                .and_then(Value::as_str)
                .map(str::to_string);
            read_text_content(
                State(state),
                Path(source.id),
                Query(EntryQuery {
                    path,
                    search: None,
                    page: None,
                    page_size: None,
                    archive: None,
                    inline: None,
                }),
            )
            .await
        }
        other => error_response(StatusCode::NOT_FOUND, format!("未知文件中心组件：{other}")),
    }
}

async fn internal_call_mcp(
    State(state): State<Arc<FileCenterState>>,
    Path(tool_name): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let arguments = body.get("arguments").cloned().unwrap_or_else(|| json!({}));
    let source_slug = arguments
        .get("source_slug")
        .or_else(|| arguments.get("source"))
        .and_then(Value::as_str);
    let source = match fetch_source_by_slug_or_default(&state.pool, source_slug).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    let path = arguments
        .get("path")
        .and_then(Value::as_str)
        .map(str::to_string);
    match tool_name.as_str() {
        "file_center_list" => {
            let search = arguments
                .get("search")
                .and_then(Value::as_str)
                .map(str::to_string);
            list_entries(
                State(state),
                Path(source.id),
                Query(EntryQuery {
                    path,
                    search,
                    page: None,
                    page_size: None,
                    archive: None,
                    inline: None,
                }),
            )
            .await
        }
        "file_center_read_text" => {
            read_text_content(
                State(state),
                Path(source.id),
                Query(EntryQuery {
                    path,
                    search: None,
                    page: None,
                    page_size: None,
                    archive: None,
                    inline: None,
                }),
            )
            .await
        }
        "file_center_get_url" => {
            let prefix = source.effective_public_prefix();
            match build_public_url(&prefix, path.as_deref().unwrap_or("")) {
                Ok(url) => Json(json!({ "url": url, "source_slug": source.slug })).into_response(),
                Err(message) => error_response(StatusCode::BAD_REQUEST, message),
            }
        }
        other => error_response(StatusCode::NOT_FOUND, format!("未知文件中心 MCP 工具：{other}")),
    }
}

async fn internal_call_service(
    State(state): State<Arc<FileCenterState>>,
    headers: HeaderMap,
    Path(service_name): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let method = body
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let payload = body.get("payload").cloned().unwrap_or_else(|| json!({}));
    match (service_name.as_str(), method) {
        ("file_center.storage", "list_sources") => {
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
        ("file_center.storage", "resolve_source_slug") => {
            let slug = payload.get("source_slug").and_then(Value::as_str);
            match fetch_source_by_slug_or_default(&state.pool, slug).await {
                Ok(source) => Json(json!({ "source_slug": source.slug })).into_response(),
                Err((status, message)) => error_response(status, message),
            }
        }
        ("file_center.storage", "list") => {
            let source = if let Some(source_id) = payload.get("source_id").and_then(Value::as_i64) {
                fetch_source_by_id(&state.pool, source_id).await
            } else {
                fetch_source_by_slug_or_default(
                    &state.pool,
                    payload.get("source_slug").and_then(Value::as_str),
                )
                .await
            };
            let source = match source {
                Ok(record) => record,
                Err((status, message)) => return error_response(status, message),
            };
            let path = payload.get("path").and_then(Value::as_str).map(str::to_string);
            list_entries(
                State(state),
                Path(source.id),
                Query(EntryQuery {
                    path,
                    search: None,
                    page: None,
                    page_size: None,
                    archive: None,
                    inline: None,
                }),
            )
            .await
        }
        ("file_center.storage", "read_text") => {
            let source = if let Some(source_id) = payload.get("source_id").and_then(Value::as_i64) {
                fetch_source_by_id(&state.pool, source_id).await
            } else {
                fetch_source_by_slug_or_default(
                    &state.pool,
                    payload.get("source_slug").and_then(Value::as_str),
                )
                .await
            };
            let source = match source {
                Ok(record) => record,
                Err((status, message)) => return error_response(status, message),
            };
            let path = payload.get("path").and_then(Value::as_str).map(str::to_string);
            read_text_content(
                State(state),
                Path(source.id),
                Query(EntryQuery {
                    path,
                    search: None,
                    page: None,
                    page_size: None,
                    archive: None,
                    inline: None,
                }),
            )
            .await
        }
        ("file_center.storage", "write_text") => {
            let source = if let Some(source_id) = payload.get("source_id").and_then(Value::as_i64) {
                fetch_source_by_id(&state.pool, source_id).await
            } else {
                fetch_source_by_slug_or_default(
                    &state.pool,
                    payload.get("source_slug").and_then(Value::as_str),
                )
                .await
            };
            let source = match source {
                Ok(record) => record,
                Err((status, message)) => return error_response(status, message),
            };
            let path = payload
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let content = payload
                .get("content")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            write_text_content(
                State(state),
                headers,
                Path(source.id),
                Json(WriteContentPayload { path, content }),
            )
            .await
        }
        ("file_center.storage", "presign")
        | ("file_center.storage", "get_url")
        | ("file_center.storage", "get_public_url") => {
            let source = if let Some(source_id) = payload.get("source_id").and_then(Value::as_i64) {
                fetch_source_by_id(&state.pool, source_id).await
            } else {
                fetch_source_by_slug_or_default(
                    &state.pool,
                    payload.get("source_slug").and_then(Value::as_str),
                )
                .await
            };
            let source = match source {
                Ok(record) => record,
                Err((status, message)) => return error_response(status, message),
            };
            let path = payload
                .get("path")
                .or_else(|| payload.get("relative_path"))
                .and_then(Value::as_str)
                .unwrap_or("");
            match build_public_url(&source.effective_public_prefix(), path) {
                Ok(url) => Json(json!({
                    "url": url,
                    "source_id": source.id,
                    "source_slug": source.slug
                }))
                .into_response(),
                Err(message) => error_response(StatusCode::BAD_REQUEST, message),
            }
        }
        _ => error_response(
            StatusCode::NOT_FOUND,
            format!("未知文件中心跨插件服务调用：{service_name}.{method}"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_paths_and_blocks_traversal() {
        assert_eq!(normalize_relative_path("/a/b/c.txt").unwrap(), "a/b/c.txt");
        assert_eq!(normalize_relative_path("a\\b\\./c").unwrap(), "a/b/c");
        assert!(normalize_relative_path("../../secret.txt").is_err());
        assert!(normalize_relative_path("C:\\windows\\system.ini").is_err());
        assert!(normalize_relative_path("bad\0path").is_err());
    }

    #[test]
    fn builds_public_and_dufs_urls() {
        assert_eq!(
            build_public_url("http://dl.gem.io/", "android/dev/app 1.apk").unwrap(),
            "http://dl.gem.io/android/dev/app%201.apk"
        );
        assert_eq!(
            build_dufs_url("http://dl.gem.io/", "/", "build-cache/android", true).unwrap(),
            "http://dl.gem.io/build-cache/android/"
        );
        assert!(build_dufs_url("ftp://dl.gem.io", "/", "", false).is_err());
    }

    #[test]
    fn serializes_source_without_secret_leakage() {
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
    }
}
