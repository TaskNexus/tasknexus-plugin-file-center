use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use axum::{
    Json, Router,
    extract::{Multipart, Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, patch, post},
};
use chrono::{DateTime, Utc};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tower::Layer;
use tower_http::cors::CorsLayer;
use tower_http::normalize_path::{NormalizePath, NormalizePathLayer};

pub const DEFAULT_MAX_TEXT_PREVIEW_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileSourceRecord {
    pub id: i64,
    pub name: String,
    pub slug: String,
    pub driver: String,
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_sftp_port")]
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(skip_serializing)]
    pub secret: String,
    #[serde(default)]
    pub root_path: String,
    #[serde(default)]
    pub public_url_prefix: String,
    #[serde(default = "default_true")]
    pub allow_write: bool,
    #[serde(default = "default_true")]
    pub allow_delete: bool,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub description: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

fn default_sftp_port() -> u16 {
    22
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileAuditLogRecord {
    pub id: i64,
    pub source: i64,
    pub source_slug: String,
    pub action: String,
    pub path: String,
    pub target_path: String,
    pub size_bytes: u64,
    pub succeeded: bool,
    pub error_message: String,
    pub created_at: DateTime<Utc>,
}

pub struct FileCenterState {
    pub data_dir: PathBuf,
    pub sources: DashMap<i64, FileSourceRecord>,
    pub audit_logs: DashMap<i64, FileAuditLogRecord>,
    pub http_client: reqwest::Client,
    next_id: AtomicI64,
}

impl FileCenterState {
    pub fn new(data_dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(&data_dir);
        Self {
            data_dir,
            sources: DashMap::new(),
            audit_logs: DashMap::new(),
            http_client: reqwest::Client::new(),
            next_id: AtomicI64::new(1),
        }
    }

    fn alloc_id(&self) -> i64 {
        self.next_id.fetch_add(1, Ordering::SeqCst)
    }

    fn resolve_local_root(&self, source: &FileSourceRecord) -> PathBuf {
        if !source.root_path.trim().is_empty() {
            PathBuf::from(source.root_path.trim())
        } else {
            self.data_dir.join("storage").join(&source.slug)
        }
    }

    fn record_audit(
        &self,
        source: &FileSourceRecord,
        action: &str,
        path: &str,
        target_path: &str,
        size_bytes: u64,
        succeeded: bool,
        error_message: String,
    ) {
        let id = self.alloc_id();
        self.audit_logs.insert(
            id,
            FileAuditLogRecord {
                id,
                source: source.id,
                source_slug: source.slug.clone(),
                action: action.to_string(),
                path: path.to_string(),
                target_path: target_path.to_string(),
                size_bytes,
                succeeded,
                error_message,
                created_at: Utc::now(),
            },
        );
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

pub fn build_public_url(prefix: &str, raw_path: &str) -> Result<String, String> {
    let base = prefix.trim().trim_end_matches('/');
    let rel = normalize_relative_path(raw_path)?;
    if base.is_empty() {
        return Ok(format!("/{rel}"));
    }
    if rel.is_empty() {
        return Ok(base.to_string());
    }
    Ok(format!("{base}/{rel}"))
}

pub fn build_router(state: Arc<FileCenterState>) -> Router {
    Router::new()
        .route("/_internal/health", get(internal_health))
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
            patch(update_source).delete(delete_source),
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
    Json(json!({ "ok": true, "plugin_id": "file_center", "version": "1.2.1" }))
}

async fn list_sources(State(state): State<Arc<FileCenterState>>) -> Json<Value> {
    let mut items: Vec<FileSourceRecord> =
        state.sources.iter().map(|entry| entry.clone()).collect();
    items.sort_by_key(|item| item.id);
    Json(serde_json::to_value(items).unwrap())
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
    port: u16,
    #[serde(default)]
    username: String,
    #[serde(default)]
    secret: String,
    #[serde(default)]
    root_path: String,
    #[serde(default)]
    public_url_prefix: String,
    #[serde(default = "default_true")]
    allow_write: bool,
    #[serde(default = "default_true")]
    allow_delete: bool,
    #[serde(default)]
    is_default: bool,
    #[serde(default)]
    description: String,
}

fn default_driver() -> String {
    "local".to_string()
}

async fn create_source(
    State(state): State<Arc<FileCenterState>>,
    Json(payload): Json<CreateSourcePayload>,
) -> (StatusCode, Json<Value>) {
    let id = state.alloc_id();
    let slug = if payload.slug.trim().is_empty() {
        format!("files-{id}")
    } else {
        payload.slug
    };
    let now = Utc::now();
    let source = FileSourceRecord {
        id,
        name: payload.name,
        slug,
        driver: payload.driver,
        base_url: payload.base_url,
        host: payload.host,
        port: payload.port,
        username: payload.username,
        secret: payload.secret,
        root_path: payload.root_path,
        public_url_prefix: payload.public_url_prefix,
        allow_write: payload.allow_write,
        allow_delete: payload.allow_delete,
        is_default: payload.is_default,
        enabled: true,
        description: payload.description,
        created_at: now,
        updated_at: now,
    };
    let root = state.resolve_local_root(&source);
    let _ = fs::create_dir_all(root);
    state.sources.insert(id, source.clone());
    (StatusCode::CREATED, Json(serde_json::to_value(source).unwrap()))
}

async fn seed_default_source(State(state): State<Arc<FileCenterState>>) -> (StatusCode, Json<Value>) {
    if let Some(existing) = state.sources.iter().find(|entry| entry.slug == "default-files") {
        return (
            StatusCode::OK,
            Json(json!({ "created": false, "source": existing.clone() })),
        );
    }
    let id = state.alloc_id();
    let now = Utc::now();
    let source = FileSourceRecord {
        id,
        name: "默认本地文件源".to_string(),
        slug: "default-files".to_string(),
        driver: "local".to_string(),
        base_url: String::new(),
        host: String::new(),
        port: 22,
        username: String::new(),
        secret: String::new(),
        root_path: state.data_dir.join("storage").join("default-files").to_string_lossy().to_string(),
        public_url_prefix: "https://files.example.com".to_string(),
        allow_write: true,
        allow_delete: true,
        is_default: true,
        enabled: true,
        description: "通用开源默认本地产物存储目录".to_string(),
        created_at: now,
        updated_at: now,
    };
    let _ = fs::create_dir_all(&source.root_path);
    state.sources.insert(id, source.clone());
    (
        StatusCode::CREATED,
        Json(json!({ "created": true, "source": source })),
    )
}

async fn update_source(
    State(state): State<Arc<FileCenterState>>,
    Path(source_id): Path<i64>,
    Json(payload): Json<Value>,
) -> Response {
    let Some(mut entry) = state.sources.get_mut(&source_id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "文件源不存在" })),
        )
            .into_response();
    };
    if let Some(name) = payload.get("name").and_then(Value::as_str) {
        entry.name = name.to_string();
    }
    if let Some(prefix) = payload.get("public_url_prefix").and_then(Value::as_str) {
        entry.public_url_prefix = prefix.to_string();
    }
    if let Some(enabled) = payload.get("enabled").and_then(Value::as_bool) {
        entry.enabled = enabled;
    }
    entry.updated_at = Utc::now();
    Json(serde_json::to_value(entry.clone()).unwrap()).into_response()
}

async fn delete_source(
    State(state): State<Arc<FileCenterState>>,
    Path(source_id): Path<i64>,
) -> StatusCode {
    state.sources.remove(&source_id);
    StatusCode::NO_CONTENT
}

async fn test_source(
    State(state): State<Arc<FileCenterState>>,
    Path(source_id): Path<i64>,
) -> Response {
    let Some(source) = state.sources.get(&source_id).map(|entry| entry.clone()) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "文件源不存在" })),
        )
            .into_response();
    };
    let root = state.resolve_local_root(&source);
    let _ = fs::create_dir_all(&root);
    let item_count = fs::read_dir(&root)
        .map(|iter| iter.count())
        .unwrap_or(0);
    Json(json!({
        "ok": true,
        "driver": source.driver,
        "item_count": item_count,
        "capabilities": {
            "write": source.allow_write,
            "delete": source.allow_delete
        }
    }))
    .into_response()
}

#[derive(Deserialize)]
struct EntryQuery {
    path: Option<String>,
    search: Option<String>,
}

async fn list_entries(
    State(state): State<Arc<FileCenterState>>,
    Path(source_id): Path<i64>,
    Query(query): Query<EntryQuery>,
) -> Response {
    let Some(source) = state.sources.get(&source_id).map(|entry| entry.clone()) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "文件源不存在" })),
        )
            .into_response();
    };
    let relative = match normalize_relative_path(query.path.as_deref().unwrap_or("")) {
        Ok(value) => value,
        Err(error) => return (StatusCode::BAD_REQUEST, Json(json!({ "detail": error }))).into_response(),
    };
    let dir = state.resolve_local_root(&source).join(&relative);
    let _ = fs::create_dir_all(&dir);
    let search_lower = query
        .search
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    let mut entries = Vec::new();
    if let Ok(read_dir) = fs::read_dir(&dir) {
        for item in read_dir.flatten() {
            let name = item.file_name().to_string_lossy().to_string();
            if !search_lower.is_empty() && !name.to_ascii_lowercase().contains(&search_lower) {
                continue;
            }
            let metadata = item.metadata().ok();
            let is_dir = metadata.as_ref().is_some_and(|meta| meta.is_dir());
            let size_bytes = metadata.as_ref().map(|meta| meta.len()).unwrap_or(0);
            let entry_path = if relative.is_empty() {
                name.clone()
            } else {
                format!("{relative}/{name}")
            };
            entries.push(json!({
                "name": name,
                "path": entry_path,
                "is_dir": is_dir,
                "size_bytes": size_bytes,
                "public_url": build_public_url(&source.public_url_prefix, &entry_path).unwrap_or_default()
            }));
        }
    }
    Json(json!({
        "source": source,
        "path": relative,
        "capabilities": { "write": source.allow_write, "delete": source.allow_delete },
        "entries": entries,
        "pagination": { "total": entries.len(), "page": 1, "page_size": 200 }
    }))
    .into_response()
}

#[derive(Deserialize)]
struct PathPayload {
    path: String,
}

async fn create_dir(
    State(state): State<Arc<FileCenterState>>,
    Path(source_id): Path<i64>,
    Json(payload): Json<PathPayload>,
) -> Response {
    let Some(source) = state.sources.get(&source_id).map(|entry| entry.clone()) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "文件源不存在" })),
        )
            .into_response();
    };
    let relative = match normalize_relative_path(&payload.path) {
        Ok(value) if !value.is_empty() => value,
        Ok(_) => return (StatusCode::BAD_REQUEST, Json(json!({ "detail": "目录路径不能为空" }))).into_response(),
        Err(error) => return (StatusCode::BAD_REQUEST, Json(json!({ "detail": error }))).into_response(),
    };
    let target = state.resolve_local_root(&source).join(&relative);
    if let Err(error) = fs::create_dir_all(&target) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "detail": format!("创建目录失败：{error}") })),
        )
            .into_response();
    }
    state.record_audit(&source, "mkdir", &relative, "", 0, true, String::new());
    (StatusCode::CREATED, Json(json!({ "ok": true, "path": relative }))).into_response()
}

async fn upload_files(
    State(state): State<Arc<FileCenterState>>,
    Path(source_id): Path<i64>,
    mut multipart: Multipart,
) -> Response {
    let Some(source) = state.sources.get(&source_id).map(|entry| entry.clone()) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "文件源不存在" })),
        )
            .into_response();
    };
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
            .unwrap_or("upload.bin")
            .to_string();
        let bytes = match field.bytes().await {
            Ok(data) => data,
            Err(error) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "detail": format!("读取上传文件失败：{error}") })),
                )
                    .into_response();
            }
        };
        let combined = if base_path.trim().is_empty() {
            file_name.clone()
        } else {
            format!("{}/{}", base_path.trim_end_matches('/'), file_name)
        };
        let safe_rel = match normalize_relative_path(&combined) {
            Ok(value) => value,
            Err(error) => return (StatusCode::BAD_REQUEST, Json(json!({ "detail": error }))).into_response(),
        };
        let dest = state.resolve_local_root(&source).join(&safe_rel);
        if let Some(parent) = dest.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Err(error) = fs::write(&dest, &bytes) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "detail": format!("保存文件失败：{error}") })),
            )
                .into_response();
        }
        state.record_audit(
            &source,
            "upload",
            &safe_rel,
            "",
            bytes.len() as u64,
            true,
            String::new(),
        );
        uploaded_items.push(json!({
            "name": file_name,
            "path": safe_rel,
            "size_bytes": bytes.len(),
            "public_url": build_public_url(&source.public_url_prefix, &safe_rel).unwrap_or_default()
        }));
    }
    (StatusCode::CREATED, Json(json!({ "items": uploaded_items }))).into_response()
}

async fn download_file(
    State(state): State<Arc<FileCenterState>>,
    Path(source_id): Path<i64>,
    Query(query): Query<EntryQuery>,
) -> Response {
    let Some(source) = state.sources.get(&source_id).map(|entry| entry.clone()) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "文件源不存在" })),
        )
            .into_response();
    };
    let relative = match normalize_relative_path(query.path.as_deref().unwrap_or("")) {
        Ok(value) if !value.is_empty() => value,
        _ => return (StatusCode::BAD_REQUEST, Json(json!({ "detail": "文件路径非法" }))).into_response(),
    };
    let file_path = state.resolve_local_root(&source).join(&relative);
    match fs::read(&file_path) {
        Ok(bytes) => {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            (StatusCode::OK, headers, bytes).into_response()
        }
        Err(_) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "目标文件不存在" })),
        )
            .into_response(),
    }
}

async fn read_text_content(
    State(state): State<Arc<FileCenterState>>,
    Path(source_id): Path<i64>,
    Query(query): Query<EntryQuery>,
) -> Response {
    let Some(source) = state.sources.get(&source_id).map(|entry| entry.clone()) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "文件源不存在" })),
        )
            .into_response();
    };
    let relative = match normalize_relative_path(query.path.as_deref().unwrap_or("")) {
        Ok(value) if !value.is_empty() => value,
        Err(error) => return (StatusCode::BAD_REQUEST, Json(json!({ "detail": error }))).into_response(),
        _ => return (StatusCode::BAD_REQUEST, Json(json!({ "detail": "文件路径不能为空" }))).into_response(),
    };
    let file_path = state.resolve_local_root(&source).join(&relative);
    match fs::read_to_string(&file_path) {
        Ok(content) => Json(json!({
            "path": relative,
            "content": content,
            "public_url": build_public_url(&source.public_url_prefix, &relative).unwrap_or_default()
        }))
        .into_response(),
        Err(_) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "读取文本文件失败或文件不存在" })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct WriteContentPayload {
    path: String,
    content: String,
}

async fn write_text_content(
    State(state): State<Arc<FileCenterState>>,
    Path(source_id): Path<i64>,
    Json(payload): Json<WriteContentPayload>,
) -> Response {
    let Some(source) = state.sources.get(&source_id).map(|entry| entry.clone()) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "文件源不存在" })),
        )
            .into_response();
    };
    let relative = match normalize_relative_path(&payload.path) {
        Ok(value) if !value.is_empty() => value,
        Err(error) => return (StatusCode::BAD_REQUEST, Json(json!({ "detail": error }))).into_response(),
        _ => return (StatusCode::BAD_REQUEST, Json(json!({ "detail": "文件路径不能为空" }))).into_response(),
    };
    let dest = state.resolve_local_root(&source).join(&relative);
    if let Some(parent) = dest.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let size = payload.content.len() as u64;
    if let Err(error) = fs::write(&dest, payload.content.as_bytes()) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "detail": format!("写入文本文件失败：{error}") })),
        )
            .into_response();
    }
    state.record_audit(&source, "edit", &relative, "", size, true, String::new());
    Json(json!({ "ok": true, "path": relative, "size_bytes": size })).into_response()
}

#[derive(Deserialize)]
struct MovePayload {
    source_path: String,
    target_path: String,
}

async fn move_entry(
    State(state): State<Arc<FileCenterState>>,
    Path(source_id): Path<i64>,
    Json(payload): Json<MovePayload>,
) -> Response {
    let Some(source) = state.sources.get(&source_id).map(|entry| entry.clone()) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "文件源不存在" })),
        )
            .into_response();
    };
    let src_rel = match normalize_relative_path(&payload.source_path) {
        Ok(value) if !value.is_empty() => value,
        Err(error) => return (StatusCode::BAD_REQUEST, Json(json!({ "detail": error }))).into_response(),
        _ => return (StatusCode::BAD_REQUEST, Json(json!({ "detail": "源路径不能为空" }))).into_response(),
    };
    let dst_rel = match normalize_relative_path(&payload.target_path) {
        Ok(value) if !value.is_empty() => value,
        Err(error) => return (StatusCode::BAD_REQUEST, Json(json!({ "detail": error }))).into_response(),
        _ => return (StatusCode::BAD_REQUEST, Json(json!({ "detail": "目标路径不能为空" }))).into_response(),
    };
    let root = state.resolve_local_root(&source);
    let src_abs = root.join(&src_rel);
    let dst_abs = root.join(&dst_rel);
    if let Some(parent) = dst_abs.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Err(error) = fs::rename(&src_abs, &dst_abs) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "detail": format!("移动文件失败：{error}") })),
        )
            .into_response();
    }
    state.record_audit(&source, "move", &src_rel, &dst_rel, 0, true, String::new());
    Json(json!({ "ok": true, "source_path": src_rel, "target_path": dst_rel })).into_response()
}

async fn delete_entry(
    State(state): State<Arc<FileCenterState>>,
    Path(source_id): Path<i64>,
    Query(query): Query<EntryQuery>,
) -> Response {
    let Some(source) = state.sources.get(&source_id).map(|entry| entry.clone()) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "文件源不存在" })),
        )
            .into_response();
    };
    let relative = match normalize_relative_path(query.path.as_deref().unwrap_or("")) {
        Ok(value) if !value.is_empty() => value,
        Err(error) => return (StatusCode::BAD_REQUEST, Json(json!({ "detail": error }))).into_response(),
        _ => return (StatusCode::BAD_REQUEST, Json(json!({ "detail": "删除路径不能为空" }))).into_response(),
    };
    let target = state.resolve_local_root(&source).join(&relative);
    let removed = if target.is_dir() {
        fs::remove_dir_all(&target)
    } else {
        fs::remove_file(&target)
    };
    if let Err(error) = removed {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "detail": format!("删除失败：{error}") })),
        )
            .into_response();
    }
    state.record_audit(&source, "delete", &relative, "", 0, true, String::new());
    Json(json!({ "ok": true, "path": relative })).into_response()
}

async fn list_audit_logs(State(state): State<Arc<FileCenterState>>) -> Json<Value> {
    let mut items: Vec<FileAuditLogRecord> = state
        .audit_logs
        .iter()
        .map(|entry| entry.clone())
        .collect();
    items.sort_by(|left, right| right.id.cmp(&left.id));
    items.truncate(100);
    Json(serde_json::to_value(items).unwrap())
}

fn default_source_id(state: &FileCenterState) -> Option<i64> {
    state
        .sources
        .iter()
        .find(|entry| entry.is_default)
        .or_else(|| state.sources.iter().next())
        .map(|entry| entry.id)
}

async fn internal_execute_component(
    State(state): State<Arc<FileCenterState>>,
    Path(component_code): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let inputs = body.get("inputs").cloned().unwrap_or_else(|| json!({}));
    let Some(source_id) = default_source_id(&state) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "尚未配置文件中心存储源" })),
        )
            .into_response();
    };
    match component_code.as_str() {
        "file_center_list" => {
            let path = inputs
                .get("relative_path")
                .and_then(Value::as_str)
                .map(str::to_string);
            list_entries(
                State(state),
                Path(source_id),
                Query(EntryQuery { path, search: None }),
            )
            .await
        }
        "file_center_upload" => {
            let path = inputs
                .get("relative_path")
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
                Path(source_id),
                Json(WriteContentPayload { path, content }),
            )
            .await
        }
        "file_center_download" => {
            let path = inputs
                .get("relative_path")
                .and_then(Value::as_str)
                .map(str::to_string);
            read_text_content(
                State(state),
                Path(source_id),
                Query(EntryQuery { path, search: None }),
            )
            .await
        }
        other => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("未知文件中心组件：{other}") })),
        )
            .into_response(),
    }
}

async fn internal_call_mcp(
    State(state): State<Arc<FileCenterState>>,
    Path(tool_name): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let arguments = body.get("arguments").cloned().unwrap_or_else(|| json!({}));
    let Some(source_id) = default_source_id(&state) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "尚未配置文件中心存储源" })),
        )
            .into_response();
    };
    let path = arguments
        .get("path")
        .and_then(Value::as_str)
        .map(str::to_string);
    match tool_name.as_str() {
        "file_center_list" => {
            list_entries(
                State(state),
                Path(source_id),
                Query(EntryQuery { path, search: None }),
            )
            .await
        }
        "file_center_read_text" => {
            read_text_content(
                State(state),
                Path(source_id),
                Query(EntryQuery { path, search: None }),
            )
            .await
        }
        "file_center_get_url" => {
            let source = state.sources.get(&source_id).unwrap();
            match build_public_url(&source.public_url_prefix, path.as_deref().unwrap_or("")) {
                Ok(url) => Json(json!({ "url": url })).into_response(),
                Err(error) => (StatusCode::BAD_REQUEST, Json(json!({ "error": error }))).into_response(),
            }
        }
        other => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("未知文件中心 MCP 工具：{other}") })),
        )
            .into_response(),
    }
}

async fn internal_call_service(
    State(state): State<Arc<FileCenterState>>,
    Path(service_name): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let method = body
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let payload = body.get("payload").cloned().unwrap_or_else(|| json!({}));
    match (service_name.as_str(), method) {
        ("file_center.storage", "list_sources") => list_sources(State(state)).await.into_response(),
        ("file_center.storage", "list") => {
            let source_id = payload
                .get("source_id")
                .and_then(Value::as_i64)
                .or_else(|| default_source_id(&state));
            let Some(source_id) = source_id else {
                return Json(json!({ "entries": [] })).into_response();
            };
            let path = payload
                .get("path")
                .and_then(Value::as_str)
                .map(str::to_string);
            list_entries(
                State(state),
                Path(source_id),
                Query(EntryQuery { path, search: None }),
            )
            .await
        }
        ("file_center.storage", "read_text") => {
            let Some(source_id) = payload
                .get("source_id")
                .and_then(Value::as_i64)
                .or_else(|| default_source_id(&state))
            else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "尚未配置文件中心存储源" })),
                )
                    .into_response();
            };
            let path = payload
                .get("path")
                .and_then(Value::as_str)
                .map(str::to_string);
            read_text_content(
                State(state),
                Path(source_id),
                Query(EntryQuery { path, search: None }),
            )
            .await
        }
        ("file_center.storage", "write_text") => {
            let Some(source_id) = payload
                .get("source_id")
                .and_then(Value::as_i64)
                .or_else(|| default_source_id(&state))
            else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "尚未配置文件中心存储源" })),
                )
                    .into_response();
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
                Path(source_id),
                Json(WriteContentPayload { path, content }),
            )
            .await
        }
        ("file_center.storage", "presign") | ("file_center.storage", "get_url") => {
            let Some(source_id) = payload
                .get("source_id")
                .and_then(Value::as_i64)
                .or_else(|| default_source_id(&state))
            else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "尚未配置文件中心存储源" })),
                )
                    .into_response();
            };
            let Some(source) = state.sources.get(&source_id) else {
                return (
                    StatusCode::NOT_FOUND,
                    Json(json!({ "error": "文件源不存在" })),
                )
                    .into_response();
            };
            let path = payload.get("path").and_then(Value::as_str).unwrap_or("");
            match build_public_url(&source.public_url_prefix, path) {
                Ok(url) => Json(json!({ "url": url, "source_id": source_id })).into_response(),
                Err(error) => {
                    (StatusCode::BAD_REQUEST, Json(json!({ "error": error }))).into_response()
                }
            }
        }
        _ => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("未知文件中心跨插件服务调用：{service_name}.{method}") })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    #[tokio::test]
    async fn manages_real_local_files_and_blocks_traversal() {
        let temp_dir = std::env::temp_dir().join(format!("fc_test_{}", uuid::Uuid::now_v7()));
        let state = Arc::new(FileCenterState::new(temp_dir.clone()));
        let service = build_service(state);

        let seed_res = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/file-center/sources/seed-default/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(seed_res.status(), StatusCode::CREATED);
        let seed_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(seed_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let source_id = seed_json["source"]["id"].as_i64().unwrap();

        let write_res = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/api/file-center/sources/{source_id}/content/"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({ "path": "releases/notes.txt", "content": "v1.0 ok" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(write_res.status(), StatusCode::OK);

        let read_res = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!(
                        "/api/file-center/sources/{source_id}/content/?path=releases/notes.txt"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(read_res.status(), StatusCode::OK);
        let read_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(read_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(read_json["content"], json!("v1.0 ok"));

        let blocked = service
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!(
                        "/api/file-center/sources/{source_id}/content/?path=../../secret.txt"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(blocked.status(), StatusCode::BAD_REQUEST);

        let _ = fs::remove_dir_all(&temp_dir);
    }
}
