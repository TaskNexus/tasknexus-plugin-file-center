pub mod dufs;
pub mod local;
pub mod sftp;

use axum::{body::Body, extract::multipart::Field, http::StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    FileCenterState, FileSourceRow,
    path::{MAX_TEXT_EDIT_BYTES, normalize_relative_path},
};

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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileStatInfo {
    pub exists: bool,
    pub is_dir: bool,
    pub size: u64,
    pub mtime_ms: i64,
    pub content_type: String,
    pub public_url: String,
}

#[derive(Debug)]
pub struct ListingResult {
    pub path: String,
    pub capabilities: Value,
    pub entries: Vec<FileEntryItem>,
}

pub struct StreamDownload {
    pub body: Body,
    pub content_type: String,
    pub content_length: Option<u64>,
    pub file_name: String,
}

pub async fn test_connection(
    state: &FileCenterState,
    source: &FileSourceRow,
) -> Result<Value, (StatusCode, String)> {
    match source.driver.as_str() {
        "dufs" => dufs::test_connection(state, source).await,
        "local" => {
            let root = local::resolve_local_root(&state.data_dir, source)?;
            local::test_connection(&root)
        }
        "sftp" => sftp::test_connection(state, source).await,
        other => Err((
            StatusCode::BAD_REQUEST,
            format!("不支持的文件源驱动类型：{other}"),
        )),
    }
}

pub async fn list_directory(
    state: &FileCenterState,
    source: &FileSourceRow,
    raw_path: &str,
    search: &str,
) -> Result<ListingResult, (StatusCode, String)> {
    let public_prefix = source.effective_public_prefix();
    let mut listing = match source.driver.as_str() {
        "dufs" => dufs::list_directory(state, source, &public_prefix, raw_path, search).await?,
        "local" => {
            let root = local::resolve_local_root(&state.data_dir, source)?;
            local::list_directory(&root, &public_prefix, raw_path, search)?
        }
        "sftp" => sftp::list_directory(state, source, &public_prefix, raw_path, search).await?,
        other => {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("不支持的文件源驱动类型：{other}"),
            ));
        }
    };
    listing.entries.sort_by(|left, right| {
        (!left.is_dir)
            .cmp(&(!right.is_dir))
            .then_with(|| left.name.to_ascii_lowercase().cmp(&right.name.to_ascii_lowercase()))
    });
    Ok(listing)
}

pub async fn create_directory(
    state: &FileCenterState,
    source: &FileSourceRow,
    relative_path: &str,
) -> Result<(), (StatusCode, String)> {
    let clean_path = normalize_relative_path(relative_path, false)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    match source.driver.as_str() {
        "dufs" => dufs::create_directory(state, source, &clean_path).await,
        "local" => {
            let root = local::resolve_local_root(&state.data_dir, source)?;
            local::create_directory(&root, &clean_path)
        }
        "sftp" => sftp::create_directory(state, source, &clean_path).await,
        other => Err((
            StatusCode::BAD_REQUEST,
            format!("不支持的文件源驱动类型：{other}"),
        )),
    }
}

pub async fn upload_multipart_field(
    state: &FileCenterState,
    source: &FileSourceRow,
    relative_path: &str,
    content_type: &str,
    field: Field<'_>,
) -> Result<u64, (StatusCode, String)> {
    let clean_path = normalize_relative_path(relative_path, false)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    match source.driver.as_str() {
        "dufs" => dufs::upload_multipart_field(state, source, &clean_path, content_type, field).await,
        "local" => {
            let root = local::resolve_local_root(&state.data_dir, source)?;
            local::upload_multipart_field(&root, &clean_path, field).await
        }
        "sftp" => sftp::upload_multipart_field(state, source, &clean_path, field).await,
        other => Err((
            StatusCode::BAD_REQUEST,
            format!("不支持的文件源驱动类型：{other}"),
        )),
    }
}

pub async fn upload_bytes(
    state: &FileCenterState,
    source: &FileSourceRow,
    relative_path: &str,
    payload: Vec<u8>,
    content_type: &str,
) -> Result<u64, (StatusCode, String)> {
    let clean_path = normalize_relative_path(relative_path, false)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    match source.driver.as_str() {
        "dufs" => dufs::upload_bytes(state, source, &clean_path, payload, content_type).await,
        "local" => {
            let root = local::resolve_local_root(&state.data_dir, source)?;
            local::upload_bytes(&root, &clean_path, &payload).await
        }
        "sftp" => sftp::upload_bytes(state, source, &clean_path, &payload).await,
        other => Err((
            StatusCode::BAD_REQUEST,
            format!("不支持的文件源驱动类型：{other}"),
        )),
    }
}

pub async fn upload_file_path(
    state: &FileCenterState,
    source: &FileSourceRow,
    relative_path: &str,
    local_file_path: &std::path::Path,
    content_type: &str,
) -> Result<u64, (StatusCode, String)> {
    let clean_path = normalize_relative_path(relative_path, false)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    match source.driver.as_str() {
        "dufs" => {
            dufs::upload_file_path(state, source, &clean_path, local_file_path, content_type).await
        }
        "local" => {
            let root = local::resolve_local_root(&state.data_dir, source)?;
            local::upload_file_path(&root, &clean_path, local_file_path).await
        }
        "sftp" => sftp::upload_file_path(state, source, &clean_path, local_file_path).await,
        other => Err((
            StatusCode::BAD_REQUEST,
            format!("不支持的文件源驱动类型：{other}"),
        )),
    }
}

pub async fn download_stream(
    state: &FileCenterState,
    source: &FileSourceRow,
    raw_path: &str,
    archive: bool,
) -> Result<StreamDownload, (StatusCode, String)> {
    match source.driver.as_str() {
        "dufs" => dufs::download_stream(state, source, raw_path, archive).await,
        "local" => {
            let root = local::resolve_local_root(&state.data_dir, source)?;
            local::download_stream(&root, raw_path, archive).await
        }
        "sftp" => sftp::download_stream(state, source, raw_path, archive).await,
        other => Err((
            StatusCode::BAD_REQUEST,
            format!("不支持的文件源驱动类型：{other}"),
        )),
    }
}

pub async fn read_bytes(
    state: &FileCenterState,
    source: &FileSourceRow,
    relative_path: &str,
    max_bytes: Option<usize>,
) -> Result<Vec<u8>, (StatusCode, String)> {
    let clean_path = normalize_relative_path(relative_path, false)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    match source.driver.as_str() {
        "dufs" => dufs::read_bytes(state, source, &clean_path, max_bytes).await,
        "local" => {
            let root = local::resolve_local_root(&state.data_dir, source)?;
            local::read_bytes(&root, &clean_path, max_bytes).await
        }
        "sftp" => sftp::read_bytes(state, source, &clean_path, max_bytes).await,
        other => Err((
            StatusCode::BAD_REQUEST,
            format!("不支持的文件源驱动类型：{other}"),
        )),
    }
}

pub fn decode_utf8_text_checked(
    raw_bytes: Vec<u8>,
    max_bytes: usize,
) -> Result<String, (StatusCode, String)> {
    if raw_bytes.len() > max_bytes {
        let limit_mb = max_bytes / (1024 * 1024);
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("文件体积超过在线编辑上限（{limit_mb} MB），请下载后查看。"),
        ));
    }
    String::from_utf8(raw_bytes).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "当前文件不是 UTF-8 文本格式，无法在线编辑。".to_string(),
        )
    })
}

pub fn validate_text_write_size(content: &str, max_bytes: usize) -> Result<(), (StatusCode, String)> {
    if content.len() > max_bytes {
        let limit_mb = max_bytes / (1024 * 1024);
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("保存内容超过在线编辑上限（{limit_mb} MB）。"),
        ));
    }
    Ok(())
}

pub async fn read_text(
    state: &FileCenterState,
    source: &FileSourceRow,
    relative_path: &str,
) -> Result<String, (StatusCode, String)> {
    let raw_bytes = read_bytes(state, source, relative_path, Some(MAX_TEXT_EDIT_BYTES + 1)).await?;
    decode_utf8_text_checked(raw_bytes, MAX_TEXT_EDIT_BYTES)
}

pub async fn write_text(
    state: &FileCenterState,
    source: &FileSourceRow,
    relative_path: &str,
    content: String,
) -> Result<u64, (StatusCode, String)> {
    validate_text_write_size(&content, MAX_TEXT_EDIT_BYTES)?;
    upload_bytes(
        state,
        source,
        relative_path,
        content.into_bytes(),
        "text/plain; charset=utf-8",
    )
    .await
}

pub async fn move_entry(
    state: &FileCenterState,
    source: &FileSourceRow,
    source_path: &str,
    target_path: &str,
) -> Result<(), (StatusCode, String)> {
    let clean_source = normalize_relative_path(source_path, false)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let clean_target = normalize_relative_path(target_path, false)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    match source.driver.as_str() {
        "dufs" => dufs::move_entry(state, source, &clean_source, &clean_target).await,
        "local" => {
            let root = local::resolve_local_root(&state.data_dir, source)?;
            local::move_entry(&root, &clean_source, &clean_target)
        }
        "sftp" => sftp::move_entry(state, source, &clean_source, &clean_target).await,
        other => Err((
            StatusCode::BAD_REQUEST,
            format!("不支持的文件源驱动类型：{other}"),
        )),
    }
}

pub async fn delete_entry(
    state: &FileCenterState,
    source: &FileSourceRow,
    relative_path: &str,
) -> Result<(), (StatusCode, String)> {
    let clean_path = normalize_relative_path(relative_path, false)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    match source.driver.as_str() {
        "dufs" => dufs::delete_entry(state, source, &clean_path).await,
        "local" => {
            let root = local::resolve_local_root(&state.data_dir, source)?;
            local::delete_entry(&root, &clean_path)
        }
        "sftp" => sftp::delete_entry(state, source, &clean_path).await,
        other => Err((
            StatusCode::BAD_REQUEST,
            format!("不支持的文件源驱动类型：{other}"),
        )),
    }
}

pub async fn get_direct_upload_target(
    state: &FileCenterState,
    source: &FileSourceRow,
    relative_path: &str,
) -> Result<Option<Value>, (StatusCode, String)> {
    let clean_path = normalize_relative_path(relative_path, false)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    match source.driver.as_str() {
        "dufs" => dufs::get_direct_upload_target(state, source, &clean_path).await.map(Some),
        "local" | "sftp" => Ok(None),
        other => Err((
            StatusCode::BAD_REQUEST,
            format!("不支持的文件源驱动类型：{other}"),
        )),
    }
}

pub async fn stat_entry(
    state: &FileCenterState,
    source: &FileSourceRow,
    relative_path: &str,
) -> Result<FileStatInfo, (StatusCode, String)> {
    let clean_path = normalize_relative_path(relative_path, true)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let public_prefix = source.effective_public_prefix();
    match source.driver.as_str() {
        "dufs" => dufs::stat_entry(state, source, &public_prefix, &clean_path).await,
        "local" => {
            let root = local::resolve_local_root(&state.data_dir, source)?;
            local::stat_entry(&root, &public_prefix, &clean_path)
        }
        "sftp" => sftp::stat_entry(state, source, &public_prefix, &clean_path).await,
        other => Err((
            StatusCode::BAD_REQUEST,
            format!("不支持的文件源驱动类型：{other}"),
        )),
    }
}
