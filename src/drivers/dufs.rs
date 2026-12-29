use std::io;
use std::path::Path;

use axum::{
    body::Body,
    extract::multipart::Field,
    http::{Method, StatusCode, header},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use bytes::Bytes;
use futures::StreamExt;
use serde_json::{Map, Value, json};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::io::ReaderStream;

use crate::drivers::{FileEntryItem, FileStatInfo, ListingResult, StreamDownload};
use crate::path::{
    build_dufs_url, build_public_url, guess_content_type, join_relative_path,
    normalize_relative_path,
};
use crate::{FileCenterState, FileSourceRow};

const DUFS_STREAM_CHUNK_SIZE: usize = 256 * 1024;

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

async fn build_dufs_auth_headers(
    state: &FileCenterState,
    source: &FileSourceRow,
) -> Result<Map<String, Value>, (StatusCode, String)> {
    let username = source.username.trim();
    let password = state.decrypt_secret(&source.encrypted_secret).await?;
    let mut headers = Map::new();
    if !username.is_empty() || !password.is_empty() {
        let encoded = BASE64_STANDARD.encode(format!("{username}:{password}").as_bytes());
        headers.insert(
            "Authorization".to_string(),
            Value::String(format!("Basic {encoded}")),
        );
    }
    Ok(headers)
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

pub async fn test_connection(
    state: &FileCenterState,
    source: &FileSourceRow,
) -> Result<Value, (StatusCode, String)> {
    let url = build_dufs_url(&source.base_url, &source.root_path, "", true)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let request = state.http_client.get(&url).query(&[("json", "")]);
    let request = apply_dufs_auth(state, source, request).await?;
    let response = request.send().await.map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            format!("无法连接到文件服务 {}：{error}", source.base_url),
        )
    })?;
    let response = check_dufs_response(response, "连接测试").await?;
    let payload: Value = response.json().await.map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            format!("解析 dufs 响应失败：{error}"),
        )
    })?;
    let item_count = payload
        .get("paths")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    Ok(json!({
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
}

pub async fn list_directory(
    state: &FileCenterState,
    source: &FileSourceRow,
    public_prefix: &str,
    raw_path: &str,
    search: &str,
) -> Result<ListingResult, (StatusCode, String)> {
    let clean_path = normalize_relative_path(raw_path, true)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let url = build_dufs_url(&source.base_url, &source.root_path, &clean_path, true)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let mut query_params = vec![("json", "")];
    let trimmed_search = search.trim();
    if !trimmed_search.is_empty() {
        query_params.push(("q", trimmed_search));
    }
    let request = state.http_client.get(&url).query(&query_params);
    let request = apply_dufs_auth(state, source, request).await?;
    let response = request.send().await.map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            format!("读取目录列表失败：{error}"),
        )
    })?;
    let response = check_dufs_response(response, "读取目录").await?;
    let payload: Value = response.json().await.map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            format!("解析目录响应失败：{error}"),
        )
    })?;
    let mut entries = Vec::new();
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
            let item_path = join_relative_path(&clean_path, raw_name)
                .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
            entries.push(FileEntryItem {
                name: raw_name.to_string(),
                path: item_path.clone(),
                is_dir,
                size: raw.get("size").and_then(Value::as_u64).unwrap_or(0),
                mtime_ms: raw.get("mtime").and_then(Value::as_i64).unwrap_or(0),
                content_type: if is_dir {
                    "inode/directory".to_string()
                } else {
                    guess_content_type(raw_name)
                },
                public_url: build_public_url(public_prefix, &item_path, is_dir).unwrap_or_default(),
            });
        }
    }
    Ok(ListingResult {
        path: clean_path,
        capabilities: json!({
            "allow_upload": payload.get("allow_upload").and_then(Value::as_bool).unwrap_or(false),
            "allow_delete": payload.get("allow_delete").and_then(Value::as_bool).unwrap_or(false),
            "allow_search": payload.get("allow_search").and_then(Value::as_bool).unwrap_or(false),
            "allow_archive": payload.get("allow_archive").and_then(Value::as_bool).unwrap_or(false)
        }),
        entries,
    })
}

pub async fn create_directory(
    state: &FileCenterState,
    source: &FileSourceRow,
    relative_path: &str,
) -> Result<(), (StatusCode, String)> {
    let url = build_dufs_url(&source.base_url, &source.root_path, relative_path, true)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let method = Method::from_bytes(b"MKCOL").map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("构造 MKCOL 请求失败：{error}"),
        )
    })?;
    let request = state.http_client.request(method, &url);
    let request = apply_dufs_auth(state, source, request).await?;
    let response = request.send().await.map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            format!("创建目录失败：{error}"),
        )
    })?;
    if matches!(response.status().as_u16(), 200 | 201 | 204 | 405) {
        return Ok(());
    }
    check_dufs_response(response, "创建目录").await.map(|_| ())
}

pub async fn upload_multipart_field(
    state: &FileCenterState,
    source: &FileSourceRow,
    relative_path: &str,
    content_type: &str,
    mut field: Field<'_>,
) -> Result<u64, (StatusCode, String)> {
    let url = build_dufs_url(&source.base_url, &source.root_path, relative_path, false)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let (sender, receiver) = mpsc::channel::<Result<Bytes, io::Error>>(8);
    let body = reqwest::Body::wrap_stream(ReceiverStream::new(receiver));
    let mut request = state.stream_http_client.put(&url).body(body);
    if !content_type.is_empty() {
        request = request.header(header::CONTENT_TYPE, content_type);
    }
    let request = apply_dufs_auth(state, source, request).await?;

    let send_future = request.send();
    let pump_future = async {
        let mut written: u64 = 0;
        loop {
            match field.chunk().await {
                Ok(Some(chunk)) => {
                    written += chunk.len() as u64;
                    if sender.send(Ok(chunk)).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(error) => {
                    let _ = sender
                        .send(Err(io::Error::other(format!("上传流读取中断：{error}"))))
                        .await;
                    return Err((
                        StatusCode::BAD_REQUEST,
                        format!("读取上传文件流失败：{error}"),
                    ));
                }
            }
        }
        drop(sender);
        Ok(written)
    };

    let (pump_result, send_result) = tokio::join!(pump_future, send_future);
    let written = pump_result?;
    let response = send_result.map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            format!("上传文件到 {relative_path} 失败：{error}"),
        )
    })?;
    check_dufs_response(response, "上传文件").await?;
    Ok(written)
}

pub async fn upload_bytes(
    state: &FileCenterState,
    source: &FileSourceRow,
    relative_path: &str,
    payload: Vec<u8>,
    content_type: &str,
) -> Result<u64, (StatusCode, String)> {
    let url = build_dufs_url(&source.base_url, &source.root_path, relative_path, false)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let size = payload.len() as u64;
    let mut request = state.stream_http_client.put(&url).body(payload);
    if !content_type.is_empty() {
        request = request.header(header::CONTENT_TYPE, content_type);
    }
    let request = apply_dufs_auth(state, source, request).await?;
    let response = request.send().await.map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            format!("上传文件到 {relative_path} 失败：{error}"),
        )
    })?;
    check_dufs_response(response, "上传文件").await?;
    Ok(size)
}

pub async fn upload_file_path(
    state: &FileCenterState,
    source: &FileSourceRow,
    relative_path: &str,
    local_file_path: &Path,
    content_type: &str,
) -> Result<u64, (StatusCode, String)> {
    let url = build_dufs_url(&source.base_url, &source.root_path, relative_path, false)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let file = tokio::fs::File::open(local_file_path).await.map_err(|error| {
        (
            StatusCode::NOT_FOUND,
            format!("打开本地待上传文件失败：{error}"),
        )
    })?;
    let metadata = file.metadata().await.map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("读取本地文件元数据失败：{error}"),
        )
    })?;
    let file_size = metadata.len();
    let stream = ReaderStream::with_capacity(file, DUFS_STREAM_CHUNK_SIZE);
    let mut request = state
        .stream_http_client
        .put(&url)
        .header(header::CONTENT_LENGTH, file_size)
        .body(reqwest::Body::wrap_stream(stream));
    if !content_type.is_empty() {
        request = request.header(header::CONTENT_TYPE, content_type);
    }
    let request = apply_dufs_auth(state, source, request).await?;
    let response = request.send().await.map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            format!("上传文件到 {relative_path} 失败：{error}"),
        )
    })?;
    check_dufs_response(response, "上传文件").await?;
    Ok(file_size)
}

pub async fn download_stream(
    state: &FileCenterState,
    source: &FileSourceRow,
    raw_path: &str,
    archive: bool,
) -> Result<StreamDownload, (StatusCode, String)> {
    let clean_path = normalize_relative_path(raw_path, archive)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let url = build_dufs_url(&source.base_url, &source.root_path, &clean_path, archive)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let mut request = state.stream_http_client.get(&url);
    if archive {
        request = request.query(&[("zip", "")]);
    }
    let request = apply_dufs_auth(state, source, request).await?;
    let response = request.send().await.map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            format!("下载文件失败：{error}"),
        )
    })?;
    let response = check_dufs_response(response, "下载文件").await?;
    let base_name = clean_path
        .rsplit('/')
        .next()
        .filter(|value| !value.is_empty())
        .unwrap_or("root");
    let file_name = if archive {
        format!("{base_name}.zip")
    } else {
        base_name.to_string()
    };
    let content_length = response
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.trim().parse::<u64>().ok());
    let content_type = if archive {
        "application/zip".to_string()
    } else {
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string)
            .unwrap_or_else(|| guess_content_type(&file_name))
    };
    let stream = response
        .bytes_stream()
        .map(|chunk_result| chunk_result.map_err(|error| io::Error::other(error.to_string())));
    Ok(StreamDownload {
        body: Body::from_stream(stream),
        content_type,
        content_length,
        file_name,
    })
}

pub async fn read_bytes(
    state: &FileCenterState,
    source: &FileSourceRow,
    relative_path: &str,
    max_bytes: Option<usize>,
) -> Result<Vec<u8>, (StatusCode, String)> {
    let url = build_dufs_url(&source.base_url, &source.root_path, relative_path, false)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let request = state.stream_http_client.get(&url);
    let request = apply_dufs_auth(state, source, request).await?;
    let response = request.send().await.map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            format!("读取文件失败：{error}"),
        )
    })?;
    let response = check_dufs_response(response, "读取文件").await?;
    let mut stream = response.bytes_stream();
    let mut buffer = Vec::new();
    while let Some(chunk_result) = stream.next().await {
        let chunk = chunk_result.map_err(|error| {
            (
                StatusCode::BAD_GATEWAY,
                format!("读取文件内容流失败：{error}"),
            )
        })?;
        if chunk.is_empty() {
            continue;
        }
        if let Some(limit) = max_bytes
            && buffer.len() + chunk.len() >= limit
        {
            let remaining = limit - buffer.len();
            buffer.extend_from_slice(&chunk[..remaining]);
            break;
        }
        buffer.extend_from_slice(&chunk);
    }
    Ok(buffer)
}

pub async fn move_entry(
    state: &FileCenterState,
    source: &FileSourceRow,
    source_path: &str,
    target_path: &str,
) -> Result<(), (StatusCode, String)> {
    let source_url = build_dufs_url(&source.base_url, &source.root_path, source_path, false)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let target_url = build_dufs_url(&source.base_url, &source.root_path, target_path, false)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let method = Method::from_bytes(b"MOVE").map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("构造 MOVE 请求失败：{error}"),
        )
    })?;
    let request = state
        .http_client
        .request(method, &source_url)
        .header("Destination", target_url)
        .header("Overwrite", "T");
    let request = apply_dufs_auth(state, source, request).await?;
    let response = request.send().await.map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            format!("移动或重命名失败：{error}"),
        )
    })?;
    check_dufs_response(response, "移动或重命名").await.map(|_| ())
}

pub async fn delete_entry(
    state: &FileCenterState,
    source: &FileSourceRow,
    relative_path: &str,
) -> Result<(), (StatusCode, String)> {
    let url = build_dufs_url(&source.base_url, &source.root_path, relative_path, false)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let request = state.http_client.delete(&url);
    let request = apply_dufs_auth(state, source, request).await?;
    let response = request.send().await.map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            format!("删除目标失败：{error}"),
        )
    })?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(());
    }
    check_dufs_response(response, "删除").await.map(|_| ())
}

pub async fn get_direct_upload_target(
    state: &FileCenterState,
    source: &FileSourceRow,
    relative_path: &str,
) -> Result<Value, (StatusCode, String)> {
    let upload_url = build_dufs_url(&source.base_url, &source.root_path, relative_path, false)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let headers = build_dufs_auth_headers(state, source).await?;
    let public_url = build_public_url(&source.effective_public_prefix(), relative_path, false)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    Ok(json!({
        "upload_url": upload_url,
        "method": "PUT",
        "headers": headers,
        "public_url": public_url,
        "source_slug": source.slug,
        "relative_path": relative_path
    }))
}

pub async fn stat_entry(
    state: &FileCenterState,
    source: &FileSourceRow,
    public_prefix: &str,
    relative_path: &str,
) -> Result<FileStatInfo, (StatusCode, String)> {
    let url = build_dufs_url(&source.base_url, &source.root_path, relative_path, false)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let request = state.http_client.head(&url);
    let request = apply_dufs_auth(state, source, request).await?;
    let response = request.send().await.map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            format!("查询远端文件信息失败：{error}"),
        )
    })?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(FileStatInfo {
            exists: false,
            is_dir: false,
            size: 0,
            mtime_ms: 0,
            content_type: String::new(),
            public_url: String::new(),
        });
    }
    let response = check_dufs_response(response, "查询文件信息").await?;
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_string();
    let is_dir = relative_path.is_empty()
        || (content_type.contains("text/html")
            && response.headers().get(header::CONTENT_LENGTH).is_none());
    let size = if is_dir {
        0
    } else {
        response
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|text| text.trim().parse::<u64>().ok())
            .unwrap_or(0)
    };
    let mtime_ms = response
        .headers()
        .get(header::LAST_MODIFIED)
        .and_then(|value| value.to_str().ok())
        .and_then(|text| chrono::DateTime::parse_from_rfc2822(text).ok())
        .map(|timestamp| timestamp.timestamp_millis())
        .unwrap_or(0);
    let file_name = relative_path.rsplit('/').next().unwrap_or("");
    Ok(FileStatInfo {
        exists: true,
        is_dir,
        size,
        mtime_ms,
        content_type: if is_dir {
            "inode/directory".to_string()
        } else if content_type.is_empty() {
            guess_content_type(file_name)
        } else {
            content_type
        },
        public_url: build_public_url(public_prefix, relative_path, is_dir).unwrap_or_default(),
    })
}
