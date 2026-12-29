use std::path::PathBuf;

use axum::http::StatusCode;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use serde_json::{Value, json};

use crate::drivers::{
    create_directory, delete_entry, get_direct_upload_target, list_directory, move_entry,
    read_bytes, read_text, stat_entry, upload_bytes, upload_file_path, write_text,
};
use crate::path::{
    DEFAULT_ENTRIES_PAGE_SIZE, build_browser_link, build_public_url, guess_content_type,
    normalize_relative_path, parse_positive_int_from_json, percent_encode_path_keep_slash,
};
use crate::{FileCenterState, FileSourceRow, paginate_entries};

fn extract_relative_path(payload: &Value) -> &str {
    payload
        .get("relative_path")
        .or_else(|| payload.get("path"))
        .and_then(Value::as_str)
        .unwrap_or("")
}

fn decode_bytes_payload(payload: &Value) -> Result<Vec<u8>, (StatusCode, String)> {
    if let Some(encoded) = payload
        .get("content_base64")
        .or_else(|| payload.get("data_base64"))
        .or_else(|| payload.get("bytes_base64"))
        .and_then(Value::as_str)
    {
        return BASE64_STANDARD.decode(encoded.trim()).map_err(|error| {
            (
                StatusCode::BAD_REQUEST,
                format!("解析 Base64 文件内容失败：{error}"),
            )
        });
    }
    if let Some(chunks) = payload.get("chunks_base64").and_then(Value::as_array) {
        let mut combined = Vec::new();
        for chunk_value in chunks {
            let encoded = chunk_value.as_str().ok_or_else(|| {
                (
                    StatusCode::BAD_REQUEST,
                    "chunks_base64 中的分片必须为 Base64 字符串。".to_string(),
                )
            })?;
            let decoded = BASE64_STANDARD.decode(encoded.trim()).map_err(|error| {
                (
                    StatusCode::BAD_REQUEST,
                    format!("解析分片 Base64 数据失败：{error}"),
                )
            })?;
            combined.extend_from_slice(&decoded);
        }
        return Ok(combined);
    }
    if let Some(raw_payload) = payload.get("payload") {
        if let Some(encoded) = raw_payload.as_str() {
            return BASE64_STANDARD.decode(encoded.trim()).map_err(|error| {
                (
                    StatusCode::BAD_REQUEST,
                    format!("解析 payload Base64 数据失败：{error}"),
                )
            });
        }
        if let Some(array) = raw_payload.as_array() {
            let mut bytes = Vec::with_capacity(array.len());
            for item in array {
                let number = item.as_u64().ok_or_else(|| {
                    (
                        StatusCode::BAD_REQUEST,
                        "payload 字节数组元素必须为 0 到 255 的整数。".to_string(),
                    )
                })?;
                if number > 255 {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "payload 字节数组元素必须为 0 到 255 的整数。".to_string(),
                    ));
                }
                bytes.push(number as u8);
            }
            return Ok(bytes);
        }
    }
    if let Some(text) = payload
        .get("content")
        .or_else(|| payload.get("text"))
        .and_then(Value::as_str)
    {
        return Ok(text.as_bytes().to_vec());
    }
    Err((
        StatusCode::BAD_REQUEST,
        "缺少待写入的数据内容（需要 content_base64、payload 或 content）。".to_string(),
    ))
}

fn require_source_writable(source: &FileSourceRow) -> Result<(), (StatusCode, String)> {
    if !source.enabled || !source.allow_write {
        return Err((
            StatusCode::FORBIDDEN,
            format!("文件源「{}」未开放写入权限。", source.name),
        ));
    }
    Ok(())
}

pub async fn execute_storage_source_method(
    state: &FileCenterState,
    source: &FileSourceRow,
    method: &str,
    payload: &Value,
) -> Result<Value, (StatusCode, String)> {
    if !source.enabled {
        return Err((StatusCode::FORBIDDEN, "该文件源已停用。".to_string()));
    }
    let public_prefix = source.effective_public_prefix();
    match method {
        "list" => {
            let raw_path = extract_relative_path(payload);
            let search = payload.get("search").and_then(Value::as_str).unwrap_or("");
            let page = parse_positive_int_from_json(payload.get("page"), 1, "页码")
                .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
            let page_size = parse_positive_int_from_json(
                payload.get("page_size"),
                DEFAULT_ENTRIES_PAGE_SIZE,
                "每页条数",
            )
            .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
            let listing = list_directory(state, source, raw_path, search).await?;
            let (page_entries, pagination) = paginate_entries(listing.entries, page, page_size);
            Ok(json!({
                "source": source.to_api_json(),
                "source_slug": source.slug,
                "path": listing.path,
                "capabilities": listing.capabilities,
                "entries": page_entries,
                "pagination": pagination
            }))
        }
        "get_url" | "get_public_url" | "presign" => {
            let raw_path = extract_relative_path(payload);
            let is_dir = payload
                .get("is_dir")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let clean_path = normalize_relative_path(raw_path, true)
                .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
            let url = build_public_url(&public_prefix, &clean_path, is_dir)
                .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
            Ok(json!({
                "public_url": url,
                "url": url,
                "source_id": source.id,
                "source_slug": source.slug,
                "relative_path": clean_path
            }))
        }
        "read_text" => {
            let clean_path = normalize_relative_path(extract_relative_path(payload), false)
                .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
            let content = read_text(state, source, &clean_path).await?;
            let public_url = build_public_url(&public_prefix, &clean_path, false)
                .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
            Ok(json!({
                "source_slug": source.slug,
                "path": clean_path,
                "content": content,
                "public_url": public_url
            }))
        }
        "write_text" => {
            require_source_writable(source)?;
            let clean_path = normalize_relative_path(extract_relative_path(payload), false)
                .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
            let content = payload
                .get("content")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    (
                        StatusCode::BAD_REQUEST,
                        "文件内容必须是字符串。".to_string(),
                    )
                })?
                .to_string();
            let written = write_text(state, source, &clean_path, content).await?;
            let public_url = build_public_url(&public_prefix, &clean_path, false)
                .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
            Ok(json!({
                "ok": true,
                "source_slug": source.slug,
                "path": clean_path,
                "relative_path": clean_path,
                "size_bytes": written,
                "public_url": public_url
            }))
        }
        "get_direct_upload_target" => {
            require_source_writable(source)?;
            let clean_path = normalize_relative_path(extract_relative_path(payload), false)
                .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
            let target = get_direct_upload_target(state, source, &clean_path).await?;
            Ok(target.unwrap_or(Value::Null))
        }
        "save_bytes" => {
            require_source_writable(source)?;
            let clean_path = normalize_relative_path(extract_relative_path(payload), false)
                .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
            let content_type = payload
                .get("content_type")
                .and_then(Value::as_str)
                .filter(|value| !value.trim().is_empty())
                .unwrap_or("application/octet-stream");
            let data = decode_bytes_payload(payload)?;
            let written = upload_bytes(state, source, &clean_path, data, content_type).await?;
            let public_url = build_public_url(&public_prefix, &clean_path, false)
                .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
            Ok(json!({
                "source_slug": source.slug,
                "relative_path": clean_path,
                "size_bytes": written,
                "public_url": public_url
            }))
        }
        "save_file_path" => {
            require_source_writable(source)?;
            let clean_path = normalize_relative_path(extract_relative_path(payload), false)
                .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
            let local_file_path = payload
                .get("local_file_path")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    (
                        StatusCode::BAD_REQUEST,
                        "缺少 local_file_path 参数。".to_string(),
                    )
                })?;
            let content_type = payload
                .get("content_type")
                .and_then(Value::as_str)
                .filter(|value| !value.trim().is_empty())
                .unwrap_or("application/octet-stream");
            let written = upload_file_path(
                state,
                source,
                &clean_path,
                &PathBuf::from(local_file_path),
                content_type,
            )
            .await?;
            let public_url = build_public_url(&public_prefix, &clean_path, false)
                .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
            Ok(json!({
                "source_slug": source.slug,
                "relative_path": clean_path,
                "size_bytes": written,
                "public_url": public_url
            }))
        }
        "save_stream" => {
            require_source_writable(source)?;
            let clean_path = normalize_relative_path(extract_relative_path(payload), false)
                .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
            let content_type = payload
                .get("content_type")
                .and_then(Value::as_str)
                .filter(|value| !value.trim().is_empty())
                .unwrap_or("application/octet-stream");
            let written = if let Some(local_file_path) = payload
                .get("local_file_path")
                .or_else(|| payload.get("stream_path"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
            {
                upload_file_path(
                    state,
                    source,
                    &clean_path,
                    &PathBuf::from(local_file_path),
                    content_type,
                )
                .await?
            } else {
                let data = decode_bytes_payload(payload)?;
                upload_bytes(state, source, &clean_path, data, content_type).await?
            };
            let public_url = build_public_url(&public_prefix, &clean_path, false)
                .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
            Ok(json!({
                "source_slug": source.slug,
                "relative_path": clean_path,
                "size_bytes": written,
                "public_url": public_url
            }))
        }
        "read_bytes" => {
            let clean_path = normalize_relative_path(extract_relative_path(payload), false)
                .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
            let max_bytes = payload
                .get("max_bytes")
                .and_then(Value::as_u64)
                .map(|value| value as usize);
            let bytes = read_bytes(state, source, &clean_path, max_bytes).await?;
            let file_name = clean_path.rsplit('/').next().unwrap_or("file");
            Ok(json!({
                "source_slug": source.slug,
                "relative_path": clean_path,
                "size_bytes": bytes.len(),
                "content_type": guess_content_type(file_name),
                "content_base64": BASE64_STANDARD.encode(&bytes)
            }))
        }
        "open_stream" => {
            let clean_path = normalize_relative_path(extract_relative_path(payload), false)
                .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
            let stat = stat_entry(state, source, &clean_path).await?;
            if !stat.exists {
                return Err((
                    StatusCode::NOT_FOUND,
                    format!("文件不存在：{clean_path}"),
                ));
            }
            if stat.is_dir {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "不能以文件流方式打开目录。".to_string(),
                ));
            }
            let metadata_only = payload
                .get("metadata_only")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let offset = payload
                .get("offset")
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize;
            let limit = payload
                .get("max_bytes")
                .or_else(|| payload.get("limit"))
                .and_then(Value::as_u64)
                .map(|value| value as usize);
            let content_base64 = if metadata_only {
                Value::Null
            } else {
                let read_cap = limit.map(|value| offset.saturating_add(value));
                let raw = read_bytes(state, source, &clean_path, read_cap).await?;
                let slice = if offset >= raw.len() {
                    &[][..]
                } else if let Some(max_length) = limit {
                    let end = (offset.saturating_add(max_length)).min(raw.len());
                    &raw[offset..end]
                } else {
                    &raw[offset..]
                };
                Value::String(BASE64_STANDARD.encode(slice))
            };
            let file_name = clean_path.rsplit('/').next().unwrap_or("file");
            let download_path = format!(
                "/api/file-center/sources/{}/download/?path={}",
                source.id,
                percent_encode_path_keep_slash(&clean_path)
            );
            Ok(json!({
                "source_slug": source.slug,
                "source_id": source.id,
                "relative_path": clean_path,
                "file_name": file_name,
                "content_type": stat.content_type,
                "content_length": stat.size,
                "public_url": stat.public_url,
                "download_path": download_path,
                "content_base64": content_base64
            }))
        }
        "delete" => {
            if !source.allow_delete {
                return Ok(json!({
                    "ok": true,
                    "deleted": false,
                    "source_slug": source.slug
                }));
            }
            let clean_path = normalize_relative_path(extract_relative_path(payload), false)
                .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
            delete_entry(state, source, &clean_path).await?;
            Ok(json!({
                "ok": true,
                "deleted": true,
                "source_slug": source.slug,
                "relative_path": clean_path
            }))
        }
        "get_browser_link" => {
            let link = build_browser_link(&source.slug, extract_relative_path(payload))
                .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
            Ok(link)
        }
        "stat" | "head" => {
            let clean_path = normalize_relative_path(extract_relative_path(payload), true)
                .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
            let stat = stat_entry(state, source, &clean_path).await?;
            Ok(json!({
                "source_slug": source.slug,
                "relative_path": clean_path,
                "exists": stat.exists,
                "is_dir": stat.is_dir,
                "size": stat.size,
                "mtime_ms": stat.mtime_ms,
                "content_type": stat.content_type,
                "public_url": stat.public_url
            }))
        }
        "mkdir" => {
            require_source_writable(source)?;
            let clean_path = normalize_relative_path(extract_relative_path(payload), false)
                .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
            create_directory(state, source, &clean_path).await?;
            Ok(json!({
                "ok": true,
                "source_slug": source.slug,
                "path": clean_path
            }))
        }
        "move" => {
            require_source_writable(source)?;
            let source_path = payload
                .get("source_path")
                .and_then(Value::as_str)
                .unwrap_or("");
            let target_path = payload
                .get("target_path")
                .and_then(Value::as_str)
                .unwrap_or("");
            let clean_source = normalize_relative_path(source_path, false)
                .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
            let clean_target = normalize_relative_path(target_path, false)
                .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
            move_entry(state, source, &clean_source, &clean_target).await?;
            Ok(json!({
                "ok": true,
                "source_slug": source.slug,
                "source_path": clean_source,
                "target_path": clean_target
            }))
        }
        other => Err((
            StatusCode::NOT_FOUND,
            format!("未知文件中心跨插件服务调用：file_center.storage.{other}"),
        )),
    }
}
