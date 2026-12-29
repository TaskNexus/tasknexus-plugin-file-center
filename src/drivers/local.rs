use std::collections::HashSet;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use axum::{body::Body, extract::multipart::Field, http::StatusCode};
use bytes::Bytes;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::io::ReaderStream;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::FileSourceRow;
use crate::drivers::{FileEntryItem, FileStatInfo, ListingResult, StreamDownload};
use crate::path::{
    build_public_url, guess_content_type, join_relative_path, normalize_relative_path,
};

const LOCAL_STREAM_CHUNK_SIZE: usize = 256 * 1024;
const ZIP_IO_BUFFER_SIZE: usize = 64 * 1024;

pub fn resolve_local_root(
    data_directory: &Path,
    source: &FileSourceRow,
) -> Result<PathBuf, (StatusCode, String)> {
    let trimmed = source.root_path.trim();
    if trimmed.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "本地文件源必须配置根目录路径。".to_string(),
        ));
    }
    if trimmed == "/" {
        Ok(data_directory.join("storage").join(&source.slug))
    } else {
        Ok(PathBuf::from(trimmed))
    }
}

fn canonicalize_existing_root(root: &Path) -> Result<PathBuf, (StatusCode, String)> {
    let canonical_root = fs::canonicalize(root).map_err(|_| {
        (
            StatusCode::NOT_FOUND,
            format!("本地目录不存在：{}", root.display()),
        )
    })?;
    if !canonical_root.is_dir() {
        return Err((
            StatusCode::NOT_FOUND,
            format!("本地目录不存在：{}", root.display()),
        ));
    }
    Ok(canonical_root)
}

pub fn resolve_local_path(
    root: &Path,
    raw_relative_path: &str,
    allow_root: bool,
    must_exist: bool,
) -> Result<(PathBuf, PathBuf), (StatusCode, String)> {
    let canonical_root = canonicalize_existing_root(root)?;
    let clean_relative = normalize_relative_path(raw_relative_path, allow_root)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    if clean_relative.is_empty() {
        return Ok((canonical_root.clone(), canonical_root));
    }
    let segments: Vec<&str> = clean_relative.split('/').collect();
    let mut current = canonical_root.clone();
    for (index, segment) in segments.iter().enumerate() {
        let candidate = current.join(segment);
        match fs::symlink_metadata(&candidate) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    let resolved = fs::canonicalize(&candidate).map_err(|_| {
                        (
                            StatusCode::BAD_REQUEST,
                            "目标路径包含非法符号链接或越出根目录范围。".to_string(),
                        )
                    })?;
                    if !resolved.starts_with(&canonical_root) {
                        return Err((
                            StatusCode::BAD_REQUEST,
                            "目标路径越出文件源根目录范围。".to_string(),
                        ));
                    }
                    current = resolved;
                } else {
                    let resolved = fs::canonicalize(&candidate).map_err(|error| {
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("解析本地路径失败：{error}"),
                        )
                    })?;
                    if !resolved.starts_with(&canonical_root) {
                        return Err((
                            StatusCode::BAD_REQUEST,
                            "目标路径越出文件源根目录范围。".to_string(),
                        ));
                    }
                    current = resolved;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if must_exist {
                    return Err((
                        StatusCode::NOT_FOUND,
                        format!("目标不存在：{clean_relative}"),
                    ));
                }
                for remaining in &segments[index..] {
                    current = current.join(remaining);
                }
                break;
            }
            Err(error) => {
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("访问本地路径失败：{error}"),
                ));
            }
        }
    }
    Ok((canonical_root, current))
}

fn modified_millis(metadata: &fs::Metadata) -> i64 {
    metadata
        .modified()
        .ok()
        .and_then(|modified| modified.duration_since(UNIX_EPOCH).ok())
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

pub fn test_connection(root: &Path) -> Result<Value, (StatusCode, String)> {
    let canonical_root = canonicalize_existing_root(root)?;
    let read_dir = fs::read_dir(&canonical_root).map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("读取本地根目录失败：{error}"),
        )
    })?;
    let mut item_count = 0usize;
    for entry in read_dir {
        if entry.is_ok() {
            item_count += 1;
        }
    }
    Ok(json!({
        "ok": true,
        "driver": "local",
        "root_path": canonical_root.to_string_lossy(),
        "capabilities": {
            "allow_upload": true,
            "allow_delete": true,
            "allow_search": true,
            "allow_archive": true,
            "auth": false
        },
        "item_count": item_count
    }))
}

fn resolve_safe_child(canonical_root: &Path, child_path: &Path) -> Option<PathBuf> {
    let metadata = fs::symlink_metadata(child_path).ok()?;
    if metadata.file_type().is_symlink() {
        let resolved = fs::canonicalize(child_path).ok()?;
        if !resolved.starts_with(canonical_root) {
            return None;
        }
        return Some(resolved);
    }
    let resolved = fs::canonicalize(child_path).ok()?;
    if !resolved.starts_with(canonical_root) {
        return None;
    }
    Some(resolved)
}

struct LocalSearchContext<'a> {
    canonical_root: &'a Path,
    base_clean_path: &'a str,
    keyword_lower: &'a str,
    public_prefix: &'a str,
}

fn walk_local_recursive(
    context: &LocalSearchContext<'_>,
    directory: &Path,
    relative_prefix: &str,
    visited_directories: &mut HashSet<PathBuf>,
    entries: &mut Vec<FileEntryItem>,
) {
    let Ok(directory_entries) = fs::read_dir(directory) else {
        return;
    };
    for entry in directory_entries.flatten() {
        let entry_path = entry.path();
        let Some(canonical_child) = resolve_safe_child(context.canonical_root, &entry_path) else {
            continue;
        };
        let Ok(metadata) = fs::metadata(&canonical_child) else {
            continue;
        };
        let file_name = entry.file_name().to_string_lossy().to_string();
        let relative_from_current = if relative_prefix.is_empty() {
            file_name.clone()
        } else {
            format!("{relative_prefix}/{file_name}")
        };
        let is_dir = metadata.is_dir();
        if relative_from_current
            .to_ascii_lowercase()
            .contains(context.keyword_lower)
            && let Ok(full_relative) =
                join_relative_path(context.base_clean_path, &relative_from_current)
        {
            entries.push(FileEntryItem {
                name: relative_from_current.clone(),
                path: full_relative.clone(),
                is_dir,
                size: if is_dir { 0 } else { metadata.len() },
                mtime_ms: modified_millis(&metadata),
                content_type: if is_dir {
                    "inode/directory".to_string()
                } else {
                    guess_content_type(&file_name)
                },
                public_url: build_public_url(context.public_prefix, &full_relative, is_dir)
                    .unwrap_or_default(),
            });
        }
        if is_dir && visited_directories.insert(canonical_child.clone()) {
            walk_local_recursive(
                context,
                &canonical_child,
                &relative_from_current,
                visited_directories,
                entries,
            );
        }
    }
}

pub fn list_directory(
    root: &Path,
    public_prefix: &str,
    raw_path: &str,
    search: &str,
) -> Result<ListingResult, (StatusCode, String)> {
    let clean_path = normalize_relative_path(raw_path, true)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let (canonical_root, target_directory) = resolve_local_path(root, &clean_path, true, true)?;
    if !target_directory.is_dir() {
        let display_path = if clean_path.is_empty() {
            "/"
        } else {
            clean_path.as_str()
        };
        return Err((
            StatusCode::NOT_FOUND,
            format!("目录不存在：{display_path}"),
        ));
    }
    let keyword_lower = search.trim().to_ascii_lowercase();
    let mut entries = Vec::new();
    if !keyword_lower.is_empty() {
        let mut visited_directories = HashSet::new();
        visited_directories.insert(target_directory.clone());
        let search_context = LocalSearchContext {
            canonical_root: &canonical_root,
            base_clean_path: &clean_path,
            keyword_lower: &keyword_lower,
            public_prefix,
        };
        walk_local_recursive(
            &search_context,
            &target_directory,
            "",
            &mut visited_directories,
            &mut entries,
        );
    } else {
        let read_dir = fs::read_dir(&target_directory).map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("读取目录内容失败：{error}"),
            )
        })?;
        for entry_result in read_dir {
            let Ok(entry) = entry_result else {
                continue;
            };
            let entry_path = entry.path();
            let Some(canonical_child) = resolve_safe_child(&canonical_root, &entry_path) else {
                continue;
            };
            let Ok(metadata) = fs::metadata(&canonical_child) else {
                continue;
            };
            let file_name = entry.file_name().to_string_lossy().to_string();
            let is_dir = metadata.is_dir();
            let full_relative = join_relative_path(&clean_path, &file_name)
                .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
            entries.push(FileEntryItem {
                name: file_name.clone(),
                path: full_relative.clone(),
                is_dir,
                size: if is_dir { 0 } else { metadata.len() },
                mtime_ms: modified_millis(&metadata),
                content_type: if is_dir {
                    "inode/directory".to_string()
                } else {
                    guess_content_type(&file_name)
                },
                public_url: build_public_url(public_prefix, &full_relative, is_dir)
                    .unwrap_or_default(),
            });
        }
    }
    Ok(ListingResult {
        path: clean_path,
        capabilities: json!({
            "allow_upload": true,
            "allow_delete": true,
            "allow_search": true,
            "allow_archive": true
        }),
        entries,
    })
}

pub fn create_directory(root: &Path, relative_path: &str) -> Result<(), (StatusCode, String)> {
    let (_, target) = resolve_local_path(root, relative_path, false, false)?;
    fs::create_dir_all(&target).map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("创建目录失败：{error}"),
        )
    })
}

pub async fn upload_multipart_field(
    root: &Path,
    relative_path: &str,
    mut field: Field<'_>,
) -> Result<u64, (StatusCode, String)> {
    let (_, target) = resolve_local_path(root, relative_path, false, false)?;
    if let Some(parent) = target.parent() {
        tokio::fs::create_dir_all(parent).await.map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("创建父目录失败：{error}"),
            )
        })?;
    }
    let mut file = tokio::fs::File::create(&target).await.map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("创建目标文件失败：{error}"),
        )
    })?;
    let mut written: u64 = 0;
    loop {
        match field.chunk().await {
            Ok(Some(chunk)) => {
                file.write_all(&chunk).await.map_err(|error| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("写入上传文件失败：{error}"),
                    )
                })?;
                written += chunk.len() as u64;
            }
            Ok(None) => break,
            Err(error) => {
                let _ = tokio::fs::remove_file(&target).await;
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("读取上传文件流失败：{error}"),
                ));
            }
        }
    }
    file.flush().await.map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("刷新文件缓冲区失败：{error}"),
        )
    })?;
    Ok(written)
}

pub async fn upload_bytes(
    root: &Path,
    relative_path: &str,
    payload: &[u8],
) -> Result<u64, (StatusCode, String)> {
    let (_, target) = resolve_local_path(root, relative_path, false, false)?;
    if let Some(parent) = target.parent() {
        tokio::fs::create_dir_all(parent).await.map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("创建父目录失败：{error}"),
            )
        })?;
    }
    tokio::fs::write(&target, payload).await.map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("保存文件失败：{error}"),
        )
    })?;
    Ok(payload.len() as u64)
}

pub async fn upload_file_path(
    root: &Path,
    relative_path: &str,
    local_file_path: &Path,
) -> Result<u64, (StatusCode, String)> {
    let (_, target) = resolve_local_path(root, relative_path, false, false)?;
    if let Some(parent) = target.parent() {
        tokio::fs::create_dir_all(parent).await.map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("创建父目录失败：{error}"),
            )
        })?;
    }
    let mut source_file = tokio::fs::File::open(local_file_path).await.map_err(|error| {
        (
            StatusCode::NOT_FOUND,
            format!("打开源本地文件失败：{error}"),
        )
    })?;
    let mut destination_file = tokio::fs::File::create(&target).await.map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("创建目标文件失败：{error}"),
        )
    })?;
    let copied = tokio::io::copy(&mut source_file, &mut destination_file)
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("复制本地文件失败：{error}"),
            )
        })?;
    destination_file.flush().await.map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("刷新目标文件失败：{error}"),
        )
    })?;
    Ok(copied)
}

struct ChannelWriter {
    sender: mpsc::Sender<Result<Bytes, io::Error>>,
}

impl Write for ChannelWriter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        self.sender
            .blocking_send(Ok(Bytes::copy_from_slice(buffer)))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "下载连接已断开"))?;
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn collect_zip_entries_recursive(
    canonical_root: &Path,
    directory: &Path,
    archive_prefix: &str,
    visited_directories: &mut HashSet<PathBuf>,
    collected: &mut Vec<(String, PathBuf)>,
) -> Result<(), (StatusCode, String)> {
    let read_dir = fs::read_dir(directory).map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("扫描待打包目录失败：{error}"),
        )
    })?;
    let mut children: Vec<_> = read_dir.flatten().collect();
    children.sort_by_key(|entry| entry.file_name());
    for entry in children {
        let entry_path = entry.path();
        let Some(canonical_child) = resolve_safe_child(canonical_root, &entry_path) else {
            continue;
        };
        let Ok(metadata) = fs::metadata(&canonical_child) else {
            continue;
        };
        let name = entry.file_name().to_string_lossy().to_string();
        let archive_name = if archive_prefix.is_empty() {
            name
        } else {
            format!("{archive_prefix}/{name}")
        };
        if metadata.is_dir() {
            if visited_directories.insert(canonical_child.clone()) {
                collect_zip_entries_recursive(
                    canonical_root,
                    &canonical_child,
                    &archive_name,
                    visited_directories,
                    collected,
                )?;
            }
        } else if metadata.is_file() {
            collected.push((archive_name, canonical_child));
        }
    }
    Ok(())
}

pub async fn download_stream(
    root: &Path,
    raw_path: &str,
    archive: bool,
) -> Result<StreamDownload, (StatusCode, String)> {
    let clean_path = normalize_relative_path(raw_path, archive)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let (canonical_root, target) = resolve_local_path(root, &clean_path, archive, true)?;
    let metadata = fs::metadata(&target).map_err(|_| {
        let display_path = if clean_path.is_empty() {
            "/"
        } else {
            clean_path.as_str()
        };
        (StatusCode::NOT_FOUND, format!("目标不存在：{display_path}"))
    })?;

    if archive || metadata.is_dir() {
        let mut files_to_zip = Vec::new();
        if metadata.is_dir() {
            let mut visited_directories = HashSet::new();
            visited_directories.insert(target.clone());
            collect_zip_entries_recursive(
                &canonical_root,
                &target,
                "",
                &mut visited_directories,
                &mut files_to_zip,
            )?;
        } else if metadata.is_file() {
            let file_name = target
                .file_name()
                .and_then(|value| value.to_str())
                .unwrap_or("file")
                .to_string();
            files_to_zip.push((file_name, target.clone()));
        }
        files_to_zip.sort_by(|left, right| left.0.cmp(&right.0));

        let base_name = target
            .file_name()
            .and_then(|value| value.to_str())
            .filter(|value| !value.is_empty())
            .unwrap_or("root");
        let zip_file_name = format!("{base_name}.zip");
        let (sender, receiver) = mpsc::channel::<Result<Bytes, io::Error>>(16);
        let error_sender = sender.clone();
        tokio::task::spawn_blocking(move || {
            let mut writer = ZipWriter::new_stream(ChannelWriter { sender });
            let options = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated);
            let mut read_buffer = vec![0u8; ZIP_IO_BUFFER_SIZE];
            let write_result: Result<(), String> = (|| {
                for (archive_name, file_path) in files_to_zip {
                    writer
                        .start_file(&archive_name, options)
                        .map_err(|error| format!("写入 ZIP 条目头失败：{error}"))?;
                    let mut source_file = fs::File::open(&file_path)
                        .map_err(|error| format!("读取待打包文件失败：{error}"))?;
                    loop {
                        let read_count = source_file
                            .read(&mut read_buffer)
                            .map_err(|error| format!("读取待打包文件块失败：{error}"))?;
                        if read_count == 0 {
                            break;
                        }
                        writer
                            .write_all(&read_buffer[..read_count])
                            .map_err(|error| format!("写入 ZIP 数据流失败：{error}"))?;
                    }
                }
                writer
                    .finish()
                    .map_err(|error| format!("结束 ZIP 归档流失败：{error}"))?;
                Ok(())
            })();
            if let Err(message) = write_result {
                let _ = error_sender.blocking_send(Err(io::Error::other(message)));
            }
        });
        return Ok(StreamDownload {
            body: Body::from_stream(ReceiverStream::new(receiver)),
            content_type: "application/zip".to_string(),
            content_length: None,
            file_name: zip_file_name,
        });
    }

    let file = tokio::fs::File::open(&target).await.map_err(|_| {
        (
            StatusCode::NOT_FOUND,
            format!("文件不存在：{clean_path}"),
        )
    })?;
    let file_size = metadata.len();
    let file_name = target
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("file")
        .to_string();
    let stream = ReaderStream::with_capacity(file, LOCAL_STREAM_CHUNK_SIZE);
    Ok(StreamDownload {
        body: Body::from_stream(stream),
        content_type: guess_content_type(&file_name),
        content_length: Some(file_size),
        file_name,
    })
}

pub async fn read_bytes(
    root: &Path,
    relative_path: &str,
    max_bytes: Option<usize>,
) -> Result<Vec<u8>, (StatusCode, String)> {
    let clean_path = normalize_relative_path(relative_path, false)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let (_, target) = resolve_local_path(root, &clean_path, false, true)?;
    let metadata = fs::metadata(&target).map_err(|_| {
        (
            StatusCode::NOT_FOUND,
            format!("文件不存在：{clean_path}"),
        )
    })?;
    if !metadata.is_file() {
        return Err((
            StatusCode::NOT_FOUND,
            format!("文件不存在：{clean_path}"),
        ));
    }
    let mut file = tokio::fs::File::open(&target).await.map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("打开文件失败：{error}"),
        )
    })?;
    let mut buffer = Vec::new();
    match max_bytes {
        Some(limit) => {
            let mut limited = file.take(limit as u64);
            limited.read_to_end(&mut buffer).await.map_err(|error| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("读取文件失败：{error}"),
                )
            })?;
        }
        None => {
            file.read_to_end(&mut buffer).await.map_err(|error| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("读取文件失败：{error}"),
                )
            })?;
        }
    }
    Ok(buffer)
}

pub fn move_entry(
    root: &Path,
    source_path: &str,
    target_path: &str,
) -> Result<(), (StatusCode, String)> {
    let clean_source = normalize_relative_path(source_path, false)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let clean_target = normalize_relative_path(target_path, false)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let (_, source_absolute) = resolve_local_path(root, &clean_source, false, true)?;
    let (_, target_absolute) = resolve_local_path(root, &clean_target, false, false)?;
    if let Some(parent) = target_absolute.parent() {
        fs::create_dir_all(parent).map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("创建目标父目录失败：{error}"),
            )
        })?;
    }
    fs::rename(&source_absolute, &target_absolute).map_err(|error| {
        (
            StatusCode::BAD_REQUEST,
            format!("移动或重命名失败：{error}"),
        )
    })
}

pub fn delete_entry(root: &Path, relative_path: &str) -> Result<(), (StatusCode, String)> {
    let clean_path = normalize_relative_path(relative_path, false)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let (parent_relative, leaf_name) = match clean_path.rsplit_once('/') {
        Some((parent, leaf)) => (parent, leaf),
        None => ("", clean_path.as_str()),
    };
    let (canonical_root, canonical_parent) =
        match resolve_local_path(root, parent_relative, true, true) {
            Ok(resolved) => resolved,
            Err((StatusCode::NOT_FOUND, _)) => return Ok(()),
            Err(error) => return Err(error),
        };
    let candidate = canonical_parent.join(leaf_name);
    let metadata = match fs::symlink_metadata(&candidate) {
        Ok(value) => value,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("查询删除目标失败：{error}"),
            ));
        }
    };
    if metadata.file_type().is_symlink() {
        if let Ok(resolved) = fs::canonicalize(&candidate)
            && !resolved.starts_with(&canonical_root)
        {
            return Err((
                StatusCode::BAD_REQUEST,
                "目标路径越出文件源根目录范围。".to_string(),
            ));
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::FileTypeExt;
            if metadata.file_type().is_symlink_dir() {
                return fs::remove_dir(&candidate).map_err(|error| {
                    (
                        StatusCode::BAD_REQUEST,
                        format!("删除符号链接失败：{error}"),
                    )
                });
            }
        }
        return fs::remove_file(&candidate).map_err(|error| {
            (
                StatusCode::BAD_REQUEST,
                format!("删除符号链接失败：{error}"),
            )
        });
    }
    let resolved = fs::canonicalize(&candidate).map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("解析删除目标路径失败：{error}"),
        )
    })?;
    if !resolved.starts_with(&canonical_root) {
        return Err((
            StatusCode::BAD_REQUEST,
            "目标路径越出文件源根目录范围。".to_string(),
        ));
    }
    let result = if metadata.is_dir() {
        fs::remove_dir_all(&resolved)
    } else {
        fs::remove_file(&resolved)
    };
    result.map_err(|error| (StatusCode::BAD_REQUEST, format!("删除目标失败：{error}")))
}

pub fn stat_entry(
    root: &Path,
    public_prefix: &str,
    relative_path: &str,
) -> Result<FileStatInfo, (StatusCode, String)> {
    let clean_path = normalize_relative_path(relative_path, true)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let (_, target) = match resolve_local_path(root, &clean_path, true, true) {
        Ok(resolved) => resolved,
        Err((StatusCode::NOT_FOUND, _)) => {
            return Ok(FileStatInfo {
                exists: false,
                is_dir: false,
                size: 0,
                mtime_ms: 0,
                content_type: String::new(),
                public_url: String::new(),
            });
        }
        Err(error) => return Err(error),
    };
    let metadata = fs::metadata(&target).map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("读取文件元数据失败：{error}"),
        )
    })?;
    let is_dir = metadata.is_dir();
    let file_name = target
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("");
    Ok(FileStatInfo {
        exists: true,
        is_dir,
        size: if is_dir { 0 } else { metadata.len() },
        mtime_ms: modified_millis(&metadata),
        content_type: if is_dir {
            "inode/directory".to_string()
        } else {
            guess_content_type(file_name)
        },
        public_url: build_public_url(public_prefix, &clean_path, is_dir).unwrap_or_default(),
    })
}
