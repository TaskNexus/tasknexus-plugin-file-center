use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::{body::Body, extract::multipart::Field, http::StatusCode};
use bytes::Bytes;
use russh::client::{self, Handle};
use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate, decode_secret_key};
use russh_sftp::client::SftpSession;
use russh_sftp::client::error::Error as SftpClientError;
use russh_sftp::protocol::{OpenFlags, StatusCode as SftpStatusCode};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use crate::drivers::{FileEntryItem, FileStatInfo, ListingResult, StreamDownload};
use crate::path::{
    build_public_url, guess_content_type, join_relative_path, normalize_relative_path,
};
use crate::{FileCenterState, FileSourceRow};

const SFTP_CONNECT_TIMEOUT_SECONDS: u64 = 15;
const SFTP_STREAM_CHUNK_SIZE: usize = 256 * 1024;
const SFTP_MAX_SEARCH_DEPTH: usize = 16;

struct SftpClientHandler;

impl client::Handler for SftpClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

struct SftpConnection {
    _session: Handle<SftpClientHandler>,
    sftp: SftpSession,
}

pub fn normalize_sftp_root(root_path: &str) -> Result<String, String> {
    if root_path.contains('\0') {
        return Err("SFTP 根目录路径包含非法空字节。".to_string());
    }
    let replaced = root_path.replace('\\', "/");
    let mut parts = Vec::new();
    for segment in replaced.trim().split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return Err("SFTP 根目录路径禁止包含上级目录跳转。".to_string());
        }
        parts.push(segment);
    }
    if parts.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(format!("/{}", parts.join("/")))
    }
}

pub fn build_sftp_remote_path(root_path: &str, relative_path: &str) -> Result<String, String> {
    let clean_root = normalize_sftp_root(root_path)?;
    let clean_relative = normalize_relative_path(relative_path, true)?;
    if clean_relative.is_empty() {
        return Ok(clean_root);
    }
    if clean_root == "/" {
        Ok(format!("/{clean_relative}"))
    } else {
        Ok(format!("{clean_root}/{clean_relative}"))
    }
}

fn is_not_found_error(error: &SftpClientError) -> bool {
    matches!(
        error,
        SftpClientError::Status(status) if status.status_code == SftpStatusCode::NoSuchFile
    )
}

fn map_sftp_error(error: SftpClientError, action_label: &str) -> (StatusCode, String) {
    match &error {
        SftpClientError::Status(status) if status.status_code == SftpStatusCode::NoSuchFile => (
            StatusCode::NOT_FOUND,
            format!("{action_label}失败：目标文件或目录不存在。"),
        ),
        SftpClientError::Status(status)
            if status.status_code == SftpStatusCode::PermissionDenied =>
        {
            (
                StatusCode::FORBIDDEN,
                format!("{action_label}失败：SFTP 服务器拒绝访问。"),
            )
        }
        _ => (
            StatusCode::BAD_GATEWAY,
            format!("{action_label}失败：{error}"),
        ),
    }
}

pub fn is_private_key_secret(secret: &str) -> bool {
    secret.trim_start().starts_with("-----BEGIN ")
}

async fn connect_sftp(
    state: &FileCenterState,
    source: &FileSourceRow,
) -> Result<SftpConnection, (StatusCode, String)> {
    let host = source.host.trim();
    if host.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "SFTP 文件源必须填写服务器主机地址。".to_string(),
        ));
    }
    let port: u16 = if source.port <= 0 {
        22
    } else if source.port > 65535 {
        return Err((
            StatusCode::BAD_REQUEST,
            "SFTP 端口号必须在 1 到 65535 之间。".to_string(),
        ));
    } else {
        source.port as u16
    };
    let secret = state.decrypt_secret(&source.encrypted_secret).await?;
    let username = source.username.trim().to_string();

    let mut config = client::Config::default();
    config.inactivity_timeout = Some(Duration::from_secs(600));
    let mut session = tokio::time::timeout(
        Duration::from_secs(SFTP_CONNECT_TIMEOUT_SECONDS),
        client::connect(Arc::new(config), (host, port), SftpClientHandler),
    )
    .await
    .map_err(|_| {
        (
            StatusCode::BAD_GATEWAY,
            format!("连接 SFTP 服务器 {host}:{port} 超时。"),
        )
    })?
    .map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            format!("连接 SFTP 服务器 {host}:{port} 失败：{error}"),
        )
    })?;

    let authenticated = if is_private_key_secret(&secret) {
        let key = decode_secret_key(secret.trim(), None).map_err(|error| {
            (
                StatusCode::BAD_REQUEST,
                format!("解析 SFTP 私钥失败：{error}"),
            )
        })?;
        let hash_algorithm = session
            .best_supported_rsa_hash()
            .await
            .ok()
            .flatten()
            .flatten();
        let key_with_hash = PrivateKeyWithHashAlg::new(Arc::new(key), hash_algorithm);
        session
            .authenticate_publickey(&username, key_with_hash)
            .await
            .map_err(|error| {
                (
                    StatusCode::BAD_GATEWAY,
                    format!("SFTP 私钥认证失败：{error}"),
                )
            })?
            .success()
    } else if !secret.is_empty() {
        session
            .authenticate_password(&username, &secret)
            .await
            .map_err(|error| {
                (
                    StatusCode::BAD_GATEWAY,
                    format!("SFTP 密码认证失败：{error}"),
                )
            })?
            .success()
    } else {
        session
            .authenticate_none(&username)
            .await
            .map_err(|error| {
                (
                    StatusCode::BAD_GATEWAY,
                    format!("SFTP 无密码认证失败：{error}"),
                )
            })?
            .success()
    };

    if !authenticated {
        return Err((
            StatusCode::FORBIDDEN,
            format!("SFTP 服务器 {host}:{port} 身份认证失败，请检查用户名、密码或私钥配置。"),
        ));
    }

    let channel = session.channel_open_session().await.map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            format!("打开 SFTP 会话通道失败：{error}"),
        )
    })?;
    channel
        .request_subsystem(true, "sftp")
        .await
        .map_err(|error| {
            (
                StatusCode::BAD_GATEWAY,
                format!("请求 SFTP 子系统失败：{error}"),
            )
        })?;
    let sftp = SftpSession::new(channel.into_stream())
        .await
        .map_err(|error| {
            (
                StatusCode::BAD_GATEWAY,
                format!("初始化 SFTP 会话失败：{error}"),
            )
        })?;
    Ok(SftpConnection {
        _session: session,
        sftp,
    })
}

async fn ensure_remote_directories(
    sftp: &SftpSession,
    remote_directory: &str,
) -> Result<(), (StatusCode, String)> {
    let mut current = String::new();
    for segment in remote_directory.split('/').filter(|part| !part.is_empty()) {
        current.push('/');
        current.push_str(segment);
        match sftp.metadata(&current).await {
            Ok(_) => {}
            Err(error) if is_not_found_error(&error) => {
                sftp.create_dir(&current)
                    .await
                    .map_err(|create_error| map_sftp_error(create_error, "创建远端目录"))?;
            }
            Err(error) => return Err(map_sftp_error(error, "检查远端目录")),
        }
    }
    Ok(())
}

fn parent_posix_path(remote_path: &str) -> String {
    match remote_path.rsplit_once('/') {
        Some(("", _)) | None => "/".to_string(),
        Some((parent, _)) => parent.to_string(),
    }
}

pub async fn test_connection(
    state: &FileCenterState,
    source: &FileSourceRow,
) -> Result<Value, (StatusCode, String)> {
    let clean_root = normalize_sftp_root(&source.root_path)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let connection = connect_sftp(state, source).await?;
    let entries = connection
        .sftp
        .read_dir(&clean_root)
        .await
        .map_err(|error| map_sftp_error(error, "SFTP 连接测试"))?;
    let item_count = entries.count();
    Ok(json!({
        "ok": true,
        "driver": "sftp",
        "host": source.host.trim(),
        "port": if source.port <= 0 { 22 } else { source.port },
        "root_path": clean_root,
        "capabilities": {
            "allow_upload": true,
            "allow_delete": true,
            "allow_search": true,
            "allow_archive": false,
            "auth": true
        },
        "item_count": item_count
    }))
}

async fn walk_sftp_search(
    sftp: &SftpSession,
    remote_root: &str,
    base_clean_path: &str,
    keyword_lower: &str,
    public_prefix: &str,
) -> Result<Vec<FileEntryItem>, (StatusCode, String)> {
    let mut entries = Vec::new();
    let mut pending: Vec<(String, String, usize)> = vec![(remote_root.to_string(), String::new(), 0)];
    while let Some((remote_directory, relative_prefix, depth)) = pending.pop() {
        let directory_entries = match sftp.read_dir(&remote_directory).await {
            Ok(list) => list,
            Err(error) if depth == 0 => {
                return Err(map_sftp_error(error, "读取目录"));
            }
            Err(_) => continue,
        };
        for item in directory_entries {
            let file_name = item.file_name();
            if file_name == "." || file_name == ".." {
                continue;
            }
            let metadata = item.metadata();
            let is_dir = metadata.file_type().is_dir();
            let relative_from_current = if relative_prefix.is_empty() {
                file_name.clone()
            } else {
                format!("{relative_prefix}/{file_name}")
            };
            if relative_from_current
                .to_ascii_lowercase()
                .contains(keyword_lower)
            {
                let full_relative = join_relative_path(base_clean_path, &relative_from_current)
                    .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
                entries.push(FileEntryItem {
                    name: relative_from_current.clone(),
                    path: full_relative.clone(),
                    is_dir,
                    size: if is_dir {
                        0
                    } else {
                        metadata.size.unwrap_or(0)
                    },
                    mtime_ms: i64::from(metadata.mtime.unwrap_or(0)) * 1000,
                    content_type: if is_dir {
                        "inode/directory".to_string()
                    } else {
                        guess_content_type(&file_name)
                    },
                    public_url: build_public_url(public_prefix, &full_relative, is_dir)
                        .unwrap_or_default(),
                });
            }
            if is_dir && depth + 1 < SFTP_MAX_SEARCH_DEPTH {
                let child_remote = if remote_directory == "/" {
                    format!("/{file_name}")
                } else {
                    format!("{}/{file_name}", remote_directory.trim_end_matches('/'))
                };
                pending.push((child_remote, relative_from_current, depth + 1));
            }
        }
    }
    Ok(entries)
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
    let remote_directory = build_sftp_remote_path(&source.root_path, &clean_path)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let connection = connect_sftp(state, source).await?;
    let keyword_lower = search.trim().to_ascii_lowercase();
    let entries = if !keyword_lower.is_empty() {
        walk_sftp_search(
            &connection.sftp,
            &remote_directory,
            &clean_path,
            &keyword_lower,
            public_prefix,
        )
        .await?
    } else {
        let directory_entries = connection
            .sftp
            .read_dir(&remote_directory)
            .await
            .map_err(|error| map_sftp_error(error, "读取目录"))?;
        let mut items = Vec::new();
        for item in directory_entries {
            let file_name = item.file_name();
            if file_name == "." || file_name == ".." {
                continue;
            }
            let metadata = item.metadata();
            let is_dir = metadata.file_type().is_dir();
            let full_relative = join_relative_path(&clean_path, &file_name)
                .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
            items.push(FileEntryItem {
                name: file_name.clone(),
                path: full_relative.clone(),
                is_dir,
                size: if is_dir {
                    0
                } else {
                    metadata.size.unwrap_or(0)
                },
                mtime_ms: i64::from(metadata.mtime.unwrap_or(0)) * 1000,
                content_type: if is_dir {
                    "inode/directory".to_string()
                } else {
                    guess_content_type(&file_name)
                },
                public_url: build_public_url(public_prefix, &full_relative, is_dir)
                    .unwrap_or_default(),
            });
        }
        items
    };
    Ok(ListingResult {
        path: clean_path,
        capabilities: json!({
            "allow_upload": true,
            "allow_delete": true,
            "allow_search": true,
            "allow_archive": false
        }),
        entries,
    })
}

pub async fn create_directory(
    state: &FileCenterState,
    source: &FileSourceRow,
    relative_path: &str,
) -> Result<(), (StatusCode, String)> {
    let remote_directory = build_sftp_remote_path(&source.root_path, relative_path)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let connection = connect_sftp(state, source).await?;
    ensure_remote_directories(&connection.sftp, &remote_directory).await
}

pub async fn upload_multipart_field(
    state: &FileCenterState,
    source: &FileSourceRow,
    relative_path: &str,
    mut field: Field<'_>,
) -> Result<u64, (StatusCode, String)> {
    let remote_file = build_sftp_remote_path(&source.root_path, relative_path)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let parent_directory = parent_posix_path(&remote_file);
    let connection = connect_sftp(state, source).await?;
    ensure_remote_directories(&connection.sftp, &parent_directory).await?;
    let mut remote_handle = connection
        .sftp
        .open_with_flags(
            &remote_file,
            OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
        )
        .await
        .map_err(|error| map_sftp_error(error, "打开 SFTP 目标文件"))?;
    let mut written: u64 = 0;
    loop {
        match field.chunk().await {
            Ok(Some(chunk)) => {
                remote_handle.write_all(&chunk).await.map_err(|error| {
                    (
                        StatusCode::BAD_GATEWAY,
                        format!("写入 SFTP 文件失败：{error}"),
                    )
                })?;
                written += chunk.len() as u64;
            }
            Ok(None) => break,
            Err(error) => {
                let _ = remote_handle.shutdown().await;
                let _ = connection.sftp.remove_file(&remote_file).await;
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("读取上传文件流失败：{error}"),
                ));
            }
        }
    }
    remote_handle.flush().await.map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            format!("刷新 SFTP 文件缓冲区失败：{error}"),
        )
    })?;
    remote_handle.shutdown().await.map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            format!("关闭 SFTP 文件句柄失败：{error}"),
        )
    })?;
    Ok(written)
}

pub async fn upload_bytes(
    state: &FileCenterState,
    source: &FileSourceRow,
    relative_path: &str,
    payload: &[u8],
) -> Result<u64, (StatusCode, String)> {
    let remote_file = build_sftp_remote_path(&source.root_path, relative_path)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let parent_directory = parent_posix_path(&remote_file);
    let connection = connect_sftp(state, source).await?;
    ensure_remote_directories(&connection.sftp, &parent_directory).await?;
    let mut remote_handle = connection
        .sftp
        .open_with_flags(
            &remote_file,
            OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
        )
        .await
        .map_err(|error| map_sftp_error(error, "打开 SFTP 目标文件"))?;
    remote_handle.write_all(payload).await.map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            format!("写入 SFTP 文件失败：{error}"),
        )
    })?;
    remote_handle.flush().await.map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            format!("刷新 SFTP 文件缓冲区失败：{error}"),
        )
    })?;
    remote_handle.shutdown().await.map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            format!("关闭 SFTP 文件句柄失败：{error}"),
        )
    })?;
    Ok(payload.len() as u64)
}

pub async fn upload_file_path(
    state: &FileCenterState,
    source: &FileSourceRow,
    relative_path: &str,
    local_file_path: &Path,
) -> Result<u64, (StatusCode, String)> {
    let remote_file = build_sftp_remote_path(&source.root_path, relative_path)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let parent_directory = parent_posix_path(&remote_file);
    let mut local_file = tokio::fs::File::open(local_file_path).await.map_err(|error| {
        (
            StatusCode::NOT_FOUND,
            format!("打开本地待上传文件失败：{error}"),
        )
    })?;
    let connection = connect_sftp(state, source).await?;
    ensure_remote_directories(&connection.sftp, &parent_directory).await?;
    let mut remote_handle = connection
        .sftp
        .open_with_flags(
            &remote_file,
            OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
        )
        .await
        .map_err(|error| map_sftp_error(error, "打开 SFTP 目标文件"))?;
    let copied = tokio::io::copy(&mut local_file, &mut remote_handle)
        .await
        .map_err(|error| {
            (
                StatusCode::BAD_GATEWAY,
                format!("流式上传到 SFTP 失败：{error}"),
            )
        })?;
    remote_handle.flush().await.map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            format!("刷新 SFTP 文件缓冲区失败：{error}"),
        )
    })?;
    remote_handle.shutdown().await.map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            format!("关闭 SFTP 文件句柄失败：{error}"),
        )
    })?;
    Ok(copied)
}

pub async fn download_stream(
    state: &FileCenterState,
    source: &FileSourceRow,
    raw_path: &str,
    archive: bool,
) -> Result<StreamDownload, (StatusCode, String)> {
    if archive {
        return Err((
            StatusCode::BAD_REQUEST,
            "SFTP 文件源暂不支持目录打包下载。".to_string(),
        ));
    }
    let clean_path = normalize_relative_path(raw_path, false)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let remote_file = build_sftp_remote_path(&source.root_path, &clean_path)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let file_name = clean_path
        .rsplit('/')
        .next()
        .unwrap_or("file")
        .to_string();
    let connection = connect_sftp(state, source).await?;
    let metadata = connection
        .sftp
        .metadata(&remote_file)
        .await
        .map_err(|error| map_sftp_error(error, "下载文件"))?;
    if metadata.file_type().is_dir() {
        return Err((
            StatusCode::BAD_REQUEST,
            "不能直接下载目录，请选择具体文件。".to_string(),
        ));
    }
    let content_length = metadata.size;
    let mut remote_handle = connection
        .sftp
        .open(&remote_file)
        .await
        .map_err(|error| map_sftp_error(error, "打开 SFTP 下载文件"))?;

    let (sender, receiver) = mpsc::channel::<Result<Bytes, io::Error>>(16);
    tokio::spawn(async move {
        let _keep_alive = connection;
        let mut buffer = vec![0u8; SFTP_STREAM_CHUNK_SIZE];
        loop {
            match remote_handle.read(&mut buffer).await {
                Ok(0) => break,
                Ok(count) => {
                    if sender
                        .send(Ok(Bytes::copy_from_slice(&buffer[..count])))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(error) => {
                    let _ = sender
                        .send(Err(io::Error::other(format!("读取 SFTP 文件流失败：{error}"))))
                        .await;
                    break;
                }
            }
        }
    });

    Ok(StreamDownload {
        body: Body::from_stream(ReceiverStream::new(receiver)),
        content_type: guess_content_type(&file_name),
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
    let remote_file = build_sftp_remote_path(&source.root_path, relative_path)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let connection = connect_sftp(state, source).await?;
    let mut remote_handle = connection
        .sftp
        .open(&remote_file)
        .await
        .map_err(|error| map_sftp_error(error, "读取文件"))?;
    let mut buffer = Vec::new();
    match max_bytes {
        Some(limit) => {
            let mut limited = remote_handle.take(limit as u64);
            limited.read_to_end(&mut buffer).await.map_err(|error| {
                (
                    StatusCode::BAD_GATEWAY,
                    format!("读取 SFTP 文件内容失败：{error}"),
                )
            })?;
        }
        None => {
            remote_handle.read_to_end(&mut buffer).await.map_err(|error| {
                (
                    StatusCode::BAD_GATEWAY,
                    format!("读取 SFTP 文件内容失败：{error}"),
                )
            })?;
        }
    }
    Ok(buffer)
}

pub async fn move_entry(
    state: &FileCenterState,
    source: &FileSourceRow,
    source_path: &str,
    target_path: &str,
) -> Result<(), (StatusCode, String)> {
    let remote_source = build_sftp_remote_path(&source.root_path, source_path)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let remote_target = build_sftp_remote_path(&source.root_path, target_path)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let parent_target = parent_posix_path(&remote_target);
    let connection = connect_sftp(state, source).await?;
    ensure_remote_directories(&connection.sftp, &parent_target).await?;
    let posix_supported = connection
        .sftp
        .posix_rename(&remote_source, &remote_target)
        .await
        .map_err(|error| map_sftp_error(error, "移动或重命名"))?;
    if !posix_supported {
        connection
            .sftp
            .rename(&remote_source, &remote_target)
            .await
            .map_err(|error| map_sftp_error(error, "移动或重命名"))?;
    }
    Ok(())
}

async fn remove_remote_recursive(
    sftp: &SftpSession,
    remote_target: &str,
) -> Result<(), (StatusCode, String)> {
    let metadata = match sftp.symlink_metadata(remote_target).await {
        Ok(value) => value,
        Err(error) if is_not_found_error(&error) => return Ok(()),
        Err(error) => return Err(map_sftp_error(error, "查询删除目标")),
    };
    if metadata.file_type().is_dir() {
        let mut stack = vec![(remote_target.to_string(), false)];
        while let Some((current_path, expanded)) = stack.pop() {
            if expanded {
                sftp.remove_dir(&current_path)
                    .await
                    .map_err(|error| map_sftp_error(error, "删除远端目录"))?;
                continue;
            }
            stack.push((current_path.clone(), true));
            let children = sftp
                .read_dir(&current_path)
                .await
                .map_err(|error| map_sftp_error(error, "扫描待删除远端目录"))?;
            for child in children {
                let child_name = child.file_name();
                if child_name == "." || child_name == ".." {
                    continue;
                }
                let child_path = format!("{}/{child_name}", current_path.trim_end_matches('/'));
                if child.file_type().is_dir() {
                    stack.push((child_path, false));
                } else {
                    sftp.remove_file(&child_path)
                        .await
                        .map_err(|error| map_sftp_error(error, "删除远端文件"))?;
                }
            }
        }
        Ok(())
    } else {
        sftp.remove_file(remote_target)
            .await
            .map_err(|error| map_sftp_error(error, "删除远端文件"))
    }
}

pub async fn delete_entry(
    state: &FileCenterState,
    source: &FileSourceRow,
    relative_path: &str,
) -> Result<(), (StatusCode, String)> {
    let remote_target = build_sftp_remote_path(&source.root_path, relative_path)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let connection = connect_sftp(state, source).await?;
    remove_remote_recursive(&connection.sftp, &remote_target).await
}

pub async fn stat_entry(
    state: &FileCenterState,
    source: &FileSourceRow,
    public_prefix: &str,
    relative_path: &str,
) -> Result<FileStatInfo, (StatusCode, String)> {
    let remote_target = build_sftp_remote_path(&source.root_path, relative_path)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let connection = connect_sftp(state, source).await?;
    let metadata = match connection.sftp.metadata(&remote_target).await {
        Ok(value) => value,
        Err(error) if is_not_found_error(&error) => {
            return Ok(FileStatInfo {
                exists: false,
                is_dir: false,
                size: 0,
                mtime_ms: 0,
                content_type: String::new(),
                public_url: String::new(),
            });
        }
        Err(error) => return Err(map_sftp_error(error, "查询文件信息")),
    };
    let is_dir = metadata.file_type().is_dir();
    let file_name = relative_path.rsplit('/').next().unwrap_or("");
    Ok(FileStatInfo {
        exists: true,
        is_dir,
        size: if is_dir { 0 } else { metadata.size.unwrap_or(0) },
        mtime_ms: i64::from(metadata.mtime.unwrap_or(0)) * 1000,
        content_type: if is_dir {
            "inode/directory".to_string()
        } else {
            guess_content_type(file_name)
        },
        public_url: build_public_url(public_prefix, relative_path, is_dir).unwrap_or_default(),
    })
}
