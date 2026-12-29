use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use axum::ServiceExt;
use tasknexus_plugin_file_center::{FileCenterState, build_service};
use tracing::info;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt().init();
    let bind_addr: SocketAddr = std::env::var("PLUGIN_BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:18106".to_string())
        .parse()?;
    let data_dir = std::env::var("PLUGIN_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(".file_center_data"));
    let state = Arc::new(FileCenterState::new(data_dir));
    let service = build_service(state);
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    info!("TaskNexus File Center 插件 Worker 已启动：{bind_addr}");
    axum::serve(
        listener,
        ServiceExt::<axum::extract::Request>::into_make_service(service),
    )
    .await?;
    Ok(())
}
