use serde_json::{Value, json};

pub const MAX_TEXT_EDIT_BYTES: usize = 5 * 1024 * 1024;
pub const DEFAULT_ENTRIES_PAGE_SIZE: usize = 50;
pub const MAX_ENTRIES_PAGE_SIZE: usize = 200;

pub fn normalize_relative_path(raw_path: &str, allow_root: bool) -> Result<String, String> {
    if raw_path.contains('\0') {
        return Err("路径包含非法段（不允许包含 .. 或空字节）。".to_string());
    }
    let replaced = raw_path.replace('\\', "/");
    let trimmed = replaced.trim();
    if trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':' {
        return Err("禁止使用带盘符的绝对路径。".to_string());
    }
    let mut segments = Vec::new();
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return Err("路径包含非法段（不允许包含 .. 或空字节）。".to_string());
        }
        segments.push(segment);
    }
    let normalized = segments.join("/");
    if normalized.is_empty() && !allow_root {
        return Err("目标路径不能为空。".to_string());
    }
    Ok(normalized)
}

pub fn join_relative_path(parent_path: &str, child_name: &str) -> Result<String, String> {
    let clean_parent = normalize_relative_path(parent_path, true)?;
    let clean_child = normalize_relative_path(child_name, false)?;
    if clean_parent.is_empty() {
        Ok(clean_child)
    } else {
        Ok(format!("{clean_parent}/{clean_child}"))
    }
}

pub fn percent_encode_segment(segment: &str) -> String {
    let mut output = String::with_capacity(segment.len());
    for byte in segment.as_bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            output.push(*byte as char);
        } else {
            output.push_str(&format!("%{byte:02X}"));
        }
    }
    output
}

pub fn percent_encode_path_keep_slash(path: &str) -> String {
    path.split('/')
        .map(percent_encode_segment)
        .collect::<Vec<_>>()
        .join("/")
}

pub fn build_public_url(prefix: &str, raw_path: &str, is_dir: bool) -> Result<String, String> {
    let base = prefix.trim().trim_end_matches('/');
    if base.is_empty() {
        return Ok(String::new());
    }
    let relative = normalize_relative_path(raw_path, true)?;
    if relative.is_empty() {
        return Ok(format!("{base}/"));
    }
    let encoded = percent_encode_path_keep_slash(&relative);
    let suffix = if is_dir { "/" } else { "" };
    Ok(format!("{base}/{encoded}{suffix}"))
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
    let clean_root = normalize_relative_path(root_path, true)?;
    let clean_relative = normalize_relative_path(relative_path, true)?;
    let combined = match (clean_root.is_empty(), clean_relative.is_empty()) {
        (true, true) => String::new(),
        (false, true) => clean_root,
        (true, false) => clean_relative,
        (false, false) => format!("{clean_root}/{clean_relative}"),
    };
    if combined.is_empty() {
        return Ok(format!("{clean_base}/"));
    }
    let encoded = percent_encode_path_keep_slash(&combined);
    let suffix = if trailing_slash { "/" } else { "" };
    Ok(format!("{clean_base}/{encoded}{suffix}"))
}

pub fn build_browser_link(source_slug: &str, relative_path: &str) -> Result<Value, String> {
    let clean_relative = normalize_relative_path(relative_path, true)?;
    let parent_directory = match clean_relative.rsplit_once('/') {
        Some((parent, _)) => parent.to_string(),
        None => String::new(),
    };
    let mut query_parts = vec![format!("source={}", percent_encode_segment(source_slug))];
    if !parent_directory.is_empty() {
        query_parts.push(format!(
            "path={}",
            percent_encode_path_keep_slash(&parent_directory)
        ));
    }
    Ok(json!({
        "source": source_slug,
        "dir_path": parent_directory,
        "file_path": clean_relative,
        "url": format!("/file-center?{}", query_parts.join("&"))
    }))
}

pub fn guess_content_type(file_name: &str) -> String {
    let lower = file_name.to_ascii_lowercase();
    if lower.ends_with(".perfetto-trace") || lower.ends_with(".pftrace") {
        "application/octet-stream".to_string()
    } else if lower.ends_with(".pbtx") {
        "text/plain; charset=utf-8".to_string()
    } else if lower.ends_with(".json") {
        "application/json".to_string()
    } else if lower.ends_with(".txt") || lower.ends_with(".log") {
        "text/plain".to_string()
    } else if lower.ends_with(".md") {
        "text/markdown".to_string()
    } else if lower.ends_with(".csv") {
        "text/csv".to_string()
    } else if lower.ends_with(".html") || lower.ends_with(".htm") {
        "text/html".to_string()
    } else if lower.ends_with(".css") {
        "text/css".to_string()
    } else if lower.ends_with(".js") || lower.ends_with(".mjs") {
        "application/javascript".to_string()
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
    } else if lower.ends_with(".gif") {
        "image/gif".to_string()
    } else if lower.ends_with(".bmp") {
        "image/bmp".to_string()
    } else if lower.ends_with(".svg") {
        "image/svg+xml".to_string()
    } else if lower.ends_with(".mp4") || lower.ends_with(".m4v") {
        "video/mp4".to_string()
    } else if lower.ends_with(".webm") {
        "video/webm".to_string()
    } else if lower.ends_with(".mov") {
        "video/quicktime".to_string()
    } else if lower.ends_with(".ogg") || lower.ends_with(".ogv") {
        "video/ogg".to_string()
    } else if lower.ends_with(".pdf") {
        "application/pdf".to_string()
    } else if lower.ends_with(".zip") {
        "application/zip".to_string()
    } else if lower.ends_with(".gz") || lower.ends_with(".tgz") {
        "application/gzip".to_string()
    } else if lower.ends_with(".apk") {
        "application/vnd.android.package-archive".to_string()
    } else {
        "application/octet-stream".to_string()
    }
}

pub fn parse_positive_int(
    raw_value: Option<&str>,
    default_value: usize,
    field_label: &str,
) -> Result<usize, String> {
    let Some(text) = raw_value.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(default_value);
    };
    let parsed = text
        .parse::<usize>()
        .map_err(|_| format!("{field_label}必须为正整数。"))?;
    if parsed < 1 {
        return Err(format!("{field_label}必须为正整数。"));
    }
    Ok(parsed)
}

pub fn parse_positive_int_from_json(
    value: Option<&Value>,
    default_value: usize,
    field_label: &str,
) -> Result<usize, String> {
    let Some(raw) = value else {
        return Ok(default_value);
    };
    if raw.is_null() {
        return Ok(default_value);
    }
    if raw.is_boolean() {
        return Err(format!("{field_label}必须为正整数。"));
    }
    if let Some(number) = raw.as_i64() {
        if number < 1 {
            return Err(format!("{field_label}必须为正整数。"));
        }
        return Ok(number as usize);
    }
    if let Some(text) = raw.as_str() {
        return parse_positive_int(Some(text), default_value, field_label);
    }
    Err(format!("{field_label}必须为正整数。"))
}
