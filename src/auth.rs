use std::collections::BTreeMap;

use axum::http::{HeaderMap, StatusCode};
use percent_encoding::percent_decode_str;
use serde_json::Value;
use sqlx::{PgPool, Row};

pub const PERMISSION_VIEW: &str = "file_center.view";
pub const PERMISSION_WRITE: &str = "file_center.write";
pub const PERMISSION_DELETE: &str = "file_center.delete";
pub const PERMISSION_MANAGE: &str = "file_center.manage";

#[derive(Debug, Clone)]
pub struct CallerContext {
    pub user_id: i64,
    pub username: String,
    pub platform_role: String,
    pub is_superuser: bool,
    pub is_active: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ActionRule {
    pub allowed_roles: Vec<String>,
    pub allowed_user_ids: Vec<i64>,
}

impl ActionRule {
    pub fn is_configured(&self) -> bool {
        !self.allowed_roles.is_empty() || !self.allowed_user_ids.is_empty()
    }
}

#[derive(Debug, Clone, Default)]
pub struct PluginAccessPolicy {
    pub allowed_roles: Vec<String>,
    pub allowed_user_ids: Vec<i64>,
    pub action_permissions: BTreeMap<String, ActionRule>,
}

impl PluginAccessPolicy {
    pub fn is_restricted(&self) -> bool {
        !self.allowed_roles.is_empty() || !self.allowed_user_ids.is_empty()
    }
}

pub fn decode_http_header_value(raw_value: &str) -> String {
    percent_decode_str(raw_value).decode_utf8_lossy().into_owned()
}

pub fn extract_caller_user_id(headers: &HeaderMap) -> Result<i64, (StatusCode, String)> {
    let raw = headers
        .get("x-tasknexus-user-id")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| (StatusCode::UNAUTHORIZED, "未认证，请先登录。".to_string()))?;
    let user_id = raw
        .parse::<i64>()
        .map_err(|_| (StatusCode::UNAUTHORIZED, "无效的用户身份凭证。".to_string()))?;
    if user_id <= 0 {
        return Err((StatusCode::UNAUTHORIZED, "无效的用户身份凭证。".to_string()));
    }
    Ok(user_id)
}

pub fn extract_optional_caller_user_id(headers: &HeaderMap) -> Option<i64> {
    headers
        .get("x-tasknexus-user-id")
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.trim().parse::<i64>().ok())
        .filter(|user_id| *user_id > 0)
}

pub fn extract_caller_username(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-tasknexus-username")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(decode_http_header_value)
}

fn constant_time_equals(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (left_byte, right_byte) in left.iter().zip(right.iter()) {
        difference |= left_byte ^ right_byte;
    }
    difference == 0
}

pub fn verify_internal_token(
    headers: &HeaderMap,
    expected_token: &str,
) -> Result<(), (StatusCode, String)> {
    let expected = expected_token.trim();
    if expected.is_empty() {
        return Err((
            StatusCode::UNAUTHORIZED,
            "未配置插件内部鉴权令牌，拒绝访问内部接口。".to_string(),
        ));
    }
    let provided = headers
        .get("x-tasknexus-plugin-token")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    if provided.is_empty() || !constant_time_equals(provided.as_bytes(), expected.as_bytes()) {
        return Err((
            StatusCode::UNAUTHORIZED,
            "无效的插件内部鉴权令牌。".to_string(),
        ));
    }
    Ok(())
}

pub fn default_required_role(action: &str) -> Option<&'static str> {
    match action {
        PERMISSION_VIEW => Some("REPORTER"),
        PERMISSION_WRITE => Some("DEVELOPER"),
        PERMISSION_DELETE => Some("MAINTAINER"),
        PERMISSION_MANAGE => Some("OWNER"),
        _ => None,
    }
}

pub fn role_rank(role: &str) -> Option<u8> {
    match role.trim().to_ascii_uppercase().as_str() {
        "REPORTER" => Some(0),
        "DEVELOPER" => Some(1),
        "MAINTAINER" => Some(2),
        "OWNER" => Some(3),
        _ => None,
    }
}

fn is_platform_owner(caller: &CallerContext) -> bool {
    caller.is_superuser || caller.platform_role.trim().eq_ignore_ascii_case("OWNER")
}

pub fn evaluate_platform_permission(
    caller: &CallerContext,
    action: &str,
    policy: &PluginAccessPolicy,
    platform_matrix: &BTreeMap<String, String>,
) -> Result<(), (StatusCode, String)> {
    if !caller.is_active {
        return Err((StatusCode::UNAUTHORIZED, "当前用户已被禁用。".to_string()));
    }
    if is_platform_owner(caller) {
        return Ok(());
    }
    if policy.is_restricted() {
        let user_allowed = policy.allowed_user_ids.contains(&caller.user_id);
        let role_allowed = policy
            .allowed_roles
            .iter()
            .any(|allowed| allowed.trim().eq_ignore_ascii_case(&caller.platform_role));
        if !user_allowed && !role_allowed {
            return Err((
                StatusCode::FORBIDDEN,
                "无权访问文件中心插件。".to_string(),
            ));
        }
    }
    if let Some(rule) = policy.action_permissions.get(action)
        && rule.is_configured()
    {
        let user_allowed = rule.allowed_user_ids.contains(&caller.user_id);
        let role_allowed = rule
            .allowed_roles
            .iter()
            .any(|allowed| allowed.trim().eq_ignore_ascii_case(&caller.platform_role));
        if user_allowed || role_allowed {
            return Ok(());
        }
        return Err((
            StatusCode::FORBIDDEN,
            format!("无权执行操作：{action}。"),
        ));
    }
    let required_role = platform_matrix
        .get(action)
        .map(String::as_str)
        .or_else(|| default_required_role(action))
        .ok_or_else(|| (StatusCode::FORBIDDEN, format!("未知的权限标识：{action}。")))?;
    let required_rank = role_rank(required_role)
        .ok_or_else(|| (StatusCode::FORBIDDEN, format!("无效的角色要求：{required_role}。")))?;
    let caller_rank = role_rank(&caller.platform_role)
        .ok_or_else(|| (StatusCode::FORBIDDEN, "当前用户缺少有效的平台角色。".to_string()))?;
    if caller_rank < required_rank {
        return Err((
            StatusCode::FORBIDDEN,
            format!("权限不足，需要平台角色 {required_role} 及以上。"),
        ));
    }
    Ok(())
}

fn parse_string_list(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(|item| item.trim().to_ascii_uppercase())
                .filter(|item| !item.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn parse_user_id_list(value: Option<&Value>) -> Vec<i64> {
    value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    item.as_i64()
                        .or_else(|| item.as_str().and_then(|text| text.trim().parse::<i64>().ok()))
                })
                .filter(|user_id| *user_id > 0)
                .collect()
        })
        .unwrap_or_default()
}

async fn load_plugin_access_policy(
    pool: &PgPool,
) -> Result<PluginAccessPolicy, (StatusCode, String)> {
    let row = sqlx::query(
        "SELECT allowed_roles, allowed_user_ids, action_permissions
         FROM public.plugin_system_installedplugin
         WHERE plugin_id = 'file_center'
         LIMIT 1",
    )
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("查询插件访问策略失败：{error}"),
        )
    })?;
    let Some(record) = row else {
        return Ok(PluginAccessPolicy::default());
    };
    let allowed_roles_value: Option<Value> =
        record.try_get("allowed_roles").map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("解析插件角色策略失败：{error}"),
            )
        })?;
    let allowed_user_ids_value: Option<Value> =
        record.try_get("allowed_user_ids").map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("解析插件用户策略失败：{error}"),
            )
        })?;
    let action_permissions_value: Option<Value> =
        record.try_get("action_permissions").map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("解析插件操作权限策略失败：{error}"),
            )
        })?;
    let mut action_permissions = BTreeMap::new();
    if let Some(entries) = action_permissions_value.as_ref().and_then(Value::as_object) {
        for (action_key, rule_value) in entries {
            if let Some(rule_object) = rule_value.as_object() {
                let rule = ActionRule {
                    allowed_roles: parse_string_list(rule_object.get("allowed_roles")),
                    allowed_user_ids: parse_user_id_list(rule_object.get("allowed_user_ids")),
                };
                if rule.is_configured() {
                    action_permissions.insert(action_key.clone(), rule);
                }
            }
        }
    }
    Ok(PluginAccessPolicy {
        allowed_roles: parse_string_list(allowed_roles_value.as_ref()),
        allowed_user_ids: parse_user_id_list(allowed_user_ids_value.as_ref()),
        action_permissions,
    })
}

async fn load_platform_permission_matrix(
    pool: &PgPool,
) -> Result<BTreeMap<String, String>, (StatusCode, String)> {
    let row = sqlx::query(
        "SELECT config FROM public.platform_config_platformconfig ORDER BY id ASC LIMIT 1",
    )
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("查询平台权限矩阵失败：{error}"),
        )
    })?;
    let mut matrix = BTreeMap::new();
    let Some(record) = row else {
        return Ok(matrix);
    };
    let config: Option<Value> = record.try_get("config").map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("解析平台权限矩阵失败：{error}"),
        )
    })?;
    if let Some(entries) = config
        .as_ref()
        .and_then(|value| value.get("permission_matrix"))
        .and_then(Value::as_object)
    {
        for (action_key, role_value) in entries {
            if let Some(role_text) = role_value.as_str() {
                let cleaned = role_text.trim().to_ascii_uppercase();
                if !cleaned.is_empty() {
                    matrix.insert(action_key.clone(), cleaned);
                }
            }
        }
    }
    Ok(matrix)
}

pub async fn authenticate_and_authorize(
    pool: &PgPool,
    headers: &HeaderMap,
    action: &str,
) -> Result<CallerContext, (StatusCode, String)> {
    let user_id = extract_caller_user_id(headers)?;
    let header_username = extract_caller_username(headers).unwrap_or_default();
    let row = sqlx::query(
        "SELECT id::bigint AS id,
                COALESCE(username, '') AS username,
                COALESCE(platform_role, '') AS platform_role,
                is_superuser,
                is_active
         FROM public.users_user
         WHERE id = $1
         LIMIT 1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("查询调用用户信息失败：{error}"),
        )
    })?
    .ok_or_else(|| (StatusCode::UNAUTHORIZED, "用户不存在或已失效。".to_string()))?;

    let db_username: String = row.try_get("username").map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("解析调用用户名失败：{error}"),
        )
    })?;
    let caller = CallerContext {
        user_id: row.try_get("id").map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("解析用户 ID 失败：{error}"),
            )
        })?,
        username: if db_username.trim().is_empty() {
            header_username
        } else {
            db_username
        },
        platform_role: row.try_get("platform_role").map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("解析用户平台角色失败：{error}"),
            )
        })?,
        is_superuser: row.try_get("is_superuser").map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("解析管理员标记失败：{error}"),
            )
        })?,
        is_active: row.try_get("is_active").map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("解析用户启用状态失败：{error}"),
            )
        })?,
    };
    let policy = load_plugin_access_policy(pool).await?;
    let matrix = load_platform_permission_matrix(pool).await?;
    evaluate_platform_permission(&caller, action, &policy, &matrix)?;
    Ok(caller)
}
