//! MCP server: the AI-facing tool surface.
//!
//! Security invariant: tools here NEVER return credential plaintext. Host
//! creation/update accepts secrets (write-only), but every read path returns
//! redacted summaries. Credential reveal is exclusively a Web-UI (human) action
//! gated on the master password and is deliberately absent from this surface.
//!
//! Two transports share one tool router:
//! - `serve_http` mounts a Streamable-HTTP service into the daemon's axum app.
//! - `run_stdio_shim` is a thin stdio<->HTTP forwarder so editors that speak
//!   stdio MCP can reach a already-running daemon.

mod guides;

use crate::audit::AuditLog;
use crate::error::ConnectorError;
use crate::state::AppState;
use crate::types::{ExecPayload, HostSpec, KeyName};
use base64::Engine;
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::{Json, Parameters};
use rmcp::model::{JsonObject, ServerCapabilities, ServerInfo};
use rmcp::{ErrorData, ServerHandler, tool, tool_handler, tool_router};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

/// 目录列表的上下文体积保护：默认回 200 条，最多 2000 条。
/// 这不是安全边界，多出来的条目会被标记，调用方可以要更多或换更窄的路径。
const SFTP_LIST_DEFAULT: usize = 200;
const SFTP_LIST_MAX: usize = 2000;

/// 服务调用面审计：动作 + 卡片 + 目标/命令摘要（先抹凭据再限长）+ 结果。
/// 失败同样要记，否则越界试探完全不留痕。
fn audit_call(
    state: &AppState,
    action: &str,
    card: &crate::gateway::ServiceCard,
    mut detail: serde_json::Value,
) {
    let values = card.values();
    if let Some(map) = detail.as_object_mut() {
        for key in ["url", "command", "cwd", "message"] {
            if let Some(text) = map.get(key).and_then(Value::as_str).map(str::to_owned) {
                let cut: String = crate::gateway::scrub_all(&text, &values).chars().take(240).collect();
                map.insert(key.to_string(), Value::String(cut));
            }
        }
    }
    state.audit.record(AuditLog::entry(action).with_detail(detail));
}

/// 调用时的地址来源：优先用调用方给的，没给就用卡片里登记的"服务方网址"。
/// 这样服务方给的原始网址只需填一次，模型不必每次拼。
fn resolve_url(card: &crate::gateway::ServiceCard, given: &str) -> std::result::Result<String, ErrorData> {
    let given = given.trim();
    if !given.is_empty() {
        return Ok(given.to_string());
    }
    card.endpoint().ok_or_else(|| err_to_mcp(ConnectorError::new(
        crate::error::ErrorCode::BadRequest,
        "这张卡片没有填服务方网址：请在卡片里填一个网址，或在调用时给出完整网址",
    )))
}

fn err_to_mcp(e: ConnectorError) -> ErrorData {
    // Surface our structured error code + context as MCP error data so the AI
    // can branch on `code` (e.g. host_key_mismatch vs auth_failed).
    let data = serde_json::to_value(&e).ok();
    ErrorData::internal_error(e.message.clone(), data)
}

/// host 族（host/session/sftp/exec）报错时附带提示：host_id 是不透明哈希不是别名。
fn err_to_mcp_with_host_hint(e: ConnectorError) -> ErrorData {
    let mut d = err_to_mcp(e);
    if d.message.contains("no host with id") {
        d.message.to_mut().push_str("（host_id 必须是 host_list 返回的不透明哈希，不是别名。）");
    }
    d
}

/// 第三级披露：卡片调用失败的两段回执——第一段原错误，第二段自动附该卡 card_guide 全文。
fn card_err_with_guide(
    card: &crate::gateway::ServiceCard,
    e: ConnectorError,
) -> ErrorData {
    error_data_with_guide(card, err_to_mcp(e))
}

/// 同上的 ErrorData 版本：框架层参数解析失败等已是 ErrorData 的错误统一附 guide 段。
fn error_data_with_guide(card: &crate::gateway::ServiceCard, mut d: ErrorData) -> ErrorData {
    let guide = serde_json::to_string_pretty(&card.metadata()).unwrap_or_default();
    d.message = format!(
        "{}\n\n—— 该卡片的完整说明（card_guide 查询参数 card=\"{}\"）——\n{}",
        d.message, card.id, guide
    ).into();
    d
}

/// 拍板二（阻断-4 甲案）：参数解析失败也要给两段回执的卡片调用工具面。
/// `gateway_request`/`gateway_call_mcp`/`gateway_run` 的卡片键是 `card_id`，
/// `card_guide` 的是 `card`；其余工具不在覆盖范围，错误原样透传。
const CARD_KEY_TOOLS_BY_CARD_ID: [&str; 3] = ["gateway_request", "gateway_call_mcp", "gateway_run"];

/// 名单固定头部：第一级披露（常驻名单与 list_cards 共用）。
const ROSTER_HEADER: &str = "以下是本机凭证库全部服务商。要用任何一家，先调 card_guide 拿该卡说明再调。";

/// 名单一行：`名字｜summary`；summary 空则只名字。
/// 存量超宽只在显示层截断加省略号，存储原值不动（见 gateway::truncate_to_cols）。
fn roster_line(card: &Value) -> Value {
    let name = card.get("name").and_then(Value::as_str).unwrap_or("");
    let summary = card.get("summary").and_then(Value::as_str).unwrap_or("");
    let shown_name = crate::gateway::truncate_to_cols(name, 40);
    let line = if summary.is_empty() {
        shown_name
    } else {
        format!(
            "{}｜{}",
            shown_name,
            crate::gateway::truncate_to_cols(summary, 60)
        )
    };
    serde_json::json!({"id": card.get("id"), "name": name, "summary": summary, "line": line})
}

/// 第一级披露名单文本：头部固定一句 + 每卡一行。每次现读数据库。
fn roster_text(state: &AppState) -> Result<String, ConnectorError> {
    let cards = state.vault.service_cards()?;
    let mut text = String::from(ROSTER_HEADER);
    for card in &cards {
        text.push('\n');
        text.push_str(roster_line(card).get("line").and_then(Value::as_str).unwrap_or(""));
    }
    Ok(text)
}

// --- Tool request types (AI-facing input schemas) ---

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AddHostRequest {
    #[serde(flatten)]
    pub spec: HostSpec,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct UpdateHostRequest {
    pub host_id: String,
    #[serde(flatten)]
    pub spec: HostSpec,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct HostIdRequest {
    pub host_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ExecRequest {
    pub host_id: String,
    /// Preferred one-shot command form. Exactly one of argv, script, or raw must be provided.
    #[serde(default)]
    pub argv: Option<Vec<String>>,
    /// Multi-line shell script content. Exactly one of argv, script, or raw must be provided.
    #[serde(default)]
    pub script: Option<String>,
    /// Raw command string. Exactly one of argv, script, or raw must be provided.
    #[serde(default)]
    pub raw: Option<String>,
}

struct NormalizedExecRequest {
    host_id: String,
    payload: ExecPayload,
}

fn exec_payload_from_request(req: ExecRequest) -> Result<NormalizedExecRequest, ErrorData> {
    let selected = [
        req.argv.as_ref().map(|_| "argv"),
        req.script.as_ref().map(|_| "script"),
        req.raw.as_ref().map(|_| "raw"),
    ]
    .into_iter()
    .flatten()
    .count();

    if selected != 1 {
        return Err(ErrorData::invalid_params(
            "exec requires exactly one of argv, script, or raw",
            None,
        ));
    }

    let payload = if let Some(argv) = req.argv {
        ExecPayload::Argv { argv }
    } else if let Some(script) = req.script {
        ExecPayload::Script { script }
    } else if let Some(raw) = req.raw {
        ExecPayload::Raw { raw }
    } else {
        unreachable!("selected count was checked");
    };

    Ok(NormalizedExecRequest {
        host_id: req.host_id,
        payload,
    })
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct OpenPtyRequest {
    pub host_id: String,
    #[serde(default = "default_rows")]
    pub rows: u16,
    #[serde(default = "default_cols")]
    pub cols: u16,
}

fn default_rows() -> u16 {
    24
}
fn default_cols() -> u16 {
    80
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SessionIdRequest {
    pub session_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SendTextRequest {
    pub session_id: String,
    pub text: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SendKeyRequest {
    pub session_id: String,
    pub key: KeyName,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ResizeRequest {
    pub session_id: String,
    pub rows: u16,
    pub cols: u16,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SftpListRequest {
    pub host_id: String,
    pub path: String,
    /// 想拿回多少条：缺省 200，最多 2000。只是体积控制，不是权限。
    #[serde(default)] pub max_entries: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SftpGetRequest {
    pub host_id: String,
    pub path: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SftpPutRequest {
    pub host_id: String,
    pub path: String,
    /// File content. Text is sent as-is (UTF-8).
    pub content: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SftpPutBase64Request {
    pub host_id: String,
    pub path: String,
    /// Base64-encoded file content for small binary-safe uploads.
    pub content_base64: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SftpDownloadFileRequest {
    pub host_id: String,
    pub remote_path: String,
    /// Local destination path. Must be under /tmp or the daemon's current project directory.
    pub local_path: String,
    /// Defaults to false. Set true to overwrite an existing local destination.
    #[serde(default)]
    pub overwrite: bool,
    /// Create missing local parent directories. Defaults to true.
    #[serde(default = "default_true")]
    pub create_parent_dirs: bool,
    /// Streaming buffer size, from 64 KiB through 8 MiB. Defaults to 256 KiB.
    #[serde(default = "default_transfer_chunk_size")]
    pub chunk_size_bytes: usize,
    /// Compare the received stream, local temp file, and remote SHA-256. Defaults to true.
    #[serde(default = "default_true")]
    pub verify_sha256: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SftpUploadFileRequest {
    pub host_id: String,
    /// Local source file path. Must be under /tmp or the daemon's current project directory.
    pub local_path: String,
    pub remote_path: String,
    /// Defaults to false. Set true to replace an existing remote file.
    #[serde(default)]
    pub overwrite: bool,
    /// Create missing remote parent directories. Defaults to true.
    #[serde(default = "default_true")]
    pub create_parent_dirs: bool,
    /// Streaming buffer size, from 64 KiB through 8 MiB. Defaults to 256 KiB.
    #[serde(default = "default_transfer_chunk_size")]
    pub chunk_size_bytes: usize,
    /// Compare local and server-side SHA-256 before commit. Defaults to true.
    #[serde(default = "default_true")]
    pub verify_sha256: bool,
}

fn default_true() -> bool {
    true
}

fn default_transfer_chunk_size() -> usize {
    256 * 1024
}

/// The MCP tool server. Clones share one `Arc<AppState>`.
#[derive(Clone)]
pub struct McpServer {
    state: Arc<AppState>,
    tool_router: ToolRouter<Self>,
}

// --- Tool output types (need object-rooted JSON schemas for MCP) ---

use crate::types::{DirEntry, HostSummary, SessionInfo};

#[derive(Debug, serde::Serialize, JsonSchema)]
pub struct HostListResult {
    pub hosts: Vec<HostSummary>,
}

#[derive(Debug, serde::Serialize, JsonSchema)]
pub struct HostIdResult {
    pub host_id: String,
}

#[derive(Debug, serde::Serialize, JsonSchema)]
pub struct OkResult {
    pub ok: bool,
}

#[derive(Debug, serde::Serialize, JsonSchema)]
pub struct ConnectResult {
    pub status: String,
}

#[derive(Debug, serde::Serialize, JsonSchema)]
pub struct SessionListResult {
    pub sessions: Vec<SessionInfo>,
}

#[derive(Debug, serde::Serialize, JsonSchema)]
pub struct SftpListResult {
    pub entries: Vec<DirEntry>,
    /// 目录里实际有多少条
    pub total: usize,
    /// true 表示还有没返回的条目，可以用 max_entries 或更窄路径继续取
    pub truncated: bool,
}

#[derive(Debug, serde::Serialize, JsonSchema)]
pub struct SftpGetResult {
    pub content: String,
    pub bytes: usize,
    pub had_invalid_utf8: bool,
}

#[derive(Debug, serde::Serialize, JsonSchema)]
pub struct SftpGetBase64Result {
    pub content_base64: String,
    pub bytes: usize,
}

#[derive(Debug, serde::Serialize, JsonSchema)]
pub struct SftpFileTransferResult {
    pub local_path: String,
    pub remote_path: String,
    pub bytes: u64,
    pub sha256: String,
    pub verified: bool,
}

impl McpServer {
    pub fn new(state: Arc<AppState>) -> Self {
        let mut tool_router = Self::tool_router();
        sanitize_tool_schemas_for_ai_clients(&mut tool_router);
        Self { state, tool_router }
    }
}

/// Codex and some OpenAI-compatible clients are stricter than full JSON Schema:
/// they expect OpenAI function-style parameter schemas and may reject a whole
/// MCP server when any tool advertises `oneOf`, `$defs/$ref`, nullable type
/// arrays, or Rust-specific integer formats. Keep the business structs typed,
/// but publish a conservative schema surface.
fn sanitize_tool_schemas_for_ai_clients(router: &mut ToolRouter<McpServer>) {
    for route in router.map.values_mut() {
        route.attr.input_schema = Arc::new(sanitize_schema_object(&route.attr.input_schema));
        route.attr.output_schema = None;
    }
}

fn sanitize_schema_object(schema: &JsonObject) -> JsonObject {
    let mut root = Value::Object(schema.clone());
    let defs = root
        .get("$defs")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    sanitize_schema_value(&mut root, &defs);
    match root {
        Value::Object(map) => map,
        _ => JsonObject::new(),
    }
}

fn sanitize_schema_value(value: &mut Value, defs: &Map<String, Value>) {
    match value {
        Value::Object(map) => {
            if let Some(replacement) = expand_ref(map, defs) {
                *value = replacement;
                sanitize_schema_value(value, defs);
                return;
            }

            let one_of = map.remove("oneOf").or_else(|| map.remove("anyOf"));
            if let Some(Value::Array(variants)) = one_of {
                merge_variants_into_object(map, variants, defs);
            }

            map.remove("$schema");
            map.remove("$defs");
            map.remove("format");
            map.remove("const");

            if let Some(Value::Array(types)) = map.get_mut("type") {
                let first_non_null = types
                    .iter()
                    .find(|ty| ty.as_str() != Some("null"))
                    .cloned()
                    .unwrap_or_else(|| Value::String("string".to_string()));
                map.insert("type".to_string(), first_non_null);
            }

            for child in map.values_mut() {
                sanitize_schema_value(child, defs);
            }
        }
        Value::Array(items) => {
            for item in items {
                sanitize_schema_value(item, defs);
            }
        }
        _ => {}
    }
}

fn expand_ref(map: &Map<String, Value>, defs: &Map<String, Value>) -> Option<Value> {
    let ref_name = map
        .get("$ref")
        .and_then(Value::as_str)
        .and_then(|s| s.strip_prefix("#/$defs/"))?;
    let mut replacement = defs.get(ref_name)?.clone();
    if let (Value::Object(dst), Some(description)) =
        (&mut replacement, map.get("description").cloned())
    {
        dst.entry("description".to_string()).or_insert(description);
    }
    Some(replacement)
}

fn merge_variants_into_object(
    map: &mut Map<String, Value>,
    variants: Vec<Value>,
    defs: &Map<String, Value>,
) {
    let mut merged_props = Map::new();
    let mut enum_values = Vec::new();

    for mut variant in variants {
        sanitize_schema_value(&mut variant, defs);
        let Value::Object(obj) = variant else {
            continue;
        };

        if let Some(Value::Array(values)) = obj.get("enum") {
            enum_values.extend(values.iter().cloned());
        }

        if let Some(Value::Object(props)) = obj.get("properties") {
            for (key, value) in props {
                merged_props
                    .entry(key.clone())
                    .or_insert_with(|| value.clone());
            }
        }
    }

    if !merged_props.is_empty() {
        let props = map
            .entry("properties".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Value::Object(existing) = props {
            for (key, value) in merged_props {
                existing.entry(key).or_insert(value);
            }
        }
    }

    if !enum_values.is_empty() {
        map.insert("enum".to_string(), Value::Array(enum_values));
        map.insert("type".to_string(), Value::String("string".to_string()));
    } else {
        map.entry("type".to_string())
            .or_insert_with(|| Value::String("object".to_string()));
    }

    // The runtime still validates the real typed shape. For schema conversion,
    // optional is better than advertising impossible cross-variant requirements.
    map.remove("required");
}

#[derive(serde::Serialize, JsonSchema)]
pub struct CredentialResponse { pub result: Value }

#[derive(Deserialize, JsonSchema)]
pub struct ServiceId { pub id: String }

#[derive(Deserialize, JsonSchema)]
pub struct CardGuideRequest {
    /// 卡片名字（精确匹配，不做模糊猜测），或内置手册键：ssh / sftp / session。
    pub card: String,
}

#[derive(Deserialize, JsonSchema)]
pub struct GatewayRequest {
    pub card_id: String,
    pub method: String,
    /// 完整网址。留空则用卡片里登记的"服务方网址"。
    #[serde(default)] pub url: String,
    #[serde(default)] pub headers: std::collections::BTreeMap<String, String>,
    #[serde(default)] pub body: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub struct GatewayCallMcp {
    pub card_id: String,
    /// 完整 MCP 端点。留空则用卡片里登记的"服务方网址"。
    #[serde(default)] pub url: String,
    pub tool_name: String,
    /// 声明为对象：无类型字段在调用方构造参数时会退化成字符串，服务端取不到内容。
    #[serde(default)] pub arguments: HashMap<String, Value>,
}

#[derive(Deserialize, JsonSchema)]
pub struct GatewayRun {
    pub card_id: String,
    /// 旧字段：按空格和引号切分、不经过 shell；含管道等 shell 语法会被拒绝并指路。与 argv/raw/script 互斥。
    #[serde(default)]
    pub command: Option<String>,
    /// 数组逐词传参：程序内部转义，不经过 shell，简单命令首选。
    #[serde(default)]
    pub argv: Option<Vec<String>>,
    /// 多行脚本：落盘成临时文件后由 sh 执行。
    #[serde(default)]
    pub script: Option<String>,
    /// 整条命令原样交给 sh -c：支持管道、&&、$变量、重定向。
    #[serde(default)]
    pub raw: Option<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub timeout: Option<u64>,
}


#[tool_router]
impl McpServer {
    // 服务适配机制（详见 README「服务适配机制设计」）：
    // 每个服务一张卡片 = 名称 + 允许的地址 + 凭据 + 注入方式（这四项是机制），
    // 外加建议性的常用端点与调用注意事项。网关只做三件事：按地址查凭据、注入、
    // 把响应里的凭据抹掉；方法/路径/参数/请求体都由模型自己决定，所以新增服务
    // 只需加一张卡片，不改代码。凭据永不进入模型上下文。
                    #[tool(description = "本机凭证库服务商名单。每卡一行「名字｜summary」，另含 id；不含地址、端点等细节——要用任何一家，先调 card_guide 拿该卡完整说明再调。名单现读数据库，用户改完立即生效。")]
    async fn gateway_list_cards(&self) -> Result<Json<CredentialResponse>, ErrorData> {
        let cards = self.state.vault.service_cards().map_err(err_to_mcp)?;
        let roster: Vec<Value> = cards.iter().map(roster_line).collect();
        Ok(Json(CredentialResponse { result: serde_json::json!({"cards": roster, "management_open": self.state.vault.is_management_unlocked(), "remaining_seconds": self.state.vault.management_remaining_seconds()}) }))
    }

    #[tool(description = "查一张服务卡的完整使用说明：按卡名精确匹配（不做模糊猜测），返回该卡库内原文——名称、允许地址、注入方式、凭据字段名（只报字段名永不报值）、常用端点、注意事项全文、代理去向。也内置三份工具族使用手册：card=\"ssh\"、card=\"sftp\"、card=\"session\" 返回对应工具族的完整手册。查无此卡时回执附当前全部卡名名单，按名单原文重试。")]
    async fn card_guide(
        &self,
        Parameters(req): Parameters<CardGuideRequest>,
    ) -> Result<Json<CredentialResponse>, ErrorData> {
        let manual = match req.card.as_str() {
            "ssh" => Some(guides::ssh_manual()),
            "sftp" => Some(guides::sftp_manual()),
            "session" => Some(guides::session_manual()),
            _ => None,
        };
        if let Some(guide) = manual {
            return Ok(Json(CredentialResponse {
                result: serde_json::json!({ "guide": guide }),
            }));
        }
        let matches = self.state.vault.get_service_cards_by_name(&req.card).map_err(err_to_mcp)?;
        if matches.len() == 1 {
            let card = matches.into_iter().next().unwrap();
            return Ok(Json(CredentialResponse { result: card.metadata() }));
        }
        {
            let names = self
                .state
                .vault
                .service_cards()
                .map_err(err_to_mcp)?
                .iter()
                .filter_map(|c| c.get("name").and_then(Value::as_str).map(str::to_owned))
                .collect::<Vec<_>>()
                .join(",");
            let msg = if matches.is_empty() {
                format!(
                    "卡片不存在：'{}'。当前名单：{}。请按名单原文重试。",
                    req.card, names
                )
            } else {
                let ids = matches
                    .iter()
                    .map(|c| c.id.as_str())
                    .collect::<Vec<_>>()
                    .join(",");
                format!(
                    "卡名 '{}' 重复（ids: {}）。请在网页改名后再用卡名查询，重名期间无法唯一命中。",
                    req.card, ids
                )
            };
            Err(ErrorData::internal_error(msg, None))
        }
    }

    #[tool(description = "新增或修改一张服务卡片（智能体通道，需要用户在网页打开30分钟临时管理开关；用户在网页上编辑不需要开）。字段：id；name（≤40 列显示宽度）；summary（一行用途，≤60 列显示宽度，服务商名单里跟在名字后面展示，留空则只显示名字）；addresses（允许的地址，一组主机名，支持 *.example.com 且只匹配一层子域）；credentials（键值对，可多个字段如 AppKey + Secret；留空表示保留原值）；auth（bearer / header / basic / query:<参数名> / none）；header_name；endpoints（建议性的常用端点）；notes（调用注意事项——这是给智能体的提醒，写在这里会即时生效，不要写进工具说明）。凭据永不回显。")]
    async fn gateway_register_card(&self, Parameters(card): Parameters<crate::gateway::ServiceCard>) -> Result<Json<OkResult>, ErrorData> {
        // 宽度校验（item6）：新增/编辑超限拒绝并回报当前列数。
        let name_cols = crate::gateway::display_width(&card.name);
        if name_cols > 40 {
            return Err(ErrorData::invalid_params(
                format!("服务商名超过 40 列显示宽度（当前 {name_cols} 列），拒绝写入"),
                None,
            ));
        }
        let sum_cols = crate::gateway::display_width(&card.summary);
        if sum_cols > 60 {
            return Err(ErrorData::invalid_params(
                format!("summary 超过 60 列显示宽度（当前 {sum_cols} 列），拒绝写入"),
                None,
            ));
        }
        let id = card.id.clone();
        let auth = card.auth.clone();
        self.state.vault.put_service_card(card).map_err(err_to_mcp)?;
        self.state.audit.record(AuditLog::entry("card_register").with_detail(serde_json::json!({"card":id,"auth":auth})));
        Ok(Json(OkResult { ok:true }))
    }

    #[tool(description = "删除一张服务卡片（智能体通道，需用户在网页打开30分钟临时管理开关）。")]
    async fn gateway_remove_card(&self, Parameters(req): Parameters<ServiceId>) -> Result<Json<OkResult>, ErrorData> {
        self.state.vault.remove_service_card(&req.id).map_err(err_to_mcp)?;
        self.state.audit.record(AuditLog::entry("card_remove").with_detail(serde_json::json!({"card":req.id})));
        Ok(Json(OkResult { ok:true }))
    }

    #[tool(description = "按服务卡片发一次 HTTP 请求。方法、完整网址、请求头和请求体都由你决定；程序按卡片校验目标主机、按卡片的注入方式附加凭据，再把响应里出现的凭据抹掉，所以你看不到凭据的值。目标主机必须在该卡片的 addresses 里，否则直接拒绝。不要自带 Host、Forwarded、X-Forwarded-* 这类会改道请求的头，也不要试图把凭据值写进请求，两者都会被拒。跳转允许，但跳到卡片地址之外的地址时不会带凭据。")]
    async fn gateway_request(&self, Parameters(req): Parameters<GatewayRequest>) -> Result<Json<CredentialResponse>, ErrorData> {
        let card = self.state.vault.get_service_card(&req.card_id).map_err(err_to_mcp)?;
        let url = match resolve_url(&card, &req.url) {
            Ok(u) => u,
            Err(e) => {
                // 阻断-4 路径A：无网址早退也是「卡片调用失败」，必须两段回执 + 审计留痕。
                audit_call(&self.state, "gateway_request_failed", &card, serde_json::json!({
                    "card": req.card_id, "method": req.method, "url": "",
                    "message": e.message.to_string()
                }));
                return Err(error_data_with_guide(&card, e));
            }
        };
        let outcome = crate::gateway::execute_http(&card, &req.method, &url, req.headers, req.body).await;
        match &outcome {
            Ok(v) => audit_call(&self.state, "gateway_request", &card, serde_json::json!({"card":req.card_id,"method":req.method,"url":url,"status":v.get("status")})),
            Err(e) => audit_call(&self.state, "gateway_request_failed", &card, serde_json::json!({"card":req.card_id,"method":req.method,"url":url,"code":e.code.as_str(),"message":e.message})),
        }
        let out = outcome.map_err(|e| card_err_with_guide(&card, e))?;
        Ok(Json(CredentialResponse { result: out }))
    }

    #[tool(description = "按 MCP 协议调用一次远程服务（exa、微信公众号这类）。程序先握手再调用你指定的 tool_name：tool_name 是该服务提供的工具名，arguments 是它的参数。card_id 指卡片（地址与凭据都按卡片来），url 是完整 MCP 端点（必须在该卡片的允许地址内）。程序按卡片附加凭据，并把返回里出现的凭据抹掉。")]
    async fn gateway_call_mcp(&self, Parameters(req): Parameters<GatewayCallMcp>) -> Result<Json<CredentialResponse>, ErrorData> {
        let card = self.state.vault.get_service_card(&req.card_id).map_err(err_to_mcp)?;
        let url = match resolve_url(&card, &req.url) {
            Ok(u) => u,
            Err(e) => {
                // 阻断-4 路径A：同 gateway_request，无网址早退两段回执 + 审计留痕。
                audit_call(&self.state, "gateway_call_mcp_failed", &card, serde_json::json!({
                    "card": req.card_id, "url": "", "tool": req.tool_name,
                    "message": e.message.to_string()
                }));
                return Err(error_data_with_guide(&card, e));
            }
        };
        let outcome = crate::gateway::execute_mcp(&card, &url, &req.tool_name, serde_json::json!(req.arguments)).await;
        match &outcome {
            Ok(_) => audit_call(&self.state, "gateway_call_mcp", &card, serde_json::json!({"card":req.card_id,"url":url,"tool":req.tool_name})),
            Err(e) => audit_call(&self.state, "gateway_call_mcp_failed", &card, serde_json::json!({"card":req.card_id,"url":url,"tool":req.tool_name,"code":e.code.as_str(),"message":e.message})),
        }
        let out = outcome.map_err(|e| card_err_with_guide(&card, e))?;
        Ok(Json(CredentialResponse { result: out }))
    }

    #[tool(description = "按服务卡片跑一次本地命令。凭据作为环境变量注入子进程，输出里出现的凭据会被抹掉，不要把凭据值写进命令。传参四选一：argv（字符串数组，程序负责转义，简单命令首选）；raw（整条命令原样交给 shell，支持管道、&&、$变量、重定向）；script（多行脚本，落盘后由 sh 执行）；command（旧字段：按空格和引号切分、不经过 shell，含管道等 shell 语法会被拒绝并提示改用 raw）。cwd 默认 /app/data/github，必须指向真实存在的目录，不再自动创建。timeout 默认 120 秒、上限 10800 秒。stdout 或 stderr 超过 64KB 时全文落盘到 /app/data/runs/，返回头尾各40行、省略行数与文件路径。")]
    async fn gateway_run(&self, Parameters(req): Parameters<GatewayRun>) -> Result<Json<CredentialResponse>, ErrorData> {
        let card = self.state.vault.get_service_card(&req.card_id).map_err(err_to_mcp)?;
        let cwd = req.cwd.unwrap_or_else(|| "/app/data/github".to_string());
        let audit_cmd = req
            .command
            .clone()
            .or_else(|| req.raw.clone())
            .or_else(|| req.script.clone())
            .unwrap_or_else(|| req.argv.clone().map(|a| a.join(" ")).unwrap_or_default());
        let mode = crate::gateway::resolve_exec_mode(
            req.command.as_deref(),
            req.argv.as_deref(),
            req.script.as_deref(),
            req.raw.as_deref(),
        );
        let outcome = match mode {
            Ok(m) => {
                crate::gateway::execute_command(&card, m, &cwd, req.timeout.unwrap_or(120)).await
            }
            Err(e) => Err(e),
        };
        match &outcome {
            Ok(v) => audit_call(&self.state, "gateway_run", &card, serde_json::json!({"card":req.card_id,"command":audit_cmd,"cwd":cwd,"exit_code":v.get("exit_code")})),
            Err(e) => audit_call(&self.state, "gateway_run_failed", &card, serde_json::json!({"card":req.card_id,"command":audit_cmd,"cwd":cwd,"code":e.code.as_str(),"message":e.message})),
        }
        let out = outcome.map_err(|e| card_err_with_guide(&card, e))?;
        Ok(Json(CredentialResponse { result: out }))
    }

    #[tool(
        description = "列出已配置的 SSH 主机与连接状态，只回脱敏摘要、绝不回凭据。完整手册先调 card_guide。"
    )]
    async fn host_list(&self) -> Result<Json<HostListResult>, ErrorData> {
        let hosts = self.state.list_hosts().await.map_err(err_to_mcp_with_host_hint)?;
        Ok(Json(HostListResult { hosts }))
    }

    #[tool(
        description = "新增 SSH 主机与加密凭据条目：alias/host/user/auth 必填，port/notes/jump_hosts/env/become_root 可选；凭据只写不可读，回 host_id。需 30 分钟管理开关。完整手册先调 card_guide。"
    )]
    async fn host_add(
        &self,
        Parameters(req): Parameters<AddHostRequest>,
    ) -> Result<Json<HostIdResult>, ErrorData> {
        let host_id = self.state.add_host(req.spec).map_err(err_to_mcp_with_host_hint)?;
        Ok(Json(HostIdResult { host_id }))
    }

    #[tool(
        description = "按 host_id 整体更新主机，字段与 host_add 相同。完整手册先调 card_guide。"
    )]
    async fn host_update(
        &self,
        Parameters(req): Parameters<UpdateHostRequest>,
    ) -> Result<Json<OkResult>, ErrorData> {
        self.state
            .update_host(&req.host_id, req.spec)
            .map_err(err_to_mcp_with_host_hint)?;
        Ok(Json(OkResult { ok: true }))
    }

    #[tool(description = "删除主机并断开其现有连接。完整手册先调 card_guide。")]
    async fn host_remove(
        &self,
        Parameters(req): Parameters<HostIdRequest>,
    ) -> Result<Json<OkResult>, ErrorData> {
        self.state
            .remove_host(&req.host_id)
            .await
            .map_err(err_to_mcp_with_host_hint)?;
        Ok(Json(OkResult { ok: true }))
    }

    #[tool(
        description = "建立 SSH 传输（跑完整跳板链与 host-key TOFU），幂等。完整手册先调 card_guide。"
    )]
    async fn host_connect(
        &self,
        Parameters(req): Parameters<HostIdRequest>,
    ) -> Result<Json<ConnectResult>, ErrorData> {
        self.state
            .connect_host(&req.host_id)
            .await
            .map_err(err_to_mcp_with_host_hint)?;
        Ok(Json(ConnectResult {
            status: "connected".into(),
        }))
    }

    #[tool(
        description = "断开主机的 SSH 传输；一次性命令、PTY、SFTP 之后可按需重连。完整手册先调 card_guide。"
    )]
    async fn host_disconnect(
        &self,
        Parameters(req): Parameters<HostIdRequest>,
    ) -> Result<Json<ConnectResult>, ErrorData> {
        self.state
            .disconnect_host(&req.host_id)
            .await
            .map_err(err_to_mcp_with_host_hint)?;
        Ok(Json(ConnectResult {
            status: "disconnected".into(),
        }))
    }

    #[tool(
        description = "跑一次性命令并等它结束：argv（自动转义，首选）/ script（多行脚本）/ raw（自己管转义）三选一；回 stdout/stderr/exit_code 及截断与超时标记。完整手册先调 card_guide。"
    )]
    async fn exec(
        &self,
        Parameters(req): Parameters<ExecRequest>,
    ) -> Result<Json<crate::types::ExecResult>, ErrorData> {
        let payload = exec_payload_from_request(req)?;
        let r = self
            .state
            .exec(&payload.host_id, &payload.payload)
            .await
            .map_err(err_to_mcp_with_host_hint)?;
        Ok(Json(r))
    }

    #[tool(
        description = "在主机上开持久交互 PTY 会话（有状态 shell），返回含 session_id 的元数据。完整手册先调 card_guide。"
    )]
    async fn session_open(
        &self,
        Parameters(req): Parameters<OpenPtyRequest>,
    ) -> Result<Json<crate::types::SessionInfo>, ErrorData> {
        let info = self
            .state
            .open_pty(&req.host_id, req.rows, req.cols)
            .await
            .map_err(err_to_mcp_with_host_hint)?;
        Ok(Json(info))
    }

    #[tool(
        description = "开 PTY 会话并按主机的加密 become_root 配置自动成为 root（先普通用户登录再 su）。完整手册先调 card_guide。"
    )]
    async fn session_open_root(
        &self,
        Parameters(req): Parameters<OpenPtyRequest>,
    ) -> Result<Json<crate::types::SessionInfo>, ErrorData> {
        let info = self
            .state
            .open_root_pty(&req.host_id, req.rows, req.cols)
            .await
            .map_err(err_to_mcp_with_host_hint)?;
        Ok(Json(info))
    }

    #[tool(description = "列出所有存活 PTY 会话与空闲 TTL 剩余。完整手册先调 card_guide。")]
    async fn session_list(&self) -> Result<Json<SessionListResult>, ErrorData> {
        let sessions = self.state.list_sessions().await;
        Ok(Json(SessionListResult { sessions }))
    }

    #[tool(
        description = "向 PTY 会话 stdin 发送原文（不带隐式换行——自己带 \\n 或用按键提交）。完整手册先调 card_guide。"
    )]
    async fn session_send_text(
        &self,
        Parameters(req): Parameters<SendTextRequest>,
    ) -> Result<Json<OkResult>, ErrorData> {
        self.state
            .pty_send_text(&req.session_id, &req.text)
            .await
            .map_err(err_to_mcp_with_host_hint)?;
        Ok(Json(OkResult { ok: true }))
    }

    #[tool(
        description = "向 PTY 会话发送语义键（enter、tab、up、ctrl_c、f(n) 等）。完整手册先调 card_guide。"
    )]
    async fn session_send_key(
        &self,
        Parameters(req): Parameters<SendKeyRequest>,
    ) -> Result<Json<OkResult>, ErrorData> {
        self.state
            .pty_send_key(&req.session_id, &req.key)
            .await
            .map_err(err_to_mcp_with_host_hint)?;
        Ok(Json(OkResult { ok: true }))
    }

    #[tool(
        description = "取 PTY 会话当前屏幕的结构化快照（文本行、光标、属性、alt-screen 标记）。完整手册先调 card_guide。"
    )]
    async fn session_screen(
        &self,
        Parameters(req): Parameters<SessionIdRequest>,
    ) -> Result<Json<crate::types::ScreenSnapshot>, ErrorData> {
        let snap = self
            .state
            .pty_snapshot(&req.session_id)
            .await
            .map_err(err_to_mcp_with_host_hint)?;
        Ok(Json(snap))
    }

    #[tool(
        description = "读取 PTY 会话自上次读取以来的新文本，含 likely_waiting_input 启发标记。完整手册先调 card_guide。"
    )]
    async fn session_read(
        &self,
        Parameters(req): Parameters<SessionIdRequest>,
    ) -> Result<Json<crate::types::ReadResult>, ErrorData> {
        let r = self
            .state
            .pty_read(&req.session_id)
            .await
            .map_err(err_to_mcp_with_host_hint)?;
        Ok(Json(r))
    }

    #[tool(description = "调整 PTY 会话终端尺寸。完整手册先调 card_guide。")]
    async fn session_resize(
        &self,
        Parameters(req): Parameters<ResizeRequest>,
    ) -> Result<Json<OkResult>, ErrorData> {
        self.state
            .pty_resize(&req.session_id, req.rows, req.cols)
            .await
            .map_err(err_to_mcp_with_host_hint)?;
        Ok(Json(OkResult { ok: true }))
    }

    #[tool(description = "关闭 PTY 会话并释放通道。完整手册先调 card_guide。")]
    async fn session_close(
        &self,
        Parameters(req): Parameters<SessionIdRequest>,
    ) -> Result<Json<OkResult>, ErrorData> {
        self.state
            .close_pty(&req.session_id)
            .await
            .map_err(err_to_mcp_with_host_hint)?;
        Ok(Json(OkResult { ok: true }))
    }

    #[tool(description = "SFTP 列远端目录：默认 200 条、max_entries 上限 2000；truncated=true 表示还有更多，换更窄路径或 exec 继续取。完整手册先调 card_guide。")]
    async fn sftp_list(
        &self,
        Parameters(req): Parameters<SftpListRequest>,
    ) -> Result<Json<SftpListResult>, ErrorData> {
        let entries = self
            .state
            .sftp_list(&req.host_id, &req.path)
            .await
            .map_err(err_to_mcp_with_host_hint)?;
        let total = entries.len();
        let cap = req.max_entries.unwrap_or(SFTP_LIST_DEFAULT).clamp(1, SFTP_LIST_MAX);
        let truncated = total > cap;
        Ok(Json(SftpListResult { entries: entries.into_iter().take(cap).collect(), total, truncated }))
    }

    #[tool(
        description = "SFTP 读远端文本文件，回 UTF-8 内容（无效字节会标记）。完整手册先调 card_guide。"
    )]
    async fn sftp_get(
        &self,
        Parameters(req): Parameters<SftpGetRequest>,
    ) -> Result<Json<SftpGetResult>, ErrorData> {
        let bytes = self
            .state
            .sftp_get(&req.host_id, &req.path)
            .await
            .map_err(err_to_mcp_with_host_hint)?;
        let (content, had_invalid_utf8) = match std::str::from_utf8(&bytes) {
            Ok(s) => (s.to_string(), false),
            Err(_) => (String::from_utf8_lossy(&bytes).into_owned(), true),
        };
        Ok(Json(SftpGetResult {
            content,
            bytes: bytes.len(),
            had_invalid_utf8,
        }))
    }

    #[tool(
        description = "SFTP 以 base64 读小文件（仅限能安全进上下文的二进制）；大文件、压缩包等改用 sftp_download_file。完整手册先调 card_guide。"
    )]
    async fn sftp_get_base64(
        &self,
        Parameters(req): Parameters<SftpGetRequest>,
    ) -> Result<Json<SftpGetBase64Result>, ErrorData> {
        let bytes = self
            .state
            .sftp_get(&req.host_id, &req.path)
            .await
            .map_err(err_to_mcp_with_host_hint)?;
        Ok(Json(SftpGetBase64Result {
            content_base64: base64::engine::general_purpose::STANDARD.encode(&bytes),
            bytes: bytes.len(),
        }))
    }

    #[tool(description = "SFTP 写远端 UTF-8 文本文件（覆盖）。完整手册先调 card_guide。")]
    async fn sftp_put(
        &self,
        Parameters(req): Parameters<SftpPutRequest>,
    ) -> Result<Json<OkResult>, ErrorData> {
        self.state
            .sftp_put(&req.host_id, &req.path, req.content.as_bytes())
            .await
            .map_err(err_to_mcp_with_host_hint)?;
        Ok(Json(OkResult { ok: true }))
    }

    #[tool(
        description = "SFTP 以 base64 写小文件（覆盖）；大文件改用 sftp_upload_file。完整手册先调 card_guide。"
    )]
    async fn sftp_put_base64(
        &self,
        Parameters(req): Parameters<SftpPutBase64Request>,
    ) -> Result<Json<OkResult>, ErrorData> {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(req.content_base64.as_bytes())
            .map_err(|e| ErrorData::invalid_params(format!("invalid base64 content: {e}"), None))?;
        self.state
            .sftp_put(&req.host_id, &req.path, &bytes)
            .await
            .map_err(err_to_mcp_with_host_hint)?;
        Ok(Json(OkResult { ok: true }))
    }

    #[tool(
        description = "把远端文件原子下载到本地路径（不进上下文）：分块流式到 .part、默认校验大小与 SHA-256 后提交，适合大文件与精确字节传输。完整手册先调 card_guide。"
    )]
    async fn sftp_download_file(
        &self,
        Parameters(req): Parameters<SftpDownloadFileRequest>,
    ) -> Result<Json<SftpFileTransferResult>, ErrorData> {
        let r = self
            .state
            .sftp_download_file(
                &req.host_id,
                &req.remote_path,
                &req.local_path,
                req.overwrite,
                req.create_parent_dirs,
                req.chunk_size_bytes,
                req.verify_sha256,
            )
            .await
            .map_err(err_to_mcp_with_host_hint)?;
        Ok(Json(SftpFileTransferResult {
            local_path: r.local_path.display().to_string(),
            remote_path: r.remote_path,
            bytes: r.bytes,
            sha256: r.sha256,
            verified: r.verified,
        }))
    }

    #[tool(
        description = "把本地文件原子上传到远端（不进参数）：分块流式、默认校验 SHA-256 后落位，替换时有回滚备份。完整手册先调 card_guide。"
    )]
    async fn sftp_upload_file(
        &self,
        Parameters(req): Parameters<SftpUploadFileRequest>,
    ) -> Result<Json<SftpFileTransferResult>, ErrorData> {
        let r = self
            .state
            .sftp_upload_file(
                &req.host_id,
                &req.local_path,
                &req.remote_path,
                req.overwrite,
                req.create_parent_dirs,
                req.chunk_size_bytes,
                req.verify_sha256,
            )
            .await
            .map_err(err_to_mcp_with_host_hint)?;
        Ok(Json(SftpFileTransferResult {
            local_path: r.local_path.display().to_string(),
            remote_path: r.remote_path,
            bytes: r.bytes,
            sha256: r.sha256,
            verified: r.verified,
        }))
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for McpServer {
    /// 拍板二（阻断-4 甲案·路径B）：覆写 call_tool，把框架层参数解析失败
    /// （缺字段/类型错，rmcp 宏在进 handler 前反序列化）拦下来：
    /// 卡片调用工具面（card_id 三件套 + card_guide）缺参数时，从原始 arguments
    /// 尽力提取卡片键，取到卡则回执 = 框架原错误 + 第二段该卡 guide 全文；
    /// 提取不到卡片就原错误透传，不瞎猜。其余工具与全部成功路径行为不变。
    async fn call_tool(
        &self,
        request: rmcp::model::CallToolRequestParams,
        context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let tool_name = request.name.to_string();
        let arguments = request.arguments.clone();
        let result = self.tool_router.call(
            rmcp::handler::server::tool::ToolCallContext::new(self, request, context),
        ).await;
        match result {
            Err(e) if e.code == rmcp::model::ErrorCode::INVALID_PARAMS => {
                let key = if CARD_KEY_TOOLS_BY_CARD_ID.contains(&tool_name.as_str()) {
                    Some("card_id")
                } else if tool_name == "card_guide" {
                    Some("card")
                } else {
                    None
                };
                let card_key = key.and_then(|k| {
                    arguments
                        .as_ref()
                        .and_then(|a| a.get(k))
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                });
                if let Some(card_key) = card_key {
                    if let Ok(card) = self.state.vault.get_service_card(&card_key) {
                        audit_call(&self.state, "mcp_invalid_params", &card, serde_json::json!({
                            "card": card_key, "tool": tool_name, "message": e.message.to_string()
                        }));
                        return Err(error_data_with_guide(&card, e));
                    }
                }
                Err(e)
            }
            other => other,
        }
    }

    /// tools/list 运行期组装：现读数据库，把第一级披露名单追加到
    /// `gateway_request` 的 description 尾部（改卡后下一次 tools/list 即生效）。
    async fn list_tools(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParams>,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::ListToolsResult, ErrorData> {
        let mut tools = self.tool_router.list_all();
        // fail-open：名单读失败（vault 锁定、单卡密文损坏）不能拖垮整个 tools/list，
        // 否则 exec 等 SSH 工具从客户端整体消失、连报错自救都做不到。
        // 名单区降级为一行可见提示，工具表照常返回。
        let roster = match roster_text(&self.state) {
            Ok(text) => text,
            Err(e) => {
                tracing::warn!(error = %e.message, "roster unavailable; tools/list degraded to notice");
                format!("[名单暂不可用：{}]", e.message)
            }
        };
        if let Some(tool) = tools.iter_mut().find(|t| t.name == "gateway_request") {
            let mut desc = tool
                .description
                .as_ref()
                .map(|c| c.to_string())
                .unwrap_or_default();
            desc.push('\n');
            desc.push_str(&roster);
            tool.description = Some(desc.into());
        }
        Ok(rmcp::model::ListToolsResult {
            tools,
            meta: None,
            next_cursor: None,
        })
    }

    fn get_info(&self) -> ServerInfo {
        ServerInfo::new(ServerCapabilities::builder().enable_tools().build()).with_instructions(
            "SSH maintenance connector. When the user asks to operate SSH hosts, remote Linux \
             machines, VPS instances, or server-side files and commands that are available in this \
             connector, prefer these MCP tools over spawning local `ssh`, `scp`, or `sftp` shell \
             commands. Start with `host_list` to discover configured hosts and connection state; \
             use `host_connect` only when an explicit connection check is needed because `exec`, \
             PTY, and SFTP operations connect on demand. Hosts and credentials are managed by a \
             human via a separate Web UI; you can create/update hosts and reference them by \
             host_id, but you can never read stored credentials. Prefer `exec` with the `argv` \
             payload for one-shot commands because it is auto-quoted. Use `script` for multi-line \
             non-interactive work, `raw` only when you intentionally own shell quoting, \
             `session_open` for stateful interactive work (editors, REPLs, prompts), \
             `session_open_root` when the host is configured to log in as a normal user and then \
             run `su -` to root, text SFTP for UTF-8 files, `sftp_download_file`/`sftp_upload_file` \
             for large binary files, archives, packages, images, APKs, and exact-byte file transfer, \
             and base64 SFTP tools only for small binary payloads that safely fit in MCP context.",
        )
    }
}

use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};

const MCP_IDLE_TIMEOUT_ENV: &str = "SSH_CONNECTOR_MCP_IDLE_TIMEOUT_MINUTES";

fn parse_mcp_idle_timeout(raw: Option<&str>) -> Result<Duration, &'static str> {
    let minutes = match raw {
        None => 120,
        Some(value) => value.trim().parse::<u64>()
            .map_err(|_| "must be an integer number of minutes (5..=1440)")?,
    };
    if !(5..=1440).contains(&minutes) {
        return Err("must be between 5 and 1440 minutes inclusive");
    }
    Ok(Duration::from_secs(minutes * 60))
}

/// Build a Streamable-HTTP MCP service that the daemon mounts under `/mcp`.
/// Each connection gets a fresh `McpServer` sharing the same `AppState`.
pub fn build_http_service(
    state: Arc<AppState>,
) -> StreamableHttpService<McpServer, LocalSessionManager> {
    // rmcp validates the inbound `Host` header and only allows loopback by
    // default (DNS-rebinding protection). Container-to-container callers reach
    // this service by container name, so extend that list with hosts named in
    // `SSH_CONNECTOR_ALLOWED_HOSTS` (comma separated, `host` or `host:port`).
    // Entries are appended, never substituted, so the loopback defaults stay.
    let mut config = StreamableHttpServerConfig::default();
    if let Ok(extra) = std::env::var("SSH_CONNECTOR_ALLOWED_HOSTS") {
        for host in extra.split(',').map(str::trim).filter(|entry| !entry.is_empty()) {
            if !config.allowed_hosts.iter().any(|existing| existing == host) {
                config.allowed_hosts.push(host.to_string());
            }
        }
    }
    let saved_minutes = state.config.mcp_idle_timeout_minutes.to_string();
    let timeout = parse_mcp_idle_timeout(Some(&saved_minutes))
        .unwrap_or_else(|error| panic!("{MCP_IDLE_TIMEOUT_ENV}: {error}"));
    let mut sessions = LocalSessionManager::default();
    sessions.session_config.keep_alive = Some(timeout);
    tracing::info!(idle_timeout_minutes = timeout.as_secs() / 60, "MCP session idle timeout configured");
    StreamableHttpService::new(
        move || Ok(McpServer::new(state.clone())),
        Arc::new(sessions),
        config,
    )
}

/// Serve the MCP tool surface over stdio (for editors that speak stdio MCP).
/// Spins up its own full `AppState`; runs until the client disconnects.
pub async fn serve_stdio(state: Arc<AppState>) -> anyhow::Result<()> {
    use rmcp::ServiceExt;
    use rmcp::transport::stdio;
    let service = McpServer::new(state).serve(stdio()).await?;
    service.waiting().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_idle_timeout_default_and_bounds() {
        assert_eq!(parse_mcp_idle_timeout(None).unwrap(), Duration::from_secs(7200));
        for minutes in [5, 120, 1440] {
            let value = minutes.to_string();
            assert_eq!(parse_mcp_idle_timeout(Some(&value)).unwrap(), Duration::from_secs(minutes * 60));
        }
        assert_eq!(parse_mcp_idle_timeout(Some(" 120 ")).unwrap(), Duration::from_secs(7200));
    }

    #[test]
    fn mcp_idle_timeout_rejects_invalid_values() {
        for value in ["", "0", "4", "1441", "-5", "1.5", "abc", "18446744073709551616"] {
            assert!(parse_mcp_idle_timeout(Some(value)).is_err(), "accepted: {value}");
        }
    }

    /// 重要-1③：roster_line 必须对超宽存量名做截断显示（带省略号），
    /// 且原值保留在 name 字段——存储不动只在显示层截断。
    #[test]
    fn roster_line_truncates_overwide_display_only() {
        let long = format!("超长存量卡名字需要超过四十列的阈值呀{}", "X".repeat(30));
        assert!(crate::gateway::display_width(&long) > 40);
        let card = serde_json::json!({"id": "legacy", "name": long, "summary": ""});
        let line = roster_line(&card);
        let shown = line.get("line").and_then(Value::as_str).unwrap();
        assert!(shown.ends_with('…'), "missing ellipsis: {shown}");
        assert!(crate::gateway::display_width(shown) <= 40, "shown too wide: {shown}");
        assert_eq!(line.get("name").and_then(Value::as_str), Some(long.as_str()));

        // summary 同口径：超宽 summary 截到 ≤60 列，整行（名｜summary）不超 102。
        let card2 = serde_json::json!({"id": "legacy2", "name": "窄名卡", "summary": "长".repeat(40)});
        let line2 = roster_line(&card2);
        let shown2 = line2.get("line").and_then(Value::as_str).unwrap();
        assert!(crate::gateway::display_width(shown2) <= 40 + 1 + 60, "line too wide: {shown2}");
        assert!(shown2.ends_with('…'));
        assert_eq!(line2.get("summary").and_then(Value::as_str), Some("长".repeat(40).as_str()));
    }

    /// item5 验收：SSH 族 23 个工具的瘦身描述必须 ≤200 列（用真正的 unicode-width 计量）。
    #[test]
    fn ssh_family_descriptions_within_200_cols() {
        const SSH_FAMILY: [&str; 23] = [
            "host_list", "host_add", "host_update", "host_remove", "host_connect",
            "host_disconnect", "exec", "session_open", "session_open_root", "session_list",
            "session_send_text", "session_send_key", "session_screen", "session_read",
            "session_resize", "session_close", "sftp_list", "sftp_get", "sftp_get_base64",
            "sftp_put", "sftp_put_base64", "sftp_download_file", "sftp_upload_file",
        ];
        let mut router = McpServer::tool_router();
        sanitize_tool_schemas_for_ai_clients(&mut router);
        let mut seen = 0;
        for tool in router.list_all() {
            let name = tool.name.as_ref();
            if !SSH_FAMILY.contains(&name) {
                continue;
            }
            seen += 1;
            let desc = tool.description.as_ref().map(|c| c.to_string()).unwrap_or_default();
            assert!(!desc.is_empty(), "{name} description missing");
            let w = crate::gateway::display_width(&desc);
            assert!(w <= 200, "{name} description too wide: {w} cols");
        }
        assert_eq!(seen, SSH_FAMILY.len(), "expected all 23 SSH family tools");
    }

    #[test]
    fn ai_tool_surface_has_transfers_but_no_credential_reveal() {
        let router = McpServer::tool_router();
        let names: Vec<String> = router
            .list_all()
            .into_iter()
            .map(|tool| tool.name.into_owned())
            .collect();
        assert!(names.iter().any(|name| name == "sftp_download_file"));
        assert!(names.iter().any(|name| name == "sftp_upload_file"));
        assert!(!names.iter().any(|name| name.contains("reveal")));
        assert!(!names.iter().any(|name| name.contains("credential_get")));
    }

    #[test]
    fn large_transfer_schema_exposes_safety_controls() {
        let mut router = McpServer::tool_router();
        sanitize_tool_schemas_for_ai_clients(&mut router);
        let upload = router.get("sftp_upload_file").unwrap();
        let properties = upload.input_schema["properties"].as_object().unwrap();
        for field in [
            "overwrite",
            "create_parent_dirs",
            "chunk_size_bytes",
            "verify_sha256",
        ] {
            assert!(properties.contains_key(field), "missing {field}");
        }
    }
}
