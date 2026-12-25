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
use rmcp::model::{CallToolResult, Content, JsonObject, ServerCapabilities, ServerInfo};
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

/// host 族（host/session/sftp/exec）报错：任务书 3.3 后 host_id 可填标签或哈希，
/// 「必须是哈希不是别名」的旧提示作废；提示与当前主机名单由 call_tool 出口的
/// finish_tool_error 统一补上（任务书 3.6）。
fn err_to_mcp_with_host_hint(e: ConnectorError) -> ErrorData {
    err_to_mcp(e)
}

/// 任务书改动 2：业务错一律走 MCP 工具结果 isError:true 通道。
/// MCP 规范原话：任意工具起源的错误 SHOULD 在 result 对象内以 isError:true 报告，
/// 不作 MCP 协议级错误（否则模型看不到错误也无法自纠）；OpenMausBot 会丢弃
/// JSON-RPC error 原文，Hermes 两通道都能读。isError 通道没有结构化附件位，
/// 错误码印在正文首行（如 `[auth_failed] …`），优先取 data.code，无则用 rmcp 码名。
fn tool_error_result(e: ErrorData) -> CallToolResult {
    let code = e
        .data
        .as_ref()
        .and_then(|d| d.get("code"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| match e.code.0 {
            -32700 => "parse_error".to_string(),
            -32600 => "invalid_request".to_string(),
            -32601 => "method_not_found".to_string(),
            -32602 => "invalid_params".to_string(),
            -32603 => "internal_error".to_string(),
            other => format!("rpc_error_{other}"),
        });
    let text = format!("[{code}] {}", e.message);
    CallToolResult::error(vec![Content::text(text)])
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
        d.message, card.name, guide
    ).into();
    d
}

/// 三族目录文本（设计 3.4「三族目录」）：未知 tool 名报错与 gateway_invoke 框架层
/// 拒参兜底（漏传 tool 字段、tool 非字符串）共用同一段目录。
fn tool_directory_text() -> String {
    fn family_names(family: &str) -> String {
        guides::TOOL_FAMILY_DESC
            .iter()
            .filter(|(_, f, _)| *f == family)
            .map(|(t, _, _)| *t)
            .collect::<Vec<_>>()
            .join("、")
    }
    format!(
        "可执行范围只有远程操作族 23 项，按族列出：\n\
         ssh 族（主机与一次性命令）：{}\n\
         session 族（交互会话）：{}\n\
         sftp 族（文件传输）：{}",
        family_names("ssh"),
        family_names("session"),
        family_names("sftp"),
    )
}

/// gateway_invoke 收到未知 tool 名：报错 + 三族手册目录 + 当前名单 + 提示先查 card_guide
/// （设计 3.4「tool 名不存在时附三族目录+当前名单」；第二轮评审重要-1 补名单部分——
/// roster 由调用方 fail-open 取得，读库失败时为降级提示而非空段）。
fn unknown_tool_error(tool: &str, roster: &str) -> ErrorData {
    let msg = format!(
        "gateway_invoke 不认识工具名：'{tool}'。{}\n\
         先用 card_guide(\"ssh\"/\"sftp\"/\"session\") 查对应族手册，再 gateway_invoke{{tool, params}}。\n\
         当前名单（第一级披露，卡行与能力行）：\n{roster}",
        tool_directory_text(),
    );
    ErrorData::invalid_params(msg, Some(serde_json::json!({"code": "unknown_tool"})))
}

/// 第三级披露：gateway_invoke 失败回执两段——第一段原错误，第二段附该工具所在族
/// 手册的相关部分（设计 3.4）。tool 名不在退场集合时错误原样透传（未知名另有目录报错）。
fn invoke_err_with_manual(tool: &str, mut d: ErrorData) -> ErrorData {
    if let Some((family, desc)) = guides::tool_entry(tool) {
        d.message = format!(
            "{}\n\n—— {tool} 所在 {family} 族手册相关部分（全文：card_guide(\"{family}\")）——\n## {tool}\n\n{desc}",
            d.message
        ).into();
    }
    d
}

/// v2 根案（任务书改动 3）：23 项旧工具名直调一律拒绝并指路「已迁入 gateway_invoke，
/// 先查手册」，回执复用两段机制附对应族手册全文。
fn retired_tool_rejection(tool: &str) -> ErrorData {
    let (family, manual) = guides::tool_entry(tool)
        .and_then(|(family, _)| guides::family_manual(family).map(|m| (family, m)))
        .unwrap_or(("", String::new()));
    let msg = format!(
        "该工具已收进 gateway_invoke（用法：先 card_guide(\"ssh\"/\"sftp\"/\"session\") 查手册，再 gateway_invoke{{tool, params}}）。\n\
         \n—— {family} 族手册全文（card_guide(\"{family}\") 可随时重查）——\n{manual}",
    );
    ErrorData::invalid_params(msg, Some(serde_json::json!({"code": "tool_retired"})))
}

/// 拍板二（阻断-4 甲案）：参数解析失败也要给两段回执的卡片调用工具面。
/// `gateway_request`/`gateway_call_mcp`/`gateway_run` 的卡片键是 `card_id`，
/// `card_guide` 的是 `card`；其余工具不在覆盖范围，错误原样透传。
const CARD_KEY_TOOLS_BY_CARD_ID: [&str; 3] = ["gateway_request", "gateway_call_mcp", "gateway_run"];

/// 名单固定头部：第一级披露（常驻名单与 list_cards 共用）。
/// 设计 3.2：含义锁定为「名单含服务商与能力，先查手册再调用」，措辞含"能力"字样。
const ROSTER_HEADER: &str = "以下是本机凭证库全部服务商与能力。要用任何一家/任何能力，先调 card_guide 查其说明，再按说明调用。";

/// 名单尾部固定三行能力项（设计 3.2，写死文本，与卡行同样式，指向内置手册键）。
/// 23 项远程操作族已退出常驻清单，模型对远程能力的唯一常驻可见入口就是这三行。
const ROSTER_CAPABILITY_LINES: [&str; 3] = [
    "远程服务器·连接与命令｜连上服务器跑一次性命令，先查手册 card_guide(\"ssh\")",
    "远程服务器·交互会话｜开持久终端/自动成 root，先查手册 card_guide(\"session\")",
    "远程服务器·文件传输｜上传下载远端文件，先查手册 card_guide(\"sftp\")",
];

/// 能力键（设计 3.2/3.3）：内置手册的三个键。查无此卡报错的名单同样附上它们
/// （设计 3.3「当前名单：{全部卡名+能力键}」），使「按名单原文重试」对能力手册也能命中。
const CAPABILITY_KEYS: [&str; 3] = ["ssh", "sftp", "session"];

/// 第一级常驻清单白名单（设计 3.5，任务书改动 2）：tools/list 只申报这 8 项薄入口，
/// 写死成常量数组，防今后任何新工具意外回漏；23 项远程操作族一律不进清单。
const RESIDENT_TOOLS: [&str; 8] = [
    "card_guide",
    "gateway_call_mcp",
    "gateway_invoke",
    "gateway_list_cards",
    "gateway_register_card",
    "gateway_remove_card",
    "gateway_request",
    "gateway_run",
];

/// v2 根案退场集合：23 项远程操作族工具名（单一事实源在 guides::TOOL_FAMILY_DESC）。
/// call_tool 对这些旧名直调一律拒绝并指路（任务书改动 3）。
fn is_retired_tool(name: &str) -> bool {
    guides::TOOL_FAMILY_DESC.iter().any(|(t, _, _)| *t == name)
}

/// 名单一行：`名字｜summary`；summary 空则只名字。
/// 任务书 3.2：名单显示端取消 `…` 截断，直接全名（超限名在注册闸即拒）。
fn roster_line(card: &Value) -> Value {
    let name = card.get("name").and_then(Value::as_str).unwrap_or("");
    let summary = card.get("summary").and_then(Value::as_str).unwrap_or("");
    let line = if summary.is_empty() {
        name.to_string()
    } else {
        format!("{}｜{}", name, summary)
    };
    serde_json::json!({"id": card.get("id"), "name": name, "summary": summary, "line": line})
}

/// 第一级披露名单文本：头部固定一句 + 每卡一行 + 尾部固定三行能力项。每次现读数据库。
fn roster_text(state: &AppState) -> Result<String, ConnectorError> {
    let cards = state.vault.service_cards()?;
    let mut text = String::from(ROSTER_HEADER);
    for card in &cards {
        text.push('\n');
        text.push_str(roster_line(card).get("line").and_then(Value::as_str).unwrap_or(""));
    }
    for line in ROSTER_CAPABILITY_LINES {
        text.push('\n');
        text.push_str(line);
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
    /// 卡片名称（名单里的名字原样填入）
    pub card_id: String,
    pub method: String,
    /// 完整网址。留空则用卡片里登记的"服务方网址"。
    #[serde(default)] pub url: String,
    #[serde(default)] pub headers: std::collections::BTreeMap<String, String>,
    #[serde(default)] pub body: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub struct GatewayCallMcp {
    /// 卡片名称（名单里的名字原样填入）
    pub card_id: String,
    /// 完整 MCP 端点。留空则用卡片里登记的"服务方网址"。
    #[serde(default)] pub url: String,
    pub tool_name: String,
    /// 声明为对象：无类型字段在调用方构造参数时会退化成字符串，服务端取不到内容。
    #[serde(default)] pub arguments: HashMap<String, Value>,
}

#[derive(Deserialize, JsonSchema)]
pub struct GatewayRun {
    /// 卡片名称（名单里的名字原样填入）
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

/// gateway_invoke 的申报形状刻意极简（设计 3.5）：tool 名 + 自由 params 对象。
/// 原 typed handler 内部照旧做完整参数校验，服务端把关不缩水。
/// （设计预留的可选 target 说明留给手册演进，本期只实装 tool/params。）
#[derive(Deserialize, JsonSchema)]
pub struct GatewayInvokeRequest {
    /// 远程操作工具名（host_*/session_*/sftp_*/exec 等 23 项）。先 card_guide("ssh"/"sftp"/"session") 查手册再填。
    pub tool: String,
    // 自由对象（任务书改动 1/设计 3.5）：类型用 BTreeMap 而不是裸 Value，让 schemars
    // 渲染对象形 {"type":"object","additionalProperties":true}，不再是裸布尔 true
    //（Hermes 对布尔 schema 调 .get() 会崩）。此处只用普通 // 注释：/// 会渲染出
    // description 键、#[serde(default)] 会渲染出 default 键，都会被 M1 白名单判红。
    pub params: std::collections::BTreeMap<String, Value>,
}


/// 服务卡片/主机名称键的服务端解析辅助（任务书 3.1/3.3/3.6）。
impl McpServer {
    /// 卡片找不到：正文带当前完整名单（卡名 + 能力键），走 call_tool 的 isError 出口。
    fn card_not_found_error(&self, key: &str) -> ErrorData {
        let names = self
            .state
            .vault
            .service_cards()
            .map(|cards| {
                cards
                    .iter()
                    .filter_map(|c| c.get("name").and_then(Value::as_str).map(str::to_owned))
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_else(|e| format!("[名单暂不可用：{}]", e.message));
        ErrorData::internal_error(
            format!("卡片不存在：'{}'。当前名单：{}。能力键：{}。请按名单原文重试。", key, names, CAPABILITY_KEYS.join("、")),
            Some(serde_json::json!({"code": "card_not_found"})),
        )
    }

    /// 同名多卡（存量异常）歧义报错，附标识（与 card_guide 同口径）。
    fn duplicate_card_error(&self, key: &str, ids: &str) -> ErrorData {
        ErrorData::internal_error(
            format!("卡名 '{}' 重复（ids: {}）。请在网页改名后再用卡名查询，重名期间无法唯一命中。", key, ids),
            Some(serde_json::json!({"code": "card_name_duplicate"})),
        )
    }

    /// 任务书 3.1：先按归一化名称找卡，查不到再按内部标识兜底（兜底不宣传）。
    fn resolve_card_for_call(&self, key: &str) -> Result<crate::gateway::ServiceCard, ErrorData> {
        let matches = self.state.vault.get_service_cards_by_name(key).map_err(err_to_mcp)?;
        if matches.len() == 1 {
            return Ok(matches.into_iter().next().unwrap());
        }
        if matches.len() > 1 {
            let ids = matches.iter().map(|c| c.id.as_str()).collect::<Vec<_>>().join(",");
            return Err(self.duplicate_card_error(key, &ids));
        }
        match self.state.vault.find_service_card(key).map_err(err_to_mcp)? {
            Some(card) => Ok(card),
            None => Err(self.card_not_found_error(key)),
        }
    }

    /// 任务书 3.3：host_id 先按主机标签（归一化同口径），查不到再按哈希兜底；
    /// 审计/会话/连接池内部用的仍是解析后的哈希。
    async fn resolve_host_key(&self, key: &str) -> Result<String, ErrorData> {
        let key_norm = crate::gateway::normalize_key(key);
        let hosts = self.state.vault.list_host_configs().map_err(err_to_mcp)?;
        let matches: Vec<&crate::types::HostConfig> = hosts
            .iter()
            .filter(|h| crate::gateway::normalize_key(&h.alias) == key_norm)
            .collect();
        if matches.len() == 1 {
            return Ok(matches[0].id.clone());
        }
        if matches.len() > 1 {
            let ids = matches.iter().map(|h| h.id.as_str()).collect::<Vec<_>>().join(",");
            return Err(ErrorData::invalid_params(
                format!("主机标签 '{}' 重复（ids: {}）。请按主机名单中的哈希调用。", key, ids),
                Some(serde_json::json!({"code": "host_label_duplicate"})),
            ));
        }
        if hosts.iter().any(|h| h.id == key) {
            return Ok(key.to_string());
        }
        Err(err_to_mcp(ConnectorError::host_not_found(key)))
    }

    /// 当前完整主机名单：每行 `标签（哈希）`（任务书 3.3 列表行口径）。
    fn host_roster_or_notice(&self) -> String {
        match self.state.vault.list_host_configs() {
            Ok(hosts) if hosts.is_empty() => "（当前没有已配置主机）".to_string(),
            Ok(hosts) => hosts
                .iter()
                .map(|h| format!("{}（{}）", h.alias, h.id))
                .collect::<Vec<_>>()
                .join("\n"),
            Err(e) => format!("[主机名单暂不可用：{}]", e.message),
        }
    }

    /// 任务书 3.6：所有主机找不到错误统一补当前完整名单（含归一化后仍失败的分支）。
    fn enrich_host_not_found(&self, mut e: ErrorData) -> ErrorData {
        let host_not_found = e
            .data
            .as_ref()
            .and_then(|d| d.get("code"))
            .and_then(Value::as_str)
            == Some("host_not_found");
        if host_not_found && !e.message.contains("当前主机名单") {
            let note = format!(
                "\n（host_id 可填主机标签或 host_list 返回的哈希；请按当前主机名单原文重试。\n当前主机名单（标签（哈希））：\n{}）",
                self.host_roster_or_notice()
            );
            let msg = format!("{}{}", e.message, note);
            e.message = msg.into();
        }
        e
    }

    /// call_tool 出口统一翻译：业务错误一律 isError 工具结果（任务书改动 2）。
    fn finish_tool_error(&self, e: ErrorData) -> CallToolResult {
        tool_error_result(self.enrich_host_not_found(e))
    }
}

#[tool_router]
impl McpServer {
    // 服务适配机制（详见 README「服务适配机制设计」）：
    // 每个服务一张卡片 = 名称 + 允许的地址 + 凭据 + 注入方式（这四项是机制），
    // 外加建议性的常用端点与调用注意事项。网关只做三件事：按地址查凭据、注入、
    // 把响应里的凭据抹掉；方法/路径/参数/请求体都由模型自己决定，所以新增服务
    // 只需加一张卡片，不改代码。凭据永不进入模型上下文。
                    #[tool(description = "本机凭证库服务商名单。每卡一行「名字｜summary」，卡名就是调用钥匙；不含地址、端点等细节——要用任何一家，先调 card_guide 拿该卡完整说明再调。名单现读数据库，用户改完立即生效。")]
    async fn gateway_list_cards(&self) -> Result<Json<CredentialResponse>, ErrorData> {
        let cards = self.state.vault.service_cards().map_err(err_to_mcp)?;
        let roster: Vec<Value> = cards.iter().map(roster_line).collect();
        Ok(Json(CredentialResponse { result: serde_json::json!({"cards": roster, "management_open": self.state.vault.is_management_unlocked(), "remaining_seconds": self.state.vault.management_remaining_seconds()}) }))
    }

    #[tool(description = "查一张服务卡的完整使用说明：按卡名匹配（首尾空白与全半角归一后精确比对，不做模糊猜测），返回该卡库内原文——名称、允许地址、注入方式、凭据字段名（只报字段名永不报值）、常用端点、注意事项全文、代理去向。也内置三份工具族使用手册：card=\"ssh\"、card=\"sftp\"、card=\"session\" 返回对应工具族的完整手册。查无此卡时回执附当前全部卡名与能力键（ssh/sftp/session）名单，按名单原文重试。")]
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
        if matches.is_empty() {
            return Err(self.card_not_found_error(&req.card));
        }
        let ids = matches.iter().map(|c| c.id.as_str()).collect::<Vec<_>>().join(",");
        Err(self.duplicate_card_error(&req.card, &ids))
    }

    #[tool(description = "新增或修改一张服务卡片（智能体通道，需要用户在网页打开30分钟临时管理开关；用户在网页上编辑不需要开）。字段：id；name（≤40 列显示宽度）；summary（一行用途，≤60 列显示宽度，服务商名单里跟在名字后面展示，留空则只显示名字）；addresses（允许的地址，一组主机名，支持 *.example.com 且只匹配一层子域）；credentials（键值对，可多个字段如 AppKey + Secret；留空表示保留原值）；auth（bearer / header / basic / query:<参数名> / none）；header_name；endpoints（建议性的常用端点）；notes（调用注意事项——这是给智能体的提醒，写在这里会即时生效，不要写进工具说明）。凭据永不回显。")]
    async fn gateway_register_card(&self, Parameters(card): Parameters<crate::gateway::ServiceCard>) -> Result<Json<OkResult>, ErrorData> {
        // 宽度与名称注册闸统一在 ServiceCard::validate / put_card_impl（任务书 3.2）。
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

    #[tool(description = "按服务卡片发一次 HTTP 请求。方法、完整网址、请求头和请求体都由你决定；程序按卡片校验目标主机、按卡片的注入方式附加凭据，再把响应里出现的凭据抹掉，所以你看不到凭据的值。目标主机必须在该卡片的 addresses 里，否则直接拒绝。不要自带 Host、Forwarded、X-Forwarded-* 这类会改道请求的头，也不要试图把凭据值写进请求，两者都会被拒。跳转允许，但跳到卡片地址之外的地址时不会带凭据。card_id 填卡片名称（名单里的名字原样填入）。")]
    async fn gateway_request(&self, Parameters(req): Parameters<GatewayRequest>) -> Result<Json<CredentialResponse>, ErrorData> {
        let card = self.resolve_card_for_call(&req.card_id)?;
        let url = match resolve_url(&card, &req.url) {
            Ok(u) => u,
            Err(e) => {
                // 阻断-4 路径A：无网址早退也是「卡片调用失败」，必须两段回执 + 审计留痕。
                audit_call(&self.state, "gateway_request_failed", &card, serde_json::json!({
                    "card": card.id.as_str(), "method": req.method, "url": "",
                    "message": e.message.to_string()
                }));
                return Err(error_data_with_guide(&card, e));
            }
        };
        let outcome = crate::gateway::execute_http(&card, &req.method, &url, req.headers, req.body).await;
        match &outcome {
            Ok(v) => audit_call(&self.state, "gateway_request", &card, serde_json::json!({"card":card.id.as_str(),"method":req.method,"url":url,"status":v.get("status")})),
            Err(e) => audit_call(&self.state, "gateway_request_failed", &card, serde_json::json!({"card":card.id.as_str(),"method":req.method,"url":url,"code":e.code.as_str(),"message":e.message})),
        }
        let out = outcome.map_err(|e| card_err_with_guide(&card, e))?;
        Ok(Json(CredentialResponse { result: out }))
    }

    #[tool(description = "按 MCP 协议调用一次远程服务（exa、微信公众号这类）。程序先握手再调用你指定的 tool_name：tool_name 是该服务提供的工具名，arguments 是它的参数。card_id 填卡片名称（名单里的名字原样填入；地址与凭据都按卡片来），url 是完整 MCP 端点（必须在该卡片的允许地址内）。程序按卡片附加凭据，并把返回里出现的凭据抹掉。")]
    async fn gateway_call_mcp(&self, Parameters(req): Parameters<GatewayCallMcp>) -> Result<Json<CredentialResponse>, ErrorData> {
        let card = self.resolve_card_for_call(&req.card_id)?;
        let url = match resolve_url(&card, &req.url) {
            Ok(u) => u,
            Err(e) => {
                // 阻断-4 路径A：同 gateway_request，无网址早退两段回执 + 审计留痕。
                audit_call(&self.state, "gateway_call_mcp_failed", &card, serde_json::json!({
                    "card": card.id.as_str(), "url": "", "tool": req.tool_name,
                    "message": e.message.to_string()
                }));
                return Err(error_data_with_guide(&card, e));
            }
        };
        let outcome = crate::gateway::execute_mcp(&card, &url, &req.tool_name, serde_json::json!(req.arguments)).await;
        match &outcome {
            Ok(_) => audit_call(&self.state, "gateway_call_mcp", &card, serde_json::json!({"card":card.id.as_str(),"url":url,"tool":req.tool_name})),
            Err(e) => audit_call(&self.state, "gateway_call_mcp_failed", &card, serde_json::json!({"card":card.id.as_str(),"url":url,"tool":req.tool_name,"code":e.code.as_str(),"message":e.message})),
        }
        let out = outcome.map_err(|e| card_err_with_guide(&card, e))?;
        Ok(Json(CredentialResponse { result: out }))
    }

    #[tool(description = "按服务卡片跑一次本地命令。凭据作为环境变量注入子进程，输出里出现的凭据会被抹掉，不要把凭据值写进命令。传参四选一：argv（字符串数组，程序负责转义，简单命令首选）；raw（整条命令原样交给 shell，支持管道、&&、$变量、重定向）；script（多行脚本，落盘后由 sh 执行）；command（旧字段：按空格和引号切分、不经过 shell，含管道等 shell 语法会被拒绝并提示改用 raw）。cwd 默认 /app/data/github，必须指向真实存在的目录，不再自动创建。timeout 默认 120 秒、上限 10800 秒。stdout 或 stderr 超过 64KB 时全文落盘到 /app/data/runs/，返回头尾各40行、省略行数与文件路径。card_id 填卡片名称（名单里的名字原样填入）。")]
    async fn gateway_run(&self, Parameters(req): Parameters<GatewayRun>) -> Result<Json<CredentialResponse>, ErrorData> {
        let card = self.resolve_card_for_call(&req.card_id)?;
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
            Ok(v) => audit_call(&self.state, "gateway_run", &card, serde_json::json!({"card":card.id.as_str(),"command":audit_cmd,"cwd":cwd,"exit_code":v.get("exit_code")})),
            Err(e) => audit_call(&self.state, "gateway_run_failed", &card, serde_json::json!({"card":card.id.as_str(),"command":audit_cmd,"cwd":cwd,"code":e.code.as_str(),"message":e.message})),
        }
        let out = outcome.map_err(|e| card_err_with_guide(&card, e))?;
        Ok(Json(CredentialResponse { result: out }))
    }

    /// 名单 fail-open 读取（list_tools 与第三级兜底共用）：读库失败降级为可见提示，
    /// 不拖垮调用面（与 list_tools 同口径收敛）。
    fn roster_or_notice(&self) -> String {
        match roster_text(&self.state) {
            Ok(text) => text,
            Err(e) => {
                tracing::warn!(error = %e.message, "roster unavailable; degraded to notice");
                format!("[名单暂不可用：{}]", e.message)
            }
        }
    }

    #[tool(description = "统一执行入口：远程操作族（SSH 主机/会话/SFTP 共 23 项）已退出工具清单，一律经此调用。用法：先 card_guide(\"ssh\"/\"sftp\"/\"session\") 查对应族手册拿到参数说明，再 gateway_invoke{tool:\"exec\", params:{...}}。参数校验在网关侧原样执行，失败回执自动附该工具所在族手册的相关部分；tool 名不存在时附三族目录。")]
    async fn gateway_invoke(
        &self,
        Parameters(req): Parameters<GatewayInvokeRequest>,
    ) -> Result<Json<CredentialResponse>, ErrorData> {
        if is_retired_tool(&req.tool) {
            let params = Value::Object(req.params.into_iter().collect());
            let outcome = self.invoke_dispatch(&req.tool, params).await;
            return outcome
                .map(|v| Json(CredentialResponse { result: v }))
                .map_err(|e| invoke_err_with_manual(&req.tool, e));
        }
        Err(unknown_tool_error(&req.tool, &self.roster_or_notice()))
    }

    /// gateway_invoke 分发（任务书改动 1）：按 tool 名把 params 反序列化成既有请求
    /// 结构体，直接调用现有 handler 方法——23 个方法函数内部逻辑与校验一行不动，
    /// 只做分发；不走 MCP 路由（tools/call 对旧名的拒绝拦不到这里）。
    async fn invoke_dispatch(&self, tool: &str, params: Value) -> Result<Value, ErrorData> {
        fn parse<T: serde::de::DeserializeOwned>(tool: &str, params: &Value) -> Result<T, ErrorData> {
            serde_json::from_value(params.clone()).map_err(|e| {
                ErrorData::invalid_params(
                    format!("gateway_invoke 参数不合法（tool={tool}）：{e}"),
                    None,
                )
            })
        }
        fn ok_value<T: serde::Serialize>(Json(v): Json<T>) -> Value {
            serde_json::to_value(v).unwrap_or(Value::Null)
        }
        match tool {
            "host_list" => self.host_list().await.map(ok_value),
            "host_add" => self.host_add(Parameters(parse::<AddHostRequest>("host_add", &params)?)).await.map(ok_value),
            "host_update" => self.host_update(Parameters(parse::<UpdateHostRequest>("host_update", &params)?)).await.map(ok_value),
            "host_remove" => self.host_remove(Parameters(parse::<HostIdRequest>("host_remove", &params)?)).await.map(ok_value),
            "host_connect" => self.host_connect(Parameters(parse::<HostIdRequest>("host_connect", &params)?)).await.map(ok_value),
            "host_disconnect" => self.host_disconnect(Parameters(parse::<HostIdRequest>("host_disconnect", &params)?)).await.map(ok_value),
            "exec" => self.exec(Parameters(parse::<ExecRequest>("exec", &params)?)).await.map(ok_value),
            "session_open" => self.session_open(Parameters(parse::<OpenPtyRequest>("session_open", &params)?)).await.map(ok_value),
            "session_open_root" => self.session_open_root(Parameters(parse::<OpenPtyRequest>("session_open_root", &params)?)).await.map(ok_value),
            "session_list" => self.session_list().await.map(ok_value),
            "session_send_text" => self.session_send_text(Parameters(parse::<SendTextRequest>("session_send_text", &params)?)).await.map(ok_value),
            "session_send_key" => self.session_send_key(Parameters(parse::<SendKeyRequest>("session_send_key", &params)?)).await.map(ok_value),
            "session_screen" => self.session_screen(Parameters(parse::<SessionIdRequest>("session_screen", &params)?)).await.map(ok_value),
            "session_read" => self.session_read(Parameters(parse::<SessionIdRequest>("session_read", &params)?)).await.map(ok_value),
            "session_resize" => self.session_resize(Parameters(parse::<ResizeRequest>("session_resize", &params)?)).await.map(ok_value),
            "session_close" => self.session_close(Parameters(parse::<SessionIdRequest>("session_close", &params)?)).await.map(ok_value),
            "sftp_list" => self.sftp_list(Parameters(parse::<SftpListRequest>("sftp_list", &params)?)).await.map(ok_value),
            "sftp_get" => self.sftp_get(Parameters(parse::<SftpGetRequest>("sftp_get", &params)?)).await.map(ok_value),
            "sftp_get_base64" => self.sftp_get_base64(Parameters(parse::<SftpGetRequest>("sftp_get_base64", &params)?)).await.map(ok_value),
            "sftp_put" => self.sftp_put(Parameters(parse::<SftpPutRequest>("sftp_put", &params)?)).await.map(ok_value),
            "sftp_put_base64" => self.sftp_put_base64(Parameters(parse::<SftpPutBase64Request>("sftp_put_base64", &params)?)).await.map(ok_value),
            "sftp_download_file" => self.sftp_download_file(Parameters(parse::<SftpDownloadFileRequest>("sftp_download_file", &params)?)).await.map(ok_value),
            "sftp_upload_file" => self.sftp_upload_file(Parameters(parse::<SftpUploadFileRequest>("sftp_upload_file", &params)?)).await.map(ok_value),
            _ => Err(unknown_tool_error(tool, &self.roster_or_notice())),
        }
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
        let host_id = self.resolve_host_key(&req.host_id).await?;
        self.state
            .update_host(&host_id, req.spec)
            .map_err(err_to_mcp_with_host_hint)?;
        Ok(Json(OkResult { ok: true }))
    }

    #[tool(description = "删除主机并断开其现有连接。完整手册先调 card_guide。")]
    async fn host_remove(
        &self,
        Parameters(req): Parameters<HostIdRequest>,
    ) -> Result<Json<OkResult>, ErrorData> {
        let host_id = self.resolve_host_key(&req.host_id).await?;
        self.state
            .remove_host(&host_id)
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
        let host_id = self.resolve_host_key(&req.host_id).await?;
        self.state
            .connect_host(&host_id)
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
        let host_id = self.resolve_host_key(&req.host_id).await?;
        self.state
            .disconnect_host(&host_id)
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
        let mut payload = exec_payload_from_request(req)?;
        payload.host_id = self.resolve_host_key(&payload.host_id).await?;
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
        let host_id = self.resolve_host_key(&req.host_id).await?;
        let info = self
            .state
            .open_pty(&host_id, req.rows, req.cols)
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
        let host_id = self.resolve_host_key(&req.host_id).await?;
        let info = self
            .state
            .open_root_pty(&host_id, req.rows, req.cols)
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
        let host_id = self.resolve_host_key(&req.host_id).await?;
        let entries = self
            .state
            .sftp_list(&host_id, &req.path)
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
        let host_id = self.resolve_host_key(&req.host_id).await?;
        let bytes = self
            .state
            .sftp_get(&host_id, &req.path)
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
        let host_id = self.resolve_host_key(&req.host_id).await?;
        let bytes = self
            .state
            .sftp_get(&host_id, &req.path)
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
        let host_id = self.resolve_host_key(&req.host_id).await?;
        self.state
            .sftp_put(&host_id, &req.path, req.content.as_bytes())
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
        let host_id = self.resolve_host_key(&req.host_id).await?;
        self.state
            .sftp_put(&host_id, &req.path, &bytes)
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
        let host_id = self.resolve_host_key(&req.host_id).await?;
        let r = self
            .state
            .sftp_download_file(
                &host_id,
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
        let host_id = self.resolve_host_key(&req.host_id).await?;
        let r = self
            .state
            .sftp_upload_file(
                &host_id,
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
    /// 任务书改动 2（isError 通道）：所有进入本出口的业务/参数错误统一转成
    /// Ok(CallToolResult{isError:true, 正文首行带 [错误码]})，JSON-RPC error 仅剩
    /// 协议层（未知 method、部分畸形请求帧回 JSON-RPC error；params 非对象由传输层直接 HTTP 415）；23 个处理函数仍照旧返回 Err。
    async fn call_tool(
        &self,
        request: rmcp::model::CallToolRequestParams,
        context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let tool_name = request.name.to_string();
        // v2 根案（任务书改动 3）：23 项远程操作旧名直调一律拒绝并指路，附对应族
        // 手册全文；gateway_invoke 内部直调 handler 不走 MCP 路由，不受此拒影响。
        if is_retired_tool(&tool_name) {
            return Ok(self.finish_tool_error(retired_tool_rejection(&tool_name)));
        }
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
                    if let Ok(card) = self.resolve_card_for_call(&card_key) {
                        audit_call(&self.state, "mcp_invalid_params", &card, serde_json::json!({
                            "card": card.id.as_str(), "tool": tool_name, "message": e.message.to_string()
                        }));
                        return Ok(self.finish_tool_error(error_data_with_guide(&card, e)));
                    }
                }
                if tool_name == "gateway_invoke" {
                    // 第二轮评审重要-1：gateway_invoke 框架层拒参（漏传 tool 字段、tool
                    // 非字符串等，rmcp 反序列化在进 handler 前失败）同样两段兜底——
                    // 第一段原错误，第二段三族目录+当前名单（设计 3.4）。
                    // 第三轮评审重要-1：兜底收窄到「框架层拒参」本身。rmcp 把 handler 的
                    // Err 原样上抛（router/tool.rs），handler 正常返回的 invalid_params
                    // （未知 tool 的 unknown_tool_error、invoke_dispatch 参数形状错）与本
                    // 框架拒参在 call_tool 里不可区分；前者回执已自带目录+名单或族手册，
                    // 再包一层会让目录和整份名单各出现两遍、200 卡满载时每次手滑多注入
                    // 10KB 级名单。故按 rmcp 固定前缀 "failed to deserialize parameters:"
                    // 识别框架拒参（pinned rev 0263064，handler/server/tool.rs:190 唯一
                    // 产出点；本仓库 handler 错误消息均不以该前缀开头）。
                    if !e.message.starts_with("failed to deserialize parameters:") {
                        return Ok(self.finish_tool_error(e));
                    }
                    let msg = format!(
                        "{}\n\n—— gateway_invoke 用法 ——\n{}\n当前名单（第一级披露，卡行与能力行）：\n{}",
                        e.message,
                        tool_directory_text(),
                        self.roster_or_notice(),
                    );
                    return Ok(self.finish_tool_error(ErrorData::invalid_params(msg, e.data)));
                }
                Ok(self.finish_tool_error(e))
            }
            Err(e) => Ok(self.finish_tool_error(e)),
            other => other,
        }
    }

    /// tools/list 运行期组装（任务书改动 2）：白名单输出——只申报 RESIDENT_TOOLS
    /// 8 项薄入口，23 项远程操作族与今后任何新工具一律不进清单；现读数据库把
    /// 第一级披露名单追加到 `gateway_request` 的 description 尾部（改卡后下一次
    /// tools/list 即生效）。
    async fn list_tools(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParams>,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::ListToolsResult, ErrorData> {
        let mut tools: Vec<_> = self
            .tool_router
            .list_all()
            .into_iter()
            .filter(|t| RESIDENT_TOOLS.contains(&t.name.as_ref()))
            .collect();
        // fail-open：名单读失败（vault 锁定、单卡密文损坏）不能拖垮整个 tools/list，
        // 否则 8 项薄入口从客户端整体消失、连报错自救都做不到。
        // 名单区降级为一行可见提示，工具表照常返回。
        let roster = self.roster_or_notice();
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
        // v2 形态（设计 3.2/3.5）：instructions 只作一句定位与用法引导，
        // 不得承载名单本体（OpenMausBot 丢弃该字段，已证；名单唯一载体是
        // gateway_request description 尾部）。旧 23 项直调口径全部退场。
        ServerInfo::new(ServerCapabilities::builder().enable_tools().build()).with_instructions(
            "Credential gateway with progressive disclosure. The resident tool list is only \
             8 thin entries; the full roster of service cards and capabilities is appended to \
             the `gateway_request` description on every tools/list. To use any service or \
             capability, first call `card_guide` with the exact card name (or `card_guide(\
             \"ssh\"/\"sftp\"/\"session\")` for the remote-server capability manuals), then follow \
             the returned guide: service calls go through `gateway_request`/`gateway_run`/\
             `gateway_call_mcp`, remote server operations run via `gateway_invoke{tool, params}`. \
             Card register/remove needs a temporary management grant opened by the human in the \
             Web UI. Stored credentials are never readable or echoed.",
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

    /// D1（第五轮评审阻断）：卡片调用失败回执的导流句必须给「卡名」（card_guide
    /// 的查询钥匙），不得把内部标识 card.id 当查询值；名称与标识故意不同，
    /// 防 id==name 的旧盲区互相掩护。
    #[test]
    fn error_guide_advertises_card_name_not_card_id() {
        let card: crate::gateway::ServiceCard = serde_json::from_value(serde_json::json!({
            "id": "guide-card",
            "name": "导流测试卡",
            "notes": "guide sentence marker"
        }))
        .unwrap();
        let d = error_data_with_guide(
            &card,
            ErrorData::invalid_params("目标主机不在这张卡片的允许地址里", None),
        );
        let msg = d.message.to_string();
        assert!(
            msg.contains("card_guide 查询参数 card=\"导流测试卡\""),
            "guide sentence must point to the card name: {msg}"
        );
        assert!(
            !msg.contains("card=\"guide-card\""),
            "guide sentence must not advertise the internal id as query key: {msg}"
        );
    }

    /// 任务书 3.2：名单显示端取消截断（`…`），roster_line 直接全名；超限在注册闸即拒。
    #[test]
    fn roster_line_shows_full_name_without_truncation() {
        let long = format!("超长存量卡名字需要超过四十列的阈值呀{}", "X".repeat(30));
        assert!(crate::gateway::display_width(&long) > 40);
        let card = serde_json::json!({"id": "legacy", "name": long, "summary": ""});
        let line = roster_line(&card);
        let shown = line.get("line").and_then(Value::as_str).unwrap();
        assert_eq!(shown, long.as_str(), "roster line must show the full name");
        assert!(!shown.ends_with('…'), "truncation must be gone: {shown}");
        assert_eq!(line.get("name").and_then(Value::as_str), Some(long.as_str()));

        // 摘要同样不截断（超限 summary 也在注册闸被拒，存量直接全量显示）。
        let summary = "长".repeat(40);
        let card2 = serde_json::json!({"id": "legacy2", "name": "窄名卡", "summary": summary});
        let line2 = roster_line(&card2);
        let shown2 = line2.get("line").and_then(Value::as_str).unwrap();
        let expected2 = format!("窄名卡｜{}", "长".repeat(40));
        assert_eq!(shown2, expected2.as_str());
        assert_eq!(line2.get("summary").and_then(Value::as_str), Some(summary.as_str()));
    }

    /// M1（设计 3.5、任务书改动 2/5）：常驻清单=白名单 8 项薄入口；23 项退场名
    /// 任何一项出现在清单即判不过；白名单每一项都必须真实存在于路由（防拼写漂移）。
    #[test]
    fn resident_tool_surface_is_the_8_item_whitelist() {
        let mut router = McpServer::tool_router();
        sanitize_tool_schemas_for_ai_clients(&mut router);
        let all_names: Vec<String> = router.list_all().iter().map(|t| t.name.to_string()).collect();
        let listed: Vec<String> = all_names
            .iter()
            .filter(|n| RESIDENT_TOOLS.contains(&n.as_str()))
            .cloned()
            .collect();
        assert_eq!(listed.len(), RESIDENT_TOOLS.len(), "whitelist must resolve 1:1; listed={listed:?}");
        for name in &listed {
            assert!(
                all_names.contains(name),
                "whitelist entry {name} is not registered in the router (typo drift)"
            );
        }
        let mut sorted = listed.clone();
        sorted.sort();
        let mut want: Vec<&str> = RESIDENT_TOOLS.to_vec();
        want.sort();
        assert_eq!(sorted, want, "resident set must be exactly the 8-item whitelist");
        // 23 项退场名任何一项都不在清单（M1 机制尺）
        for (retired, _, _) in guides::TOOL_FAMILY_DESC {
            assert!(!sorted.contains(&retired.to_string()), "retired tool {retired} leaked into resident list");
            assert!(is_retired_tool(retired));
        }
        // 退场集合不得吞掉白名单薄入口
        for name in RESIDENT_TOOLS {
            assert!(!is_retired_tool(name), "resident tool {name} wrongly in retired set");
        }
    }

    /// 任务书改动 2：名单头部含"能力"字样、尾部固定三行能力项指向内置手册键。
    #[test]
    fn roster_header_and_capability_lines_follow_design_3_2() {
        assert!(ROSTER_HEADER.contains("能力"), "header must mention 能力: {ROSTER_HEADER}");
        assert!(ROSTER_HEADER.contains("card_guide"));
        assert_eq!(ROSTER_CAPABILITY_LINES.len(), 3);
        for line in ROSTER_CAPABILITY_LINES {
            assert!(line.contains("｜"), "capability line must match card-line style: {line}");
            assert!(line.contains("card_guide(\""), "capability line must point to a manual key: {line}");
        }
        assert!(ROSTER_CAPABILITY_LINES.iter().any(|l| l.contains("card_guide(\"ssh\")")));
        assert!(ROSTER_CAPABILITY_LINES.iter().any(|l| l.contains("card_guide(\"session\")")));
        assert!(ROSTER_CAPABILITY_LINES.iter().any(|l| l.contains("card_guide(\"sftp\")")));
    }

    /// 任务书改动 4：三份手册首部各带导流句；正文 23 条原文一字不动（段结构校验仍过）。
    #[test]
    fn manuals_carry_invoke_redirect_headline() {
        for manual in [guides::ssh_manual(), guides::session_manual(), guides::sftp_manual()] {
            assert!(
                manual.contains(guides::MANUAL_HEAD_NOTE),
                "manual must carry the gateway_invoke redirect note"
            );
            // 导流句必须在首个条目标题之前（正文首部，不得混进条目原文）
            let note_pos = manual.find(guides::MANUAL_HEAD_NOTE).unwrap();
            let first_section = manual.find("\n## ").expect("manual must have sections");
            assert!(note_pos < first_section, "redirect note must sit in the manual head");
        }
    }

    /// 任务书改动 3：23 项旧名直调被拒，回执含指路文案与对应族手册全文。
    #[test]
    fn retired_tool_rejection_carries_pointer_and_family_manual() {
        for (name, family) in [("exec", "ssh"), ("session_open", "session"), ("sftp_get", "sftp")] {
            let e = retired_tool_rejection(name);
            assert!(e.message.contains("该工具已收进 gateway_invoke"), "{}: {}", name, e.message);
            assert!(e.message.contains("card_guide"), "{}: {}", name, e.message);
            assert!(
                e.message.contains(&format!("## {name}")),
                "{} receipt must attach family manual: {}",
                name,
                &e.message.chars().take(300).collect::<String>()
            );
            let manual = guides::family_manual(family).unwrap();
            assert!(e.message.contains(&manual), "{} receipt must carry the full family manual", name);
        }
        for (name, _, _) in guides::TOOL_FAMILY_DESC {
            assert!(is_retired_tool(name), "{name} must be rejected");
        }
    }

    /// 设计 3.4：gateway_invoke 失败回执两段——第一段原错误，第二段附该工具所在族
    /// 手册相关部分；未知 tool 名不附错误手册。
    #[test]
    fn invoke_error_receipt_attaches_family_manual_section() {
        let e = invoke_err_with_manual("exec", ErrorData::invalid_params("boom", None));
        assert!(e.message.starts_with("boom"), "first part must keep the original error");
        assert!(e.message.contains("## exec"), "second part must attach the manual section");
        let (_, exec_desc) = guides::tool_entry("exec").unwrap();
        assert!(e.message.contains(exec_desc), "second part must contain the original description");
        let plain = invoke_err_with_manual("nonexistent", ErrorData::invalid_params("boom", None));
        assert_eq!(plain.message, ErrorData::invalid_params("boom", None).message);
    }

    /// 任务书改动 1 + 第二轮评审重要-1：gateway_invoke 未知 tool 名报错附三族目录、
    /// 当前名单并提示先查 card_guide。
    #[test]
    fn unknown_tool_error_lists_three_family_directory_and_roster() {
        let e = unknown_tool_error(
            "nonsense",
            "CI Fixture Card｜测试摘要\n远程服务器·连接与命令｜连上服务器跑一次性命令，先查手册 card_guide(\"ssh\")",
        );
        assert!(e.message.contains("不认识工具名：'nonsense'"), "{}", e.message);
        for marker in ["host_list", "session_open", "sftp_list", "card_guide", "gateway_invoke"] {
            assert!(e.message.contains(marker), "directory missing {marker}: {}", e.message);
        }
        // 第二段必须是当前名单：卡行与能力行都要出现
        assert!(e.message.contains("CI Fixture Card｜测试摘要"), "roster missing: {}", e.message);
        assert!(e.message.contains("card_guide(\"ssh\")"), "capability line missing: {}", e.message);
        // 目录在前、名单在后（两段结构）
        let dir_pos = e.message.find("host_list").unwrap();
        let roster_pos = e.message.find("当前名单").unwrap();
        assert!(dir_pos < roster_pos, "directory must precede the roster");
    }

    /// 任务书改动 1：gateway_invoke.params 必须是对象形 JSON Schema（不再是裸布尔
    /// true，Hermes 客户端对 bool schema 调 .get() 崩）；键集合只允许 type 与
    /// additionalProperties（description/default/$ref/properties/required 都算红）。
    #[test]
    fn gateway_invoke_params_schema_is_object_not_bare_bool() {
        let mut router = McpServer::tool_router();
        sanitize_tool_schemas_for_ai_clients(&mut router);
        let invoke = router.get("gateway_invoke").expect("gateway_invoke registered");
        let params = invoke
            .input_schema
            .get("properties")
            .and_then(|p| p.get("params"))
            .expect("params property missing");
        assert!(params.is_object(), "params schema must be a JSON object, got {params}");
        let obj = params.as_object().unwrap();
        assert_eq!(obj.get("type").and_then(Value::as_str), Some("object"), "{params}");
        assert!(
            obj.keys().all(|k| k == "type" || k == "additionalProperties"),
            "params schema has unexpected keys: {:?}",
            obj.keys().collect::<Vec<_>>()
        );
        assert!(!params.is_boolean(), "params schema must not be a bare bool: {params}");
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
