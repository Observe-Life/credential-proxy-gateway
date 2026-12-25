//! 工具描述与 card_guide 内置手册的单一事实源。
//!
//! 常量文本是 2026-12-25 整改前各 SSH 族工具的完整描述原文（机械抽取自原
//! `#[tool(description = …)]` 字面量，一字未改）。描述瘦身只改 mod.rs 里的
//! `#[tool(description = …)]` 引用；三个 `*_manual()` 组装的手册正文即原文迁移。

pub const HOST_LIST_DESC: &str = "List all configured hosts with connection status. Returns redacted summaries only — never credentials.";
pub const HOST_ADD_DESC: &str = "Create a new SSH host and encrypted credential entry. Required fields: alias, host, user, auth. Optional fields: port (default 22), notes, jump_hosts, env, become_root. Auth is a tagged object: password = {\"type\":\"password\",\"password\":\"...\"}; private_key = {\"type\":\"private_key\",\"key_pem\":\"-----BEGIN OPENSSH PRIVATE KEY-----\\n...\",\"passphrase\":\"optional\"}; keyboard_interactive = {\"type\":\"keyboard_interactive\",\"answers\":[\"answer1\",\"answer2\"]}. jump_hosts is an ordered bastion chain: [{\"host\":\"bastion.example.com\",\"port\":22,\"user\":\"root\",\"auth\":{...}}], and each hop has its own auth object. become_root enables login-as-user-then-su workflows for session_open_root: {\"enabled\":true,\"command\":\"su -\",\"password\":\"root-password\",\"prompt_timeout_ms\":5000}. env is a string key/value object applied to interactive sessions. Secrets are stored encrypted and are write-only to AI; read tools return redacted summaries. Returns the new host_id. Requires management unlock; temporary management authority expires after 30 minutes.";
pub const HOST_UPDATE_DESC: &str = "Update an existing host wholesale by host_id. Provide host_id plus the same full host shape as host_add: alias, host, user, auth, optional port, optional jump_hosts, optional env, optional become_root. Auth shapes are: {\"type\":\"password\",\"password\":\"...\"}, {\"type\":\"private_key\",\"key_pem\":\"-----BEGIN OPENSSH PRIVATE KEY-----\\n...\",\"passphrase\":\"optional\"}, or {\"type\":\"keyboard_interactive\",\"answers\":[\"answer1\",\"answer2\"]}. jump_hosts entries are {host, port, user, auth} and each hop authenticates independently. become_root is {\"enabled\":true,\"command\":\"su -\",\"password\":\"root-password\",\"prompt_timeout_ms\":5000} for session_open_root.";
pub const HOST_REMOVE_DESC: &str = "Delete a host and drop any live connection.";
pub const HOST_CONNECT_DESC: &str = "Open/establish the SSH transport to a host (runs the full jump chain and host-key TOFU). Idempotent.";
pub const HOST_DISCONNECT_DESC: &str = "Disconnect and drop a host's live SSH transport. One-shot exec, PTY, and SFTP can reconnect on demand later.";
pub const EXEC_DESC: &str = "Run a one-shot command and wait for it to finish. Choose exactly one payload: `argv` (array, auto-quoted — preferred), `script` (multi-line, uploaded and run as a file), or `raw` (you own all quoting). Returns stdout/stderr/exit_code with truncation and timeout flags.";
pub const SESSION_OPEN_DESC: &str = "Open a persistent interactive PTY session (stateful shell) on a host. Returns session metadata including session_id.";
pub const SESSION_OPEN_ROOT_DESC: &str = "Open a persistent interactive PTY session and automatically become root using the host's encrypted become_root config. Configure hosts with become_root: {\"enabled\":true,\"command\":\"su -\",\"password\":\"root-password\",\"prompt_timeout_ms\":5000}. This is for login-as-user-then-`su` workflows; it does not expose the root password to the AI.";
pub const SESSION_LIST_DESC: &str = "List all live PTY sessions with idle TTL remaining.";
pub const SESSION_SEND_TEXT_DESC: &str = "Send literal text to a PTY session's stdin (no implicit newline — include \\n or use a key to submit).";
pub const SESSION_SEND_KEY_DESC: &str = "Send a semantic key (enter, tab, up, ctrl_c, f(n), etc.) to a PTY session.";
pub const SESSION_SCREEN_DESC: &str = "Get a structured snapshot of a PTY session's current screen (rows of text, cursor, attributes, alt-screen flag, seq).";
pub const SESSION_READ_DESC: &str = "Read newly produced text from a PTY session since the last read. Includes a heuristic likely_waiting_input flag.";
pub const SESSION_RESIZE_DESC: &str = "Resize a PTY session's terminal.";
pub const SESSION_CLOSE_DESC: &str = "Close a PTY session and free its channel.";
pub const SFTP_LIST_DESC: &str = "List a remote directory over SFTP. 默认最多返回 200 条（max_entries 可调，上限 2000）；truncated=true 表示还有更多，请改用更窄的路径或 exec 的 ls 继续取，不要重复整目录拉取。";
pub const SFTP_GET_DESC: &str = "Read a remote text file over SFTP. Returns content as a UTF-8 string (invalid bytes are flagged).";
pub const SFTP_GET_BASE64_DESC: &str = "Read a small remote file over SFTP as base64. Use only for small binary files where returning content in the MCP response is acceptable. For large files, archives, APKs, zip/tar/gz, installers, images, or anything likely to exceed context limits, use sftp_download_file instead.";
pub const SFTP_PUT_DESC: &str = "Write a remote UTF-8 text file over SFTP (overwrites).";
pub const SFTP_PUT_BASE64_DESC: &str = "Write a small remote file over SFTP from base64 (overwrites). Use only for small binary payloads. For large files, archives, APKs, zip/tar/gz, installers, images, or anything likely to exceed context limits, put the file under /tmp or the current project and use sftp_upload_file instead.";
pub const SFTP_DOWNLOAD_FILE_DESC: &str = "Atomically download a remote file over SFTP to a local path without putting content in MCP context. local_path must be under /tmp or the daemon's current project. The transfer streams in configurable chunks to a same-directory .part file, creates missing local parents by default, fsyncs, verifies size and SHA-256 by default, then commits without exposing a partial destination. overwrite defaults to false. Returns bytes, sha256, and verified. Prefer this for large binaries, archives, APKs, installers, images, and exact-byte transfers.";
pub const SFTP_UPLOAD_FILE_DESC: &str = "Atomically upload a local file over SFTP without putting content in MCP parameters. local_path must be under /tmp or the daemon's current project. The transfer streams in configurable chunks to a same-directory remote .part file, creates missing remote parents by default, verifies remote size and SHA-256 by default, then renames into place. overwrite defaults to false and uses a rollback backup when replacing. Failed transfers remove temporary files. Returns bytes, sha256, and verified. Prefer this for large binaries, archives, APKs, installers, images, and exact-byte transfers.";

pub fn ssh_manual() -> String {
    let head = "SSH 工具族使用手册（瘦身前完整原文，逐条迁移）\n\n".to_string();
    let s0 = format!("## host_list\n\n{}\n\n", HOST_LIST_DESC);
    let s1 = format!("## host_add\n\n{}\n\n", HOST_ADD_DESC);
    let s2 = format!("## host_update\n\n{}\n\n", HOST_UPDATE_DESC);
    let s3 = format!("## host_remove\n\n{}\n\n", HOST_REMOVE_DESC);
    let s4 = format!("## host_connect\n\n{}\n\n", HOST_CONNECT_DESC);
    let s5 = format!("## host_disconnect\n\n{}\n\n", HOST_DISCONNECT_DESC);
    let s6 = format!("## exec\n\n{}\n\n", EXEC_DESC);
    format!("{head}{s0}{s1}{s2}{s3}{s4}{s5}{s6}")
}
pub fn session_manual() -> String {
    let head = "SESSION 工具族使用手册（瘦身前完整原文，逐条迁移）\n\n".to_string();
    let s0 = format!("## session_open\n\n{}\n\n", SESSION_OPEN_DESC);
    let s1 = format!("## session_open_root\n\n{}\n\n", SESSION_OPEN_ROOT_DESC);
    let s2 = format!("## session_list\n\n{}\n\n", SESSION_LIST_DESC);
    let s3 = format!("## session_send_text\n\n{}\n\n", SESSION_SEND_TEXT_DESC);
    let s4 = format!("## session_send_key\n\n{}\n\n", SESSION_SEND_KEY_DESC);
    let s5 = format!("## session_screen\n\n{}\n\n", SESSION_SCREEN_DESC);
    let s6 = format!("## session_read\n\n{}\n\n", SESSION_READ_DESC);
    let s7 = format!("## session_resize\n\n{}\n\n", SESSION_RESIZE_DESC);
    let s8 = format!("## session_close\n\n{}\n\n", SESSION_CLOSE_DESC);
    format!("{head}{s0}{s1}{s2}{s3}{s4}{s5}{s6}{s7}{s8}")
}
pub fn sftp_manual() -> String {
    let head = "SFTP 工具族使用手册（瘦身前完整原文，逐条迁移）\n\n".to_string();
    let s0 = format!("## sftp_list\n\n{}\n\n", SFTP_LIST_DESC);
    let s1 = format!("## sftp_get\n\n{}\n\n", SFTP_GET_DESC);
    let s2 = format!("## sftp_get_base64\n\n{}\n\n", SFTP_GET_BASE64_DESC);
    let s3 = format!("## sftp_put\n\n{}\n\n", SFTP_PUT_DESC);
    let s4 = format!("## sftp_put_base64\n\n{}\n\n", SFTP_PUT_BASE64_DESC);
    let s5 = format!("## sftp_download_file\n\n{}\n\n", SFTP_DOWNLOAD_FILE_DESC);
    let s6 = format!("## sftp_upload_file\n\n{}\n\n", SFTP_UPLOAD_FILE_DESC);
    format!("{head}{s0}{s1}{s2}{s3}{s4}{s5}{s6}")
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manuals_keep_full_original_descriptions() {
        assert!(ssh_manual().contains(HOST_LIST_DESC), "host_list 原文缺失");
        assert!(ssh_manual().contains(HOST_ADD_DESC), "host_add 原文缺失");
        assert!(ssh_manual().contains(HOST_UPDATE_DESC), "host_update 原文缺失");
        assert!(ssh_manual().contains(HOST_REMOVE_DESC), "host_remove 原文缺失");
        assert!(ssh_manual().contains(HOST_CONNECT_DESC), "host_connect 原文缺失");
        assert!(ssh_manual().contains(HOST_DISCONNECT_DESC), "host_disconnect 原文缺失");
        assert!(ssh_manual().contains(EXEC_DESC), "exec 原文缺失");
        assert!(session_manual().contains(SESSION_OPEN_DESC), "session_open 原文缺失");
        assert!(session_manual().contains(SESSION_OPEN_ROOT_DESC), "session_open_root 原文缺失");
        assert!(session_manual().contains(SESSION_LIST_DESC), "session_list 原文缺失");
        assert!(session_manual().contains(SESSION_SEND_TEXT_DESC), "session_send_text 原文缺失");
        assert!(session_manual().contains(SESSION_SEND_KEY_DESC), "session_send_key 原文缺失");
        assert!(session_manual().contains(SESSION_SCREEN_DESC), "session_screen 原文缺失");
        assert!(session_manual().contains(SESSION_READ_DESC), "session_read 原文缺失");
        assert!(session_manual().contains(SESSION_RESIZE_DESC), "session_resize 原文缺失");
        assert!(session_manual().contains(SESSION_CLOSE_DESC), "session_close 原文缺失");
        assert!(sftp_manual().contains(SFTP_LIST_DESC), "sftp_list 原文缺失");
        assert!(sftp_manual().contains(SFTP_GET_DESC), "sftp_get 原文缺失");
        assert!(sftp_manual().contains(SFTP_GET_BASE64_DESC), "sftp_get_base64 原文缺失");
        assert!(sftp_manual().contains(SFTP_PUT_DESC), "sftp_put 原文缺失");
        assert!(sftp_manual().contains(SFTP_PUT_BASE64_DESC), "sftp_put_base64 原文缺失");
        assert!(sftp_manual().contains(SFTP_DOWNLOAD_FILE_DESC), "sftp_download_file 原文缺失");
        assert!(sftp_manual().contains(SFTP_UPLOAD_FILE_DESC), "sftp_upload_file 原文缺失");
    }
}
