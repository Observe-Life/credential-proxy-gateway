//! Encrypted credential vault.
//!
//! Security model (design doc §6.1/§6.2):
//! - Master password -> Argon2id -> 32-byte key-encryption-key (KEK).
//! - A random 32-byte data-encryption-key (DEK) is generated on init and stored
//!   encrypted under the KEK. The DEK never touches disk in plaintext.
//! - Each credential field is sealed with XChaCha20Poly1305 under the DEK with a
//!   fresh random 24-byte nonce.
//! - Plaintext secrets exist only in memory and are wrapped in `Zeroizing`.
//! - AI-facing reads always go through redaction; only an explicit
//!   master-password-gated reveal returns plaintext.

use crate::error::{ConnectorError, ErrorCode, Result};
use crate::types::{AuthMethod, BecomeRootConfig, HostConfig, HostSpec, JumpHop};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rusqlite::{Connection, OptionalExtension};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use zeroize::Zeroizing;

const MANAGEMENT_GRANT_TTL: Duration = Duration::from_secs(30 * 60);

#[derive(Default)]
struct ManagementGrant {
    expires_at: Option<Instant>,
}

impl ManagementGrant {
    fn open(&mut self, now: Instant) {
        self.expires_at = Some(now + MANAGEMENT_GRANT_TTL);
    }

    fn remaining_seconds(&self, now: Instant) -> u64 {
        self.expires_at.and_then(|end| end.checked_duration_since(now))
            .map(|duration| duration.as_secs()).unwrap_or(0)
    }

    fn is_open(&self, now: Instant) -> bool {
        self.expires_at.is_some_and(|end| end > now)
    }

    fn close(&mut self) {
        self.expires_at = None;
    }
}

const DEK_LEN: usize = 32;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;

fn random_bytes(n: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    getrandom::fill(&mut buf).map_err(|e| ConnectorError::internal(format!("rng: {e}")))?;
    Ok(buf)
}

fn argon2() -> Argon2<'static> {
    // OWASP-recommended-ish defaults from the crate (19 MiB, t=2, p=1).
    Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::DEFAULT)
}

/// Derive the 32-byte KEK from the master password and salt.
fn derive_kek(master_password: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut kek = Zeroizing::new([0u8; 32]);
    argon2()
        .hash_password_into(master_password.as_bytes(), salt, kek.as_mut_slice())
        .map_err(|e| ConnectorError::internal(format!("argon2: {e}")))?;
    Ok(kek)
}

fn seal(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce_bytes = random_bytes(NONCE_LEN)?;
    let nonce = XNonce::from_slice(&nonce_bytes);
    let mut ct = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| ConnectorError::internal("seal failed"))?;
    // Store nonce || ciphertext.
    let mut out = nonce_bytes;
    out.append(&mut ct);
    Ok(out)
}

fn open(key: &[u8; 32], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if blob.len() < NONCE_LEN {
        return Err(ConnectorError::internal("ciphertext too short"));
    }
    let (nonce_bytes, ct) = blob.split_at(NONCE_LEN);
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = XNonce::from_slice(nonce_bytes);
    let pt = cipher.decrypt(nonce, ct).map_err(|_| {
        ConnectorError::new(
            ErrorCode::VaultBadPassword,
            "decryption failed (wrong key or corrupted vault)",
        )
    })?;
    Ok(Zeroizing::new(pt))
}

/// Holds the decrypted DEK while unlocked. Dropped (and zeroized) on lock.
struct Unlocked {
    dek: Zeroizing<[u8; 32]>,
}

pub struct Vault {
    conn: Mutex<Connection>,
    unlocked: Mutex<Option<Unlocked>>,
    management_unlocked: Mutex<ManagementGrant>,
    runtime_key_path: std::path::PathBuf,
}

impl Vault {
    /// Open (or create) the vault database at `path`. Does not unlock.
    pub fn open(path: &Path, runtime_key_path: &Path) -> Result<Vault> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS vault_meta (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 salt BLOB NOT NULL,
                 dek_wrapped BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS hosts (
                 id TEXT PRIMARY KEY,
                 alias TEXT NOT NULL,
                 host TEXT NOT NULL,
                 port INTEGER NOT NULL,
                 user TEXT NOT NULL,
                 -- encrypted JSON of the full HostConfig (secrets included)
                 sealed BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS host_keys (
                 host TEXT NOT NULL,
                 port INTEGER NOT NULL,
                 fingerprint TEXT NOT NULL,
                 PRIMARY KEY (host, port)
             );",
        )?;
        let runtime_key_path = runtime_key_path.to_path_buf();
        let initialized: bool = {
            let n: i64 = conn.query_row("SELECT COUNT(*) FROM vault_meta", [], |r| r.get(0))?;
            n > 0
        };
        let unlocked = if initialized {
            std::fs::read(&runtime_key_path).ok().and_then(|bytes| {
                if bytes.len() != DEK_LEN { return None; }
                let mut dek = Zeroizing::new([0u8; DEK_LEN]);
                dek.copy_from_slice(&bytes);
                Some(Unlocked { dek })
            })
        } else { None };
        Ok(Vault {
            conn: Mutex::new(conn),
            management_unlocked: Mutex::new(ManagementGrant::default()),
            runtime_key_path,
            unlocked: Mutex::new(unlocked),
        })
    }

    fn lock_conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn is_initialized(&self) -> Result<bool> {
        let conn = self.lock_conn();
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM vault_meta", [], |r| r.get(0))?;
        Ok(n > 0)
    }

    pub fn is_unlocked(&self) -> bool {
        self.unlocked.lock().map(|g| g.is_some()).unwrap_or(false)
    }

    pub fn is_management_unlocked(&self) -> bool {
        self.management_unlocked.lock().map(|g| g.is_open(Instant::now())).unwrap_or(false)
    }

    /// Remaining lifetime of the human-authorized management grant.
    /// This exposes only a duration, never credential material.
    pub fn management_remaining_seconds(&self) -> u64 {
        self.management_unlocked.lock()
            .map(|grant| grant.remaining_seconds(Instant::now())).unwrap_or(0)
    }

    fn save_runtime_key(&self, dek: &[u8; DEK_LEN]) -> Result<()> {
        if let Some(parent) = self.runtime_key_path.parent() { std::fs::create_dir_all(parent)?; }
        let tmp = self.runtime_key_path.with_extension("tmp");
        std::fs::write(&tmp, dek)?;
        let mut perms = std::fs::metadata(&tmp)?.permissions();
        #[cfg(unix)]
        perms.set_mode(0o600);
        std::fs::set_permissions(&tmp, perms)?;
        std::fs::rename(tmp, &self.runtime_key_path)?;
        Ok(())
    }

    fn require_management(&self) -> Result<()> {
        if self.is_management_unlocked() { Ok(()) } else { Err(ConnectorError::new(ErrorCode::VaultLocked,"请提醒用户在凭证统一代理网关网页打开30分钟临时管理开关")) }
    }

    /// First-run: create the vault with a master password. Generates salt + DEK.
    pub fn init(&self, master_password: &str) -> Result<()> {
        if self.is_initialized()? {
            return Err(ConnectorError::new(
                ErrorCode::VaultAlreadyInit,
                "vault already initialized",
            ));
        }
        let salt = random_bytes(SALT_LEN)?;
        let kek = derive_kek(master_password, &salt)?;
        let dek = random_bytes(DEK_LEN)?;
        let dek_wrapped = seal(&kek, &dek)?;
        {
            let conn = self.lock_conn();
            conn.execute(
                "INSERT INTO vault_meta (id, salt, dek_wrapped) VALUES (1, ?1, ?2)",
                rusqlite::params![salt, dek_wrapped],
            )?;
        }
        // Unlock immediately after init.
        let mut dek_arr = Zeroizing::new([0u8; 32]);
        dek_arr.copy_from_slice(&dek);
        self.save_runtime_key(&dek_arr)?;
        *self.unlocked.lock().unwrap_or_else(|p| p.into_inner()) = Some(Unlocked { dek: dek_arr });
        self.management_unlocked.lock().unwrap_or_else(|p| p.into_inner()).open(Instant::now());
        Ok(())
    }

    /// Unlock with the master password: derive KEK, decrypt DEK, hold in memory.
    pub fn unlock(&self, master_password: &str) -> Result<()> {
        let (salt, dek_wrapped): (Vec<u8>, Vec<u8>) = {
            let conn = self.lock_conn();
            conn.query_row(
                "SELECT salt, dek_wrapped FROM vault_meta WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| {
                ConnectorError::new(ErrorCode::VaultBadPassword, "vault not initialized")
            })?
        };
        let kek = derive_kek(master_password, &salt)?;
        let dek = open(&kek, &dek_wrapped)?; // VaultBadPassword on wrong pw
        if dek.len() != DEK_LEN {
            return Err(ConnectorError::internal("corrupt DEK length"));
        }
        let mut dek_arr = Zeroizing::new([0u8; 32]);
        dek_arr.copy_from_slice(&dek);
        self.save_runtime_key(&dek_arr)?;
        *self.unlocked.lock().unwrap_or_else(|p| p.into_inner()) = Some(Unlocked { dek: dek_arr });
        self.management_unlocked.lock().unwrap_or_else(|p| p.into_inner()).open(Instant::now());
        Ok(())
    }

    /// Forget the in-memory DEK.
    pub fn lock(&self) {
        *self.unlocked.lock().unwrap_or_else(|p| p.into_inner()) = None;
        self.management_unlocked.lock().unwrap_or_else(|p| p.into_inner()).close();
    }

    pub fn lock_management(&self) {
        self.management_unlocked.lock().unwrap_or_else(|p| p.into_inner()).close();
    }

    pub fn open_management_grant(&self) -> Result<()> {
        if !self.is_unlocked() { return Err(ConnectorError::locked()); }
        self.management_unlocked.lock().unwrap_or_else(|p| p.into_inner()).open(Instant::now());
        Ok(())
    }

    fn card_table(&self) -> Result<()> {
        self.lock_conn().execute("CREATE TABLE IF NOT EXISTS gateway_cards (id TEXT PRIMARY KEY, sealed BLOB NOT NULL)", [])?;
        Ok(())
    }

    /// 智能体通道：写入或更新一张服务卡片，需要临时管理开关。凭据留空表示保留原值。
    pub fn put_service_card(&self, card: crate::gateway::ServiceCard) -> Result<()> {
        self.require_management()?;
        self.put_card_impl(card)
    }

    /// 人工网页通道：人已通过统一登录，开关只约束智能体写入，这里不再要求开关。
    pub fn put_service_card_by_human(&self, card: crate::gateway::ServiceCard) -> Result<()> {
        self.put_card_impl(card)
    }

    fn put_card_impl(&self, mut card: crate::gateway::ServiceCard) -> Result<()> {
        card.validate()?;
        self.ensure_unique_card_name(&card)?;
        if card.credentials.is_empty() {
            if let Ok(existing) = self.get_service_card(&card.id) { card.credentials = existing.credentials; }
        }
        self.card_table()?;
        let bytes = serde_json::to_vec(&card).map_err(|_| ConnectorError::internal("card serialization failed"))?;
        let sealed = self.with_dek(|dek| seal(dek, &bytes))?;
        self.lock_conn().execute("INSERT INTO gateway_cards (id,sealed) VALUES (?1,?2) ON CONFLICT(id) DO UPDATE SET sealed=excluded.sealed", rusqlite::params![card.id, sealed])?;
        Ok(())
    }

    /// 卡片名称全库唯一闸（任务书 3.2/3.4）：查重与运行时查卡共用
    /// gateway::normalize_key；放在统一写入层，MCP 注册、网页保存与
    /// import.json 导入全走这里，import 无法绕过。更新自身不算撞名。
    /// 同时对卡名与别卡标识做双向互撞拒注：运行期「名称优先、标识兜底」下，
    /// 若卡 A 名恰好等于卡 B 标识，按该串调用会静默命中 A、B 的标识兜底永不
    /// 可达，必须在写入层从源头消除歧义。
    fn ensure_unique_card_name(&self, card: &crate::gateway::ServiceCard) -> Result<()> {
        let key = crate::gateway::normalize_key(&card.name);
        let ids: Vec<String> = {
            self.card_table()?;
            let conn = self.lock_conn();
            let mut stmt = conn.prepare("SELECT id FROM gateway_cards ORDER BY id")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        for id in ids {
            if id == card.id { continue; }
            if let Ok(other) = self.get_service_card(&id) {
                let other_key = crate::gateway::normalize_key(&other.name);
                if other_key == key {
                    return Err(ConnectorError::new(
                        ErrorCode::BadRequest,
                        format!(
                            "服务商名 '{}' 与已有卡片重名（归一化后相同）：撞车卡片 id={}（已有名称 '{}'），拒绝写入",
                            card.name, id, other.name
                        ),
                    ));
                }
                if id == key {
                    return Err(ConnectorError::new(
                        ErrorCode::BadRequest,
                        format!(
                            "服务商名 '{}' 与已有卡片标识撞车：撞车卡片 id={}（名称 '{}'），拒绝写入",
                            card.name, id, other.name
                        ),
                    ));
                }
                if card.id == other_key {
                    return Err(ConnectorError::new(
                        ErrorCode::BadRequest,
                        format!(
                            "卡片标识 '{}' 与已有卡片名称撞车（归一化后相同）：撞车卡片 id={}（名称 '{}'），拒绝写入",
                            card.id, id, other.name
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn get_service_card(&self, id: &str) -> Result<crate::gateway::ServiceCard> {
        self.card_table()?;
        let sealed: Vec<u8> = self.lock_conn().query_row("SELECT sealed FROM gateway_cards WHERE id=?1", [id], |r| r.get(0))?;
        let bytes = self.with_dek(|dek| open(dek, &sealed))?;
        serde_json::from_slice(&bytes).map_err(|_| ConnectorError::internal("card unreadable"))
    }

    /// 按内部标识查卡（任务书 3.1 标识兜底）：不存在返回 None，其他读库/解密错误照常上抛。
    pub fn find_service_card(&self, id: &str) -> Result<Option<crate::gateway::ServiceCard>> {
        self.card_table()?;
        let sealed: Option<Vec<u8>> = {
            let conn = self.lock_conn();
            conn.query_row("SELECT sealed FROM gateway_cards WHERE id=?1", [id], |r| r.get(0))
                .optional()?
        };
        match sealed {
            None => Ok(None),
            Some(sealed) => {
                let bytes = self.with_dek(|dek| open(dek, &sealed))?;
                serde_json::from_slice(&bytes)
                    .map(Some)
                    .map_err(|_| ConnectorError::internal("card unreadable"))
            }
        }
    }

    /// 按卡名查服务卡（设计 3.3 + 任务书 3.4）：与注册查重共用 gateway::normalize_key
    /// 归一后精确匹配。返回全部同名卡：通常 0 或 1 张；多于 1 张说明存量卡名重复，由调用方报歧义。
    /// 无法解密的存量卡跳过（不因单张损坏卡阻塞按名查找）。
    pub fn get_service_cards_by_name(&self, name: &str) -> Result<Vec<crate::gateway::ServiceCard>> {
        self.card_table()?;
        let ids: Vec<String> = {
            let conn = self.lock_conn();
            let mut stmt = conn.prepare("SELECT id FROM gateway_cards ORDER BY id")?;
            stmt.query_map([], |row| row.get(0))?.collect::<std::result::Result<Vec<_>, _>>()?
        };
        let key = crate::gateway::normalize_key(name);
        let mut matches = Vec::new();
        for id in &ids {
            if let Ok(card) = self.get_service_card(id) {
                if crate::gateway::normalize_key(&card.name) == key {
                    matches.push(card);
                }
            }
        }
        Ok(matches)
    }

    /// 卡片元数据列表。只说明凭据配了哪几个字段，绝不返回值。
    pub fn service_cards(&self) -> Result<Vec<serde_json::Value>> {
        self.card_table()?;
        let ids: Vec<String> = {
            let conn = self.lock_conn();
            let mut stmt = conn.prepare("SELECT id FROM gateway_cards ORDER BY id")?;
            let values = stmt.query_map([], |row| row.get(0))?.collect::<std::result::Result<Vec<_>,_>>()?;
            values
        };
        ids.iter().map(|id| self.get_service_card(id).map(|c| c.metadata())).collect()
    }

    pub fn remove_service_card(&self, id: &str) -> Result<()> {
        self.require_management()?;
        self.remove_card_impl(id)
    }

    /// 人工网页通道：同 put_service_card_by_human，不受开关约束。
    pub fn remove_service_card_by_human(&self, id: &str) -> Result<()> {
        self.remove_card_impl(id)
    }

    fn remove_card_impl(&self, id: &str) -> Result<()> {
        self.card_table()?;
        self.lock_conn().execute("DELETE FROM gateway_cards WHERE id=?1", [id])?;
        Ok(())
    }

    /// Run a closure with the live DEK, or fail if locked.
    fn with_dek<T>(&self, f: impl FnOnce(&[u8; 32]) -> Result<T>) -> Result<T> {
        let guard = self.unlocked.lock().unwrap_or_else(|p| p.into_inner());
        match guard.as_ref() {
            Some(u) => f(&u.dek),
            None => Err(ConnectorError::locked()),
        }
    }

    /// Verify a master password without changing unlock state (for reveal gate).
    pub fn verify_master_password(&self, master_password: &str) -> Result<()> {
        let (salt, dek_wrapped): (Vec<u8>, Vec<u8>) = {
            let conn = self.lock_conn();
            conn.query_row(
                "SELECT salt, dek_wrapped FROM vault_meta WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?
        };
        let kek = derive_kek(master_password, &salt)?;
        open(&kek, &dek_wrapped)?;
        Ok(())
    }

    fn gen_id() -> Result<String> {
        let b = random_bytes(8)?;
        Ok(b.iter().map(|x| format!("{x:02x}")).collect())
    }

    /// Insert a new host, returning its assigned id.
    pub fn add_host(&self, spec: HostSpec) -> Result<String> {
        self.require_management()?;
        crate::gateway::validate_key_label(&spec.alias, 40, "主机标签")?;
        self.ensure_unique_host_label(&spec.alias, None)?;
        let id = Self::gen_id()?;
        let cfg = HostConfig {
            id: id.clone(),
            alias: spec.alias,
            host: spec.host,
            port: spec.port,
            user: spec.user,
            notes: spec.notes,
            auth: spec.auth,
            jump_hosts: spec.jump_hosts,
            env: spec.env,
            become_root: spec.become_root,
        };
        self.persist_host(&cfg)?;
        Ok(id)
    }

    /// Overwrite an existing host wholesale (AI may write new secrets here).
    pub fn update_host(&self, id: &str, spec: HostSpec) -> Result<()> {
        self.require_management()?;
        // Ensure it exists.
        let existing = self.get_host_config(id)?;
        crate::gateway::validate_key_label(&spec.alias, 40, "主机标签")?;
        self.ensure_unique_host_label(&spec.alias, Some(id))?;
        let cfg = HostConfig {
            id: id.to_string(),
            alias: spec.alias,
            host: spec.host,
            port: spec.port,
            user: spec.user,
            notes: spec.notes,
            auth: merge_auth(existing.auth, spec.auth),
            jump_hosts: merge_jump_hosts(existing.jump_hosts, spec.jump_hosts),
            env: spec.env,
            become_root: merge_become_root(existing.become_root, spec.become_root),
        };
        self.persist_host(&cfg)
    }

    /// 主机标签全库唯一闸（任务书 3.3/3.4）：与查询共用 gateway::normalize_key；
    /// 撞车报错写明撞车主机 id。
    fn ensure_unique_host_label(&self, alias: &str, exclude_id: Option<&str>) -> Result<()> {
        let key = crate::gateway::normalize_key(alias);
        for cfg in self.list_host_configs()? {
            if Some(cfg.id.as_str()) == exclude_id {
                continue;
            }
            if crate::gateway::normalize_key(&cfg.alias) == key {
                return Err(ConnectorError::new(
                    ErrorCode::BadRequest,
                    format!(
                        "主机标签 '{}' 与已有主机重名（归一化后相同）：撞车主机 id={}（已有标签 '{}'），拒绝写入",
                        alias, cfg.id, cfg.alias
                    ),
                ));
            }
        }
        Ok(())
    }

    fn persist_host(&self, cfg: &HostConfig) -> Result<()> {
        let json = serde_json::to_vec(cfg)
            .map_err(|e| ConnectorError::internal(format!("serialize host: {e}")))?;
        let sealed = self.with_dek(|dek| seal(dek, &json))?;
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO hosts (id, alias, host, port, user, sealed) VALUES (?1,?2,?3,?4,?5,?6)
             ON CONFLICT(id) DO UPDATE SET alias=?2, host=?3, port=?4, user=?5, sealed=?6",
            rusqlite::params![cfg.id, cfg.alias, cfg.host, cfg.port, cfg.user, sealed],
        )?;
        Ok(())
    }

    pub fn remove_host(&self, id: &str) -> Result<()> {
        self.require_management()?;
        let conn = self.lock_conn();
        let n = conn.execute("DELETE FROM hosts WHERE id = ?1", rusqlite::params![id])?;
        if n == 0 {
            return Err(ConnectorError::host_not_found(id));
        }
        Ok(())
    }

    /// Full host config WITH plaintext secrets. Internal/connection use and the
    /// master-password-gated reveal only — never hand this to AI directly.
    pub fn get_host_config(&self, id: &str) -> Result<HostConfig> {
        let sealed: Vec<u8> = {
            let conn = self.lock_conn();
            conn.query_row(
                "SELECT sealed FROM hosts WHERE id = ?1",
                rusqlite::params![id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| ConnectorError::host_not_found(id))?
        };
        let json = self.with_dek(|dek| open(dek, &sealed))?;
        let cfg: HostConfig = serde_json::from_slice(&json)
            .map_err(|e| ConnectorError::internal(format!("deserialize host: {e}")))?;
        Ok(cfg)
    }

    /// All host configs (plaintext); callers redact before exposing to AI.
    pub fn list_host_configs(&self) -> Result<Vec<HostConfig>> {
        let ids: Vec<String> = {
            let conn = self.lock_conn();
            let mut stmt = conn.prepare("SELECT id FROM hosts ORDER BY alias")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            out.push(self.get_host_config(&id)?);
        }
        Ok(out)
    }

    /// Reveal plaintext credentials, gated on the master password (human only).
    pub fn reveal_credentials(
        &self,
        id: &str,
        master_password: &str,
    ) -> Result<(AuthMethod, Vec<JumpHop>)> {
        self.verify_master_password(master_password)?;
        let cfg = self.get_host_config(id)?;
        Ok((cfg.auth, cfg.jump_hosts))
    }

    // --- Host key TOFU ---

    /// Returns the recorded fingerprint for a host:port, if any.
    pub fn get_host_key(&self, host: &str, port: u16) -> Result<Option<String>> {
        let conn = self.lock_conn();
        let fp: Option<String> = conn
            .query_row(
                "SELECT fingerprint FROM host_keys WHERE host = ?1 AND port = ?2",
                rusqlite::params![host, port],
                |r| r.get(0),
            )
            .optional()?;
        Ok(fp)
    }

    /// Record a fingerprint on first use (TOFU).
    pub fn record_host_key(&self, host: &str, port: u16, fingerprint: &str) -> Result<()> {
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO host_keys (host, port, fingerprint) VALUES (?1,?2,?3)
             ON CONFLICT(host, port) DO NOTHING",
            rusqlite::params![host, port, fingerprint],
        )?;
        Ok(())
    }
}

fn merge_auth(existing: AuthMethod, incoming: AuthMethod) -> AuthMethod {
    match (&existing, &incoming) {
        (AuthMethod::Password { .. }, AuthMethod::Password { password })
            if password == "***" || password.is_empty() =>
        {
            existing
        }
        (
            AuthMethod::PrivateKey { .. },
            AuthMethod::PrivateKey {
                key_pem,
                passphrase,
            },
        ) if key_pem == "***" || key_pem.is_empty() => match (existing, passphrase.as_deref()) {
            (
                AuthMethod::PrivateKey {
                    key_pem,
                    passphrase: old_passphrase,
                },
                Some("***") | None | Some(""),
            ) => AuthMethod::PrivateKey {
                key_pem,
                passphrase: old_passphrase,
            },
            (AuthMethod::PrivateKey { key_pem, .. }, Some(new_passphrase)) => {
                AuthMethod::PrivateKey {
                    key_pem,
                    passphrase: Some(new_passphrase.to_string()),
                }
            }
            (other, _) => other,
        },
        (AuthMethod::KeyboardInteractive { .. }, AuthMethod::KeyboardInteractive { answers })
            if answers.is_empty() || answers.iter().all(|a| a == "***") =>
        {
            existing
        }
        _ => incoming,
    }
}

fn merge_jump_hosts(existing: Vec<JumpHop>, incoming: Vec<JumpHop>) -> Vec<JumpHop> {
    incoming
        .into_iter()
        .enumerate()
        .map(|(idx, mut hop)| {
            if let Some(old) = existing.get(idx) {
                hop.auth = merge_auth(old.auth.clone(), hop.auth);
            }
            hop
        })
        .collect()
}

fn merge_become_root(
    existing: Option<BecomeRootConfig>,
    incoming: Option<BecomeRootConfig>,
) -> Option<BecomeRootConfig> {
    match (existing, incoming) {
        (Some(old), Some(mut new)) if new.password == "***" || new.password.is_empty() => {
            new.password = old.password;
            Some(new)
        }
        (_, new) => new,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{AuthMethod, BecomeRootConfig};

    fn temp_vault() -> Vault {
        let dir =
            std::env::temp_dir().join(format!("vault-test-{}", super::Vault::gen_id().unwrap()));
        std::fs::create_dir_all(&dir).unwrap();
        Vault::open(&dir.join("vault.db"), &dir.join("runtime-key")).unwrap()
    }

    fn test_card(id: &str, name: &str) -> crate::gateway::ServiceCard {
        crate::gateway::ServiceCard {
            id: id.to_string(),
            name: name.to_string(),
            summary: String::new(),
            addresses: vec!["example.invalid".to_string()],
            credentials: Default::default(),
            auth: "none".to_string(),
            header_name: String::new(),
            endpoints: vec![],
            notes: String::new(),
            timeout: None,
        }
    }

    #[test]
    fn card_name_gate_rejects_normalized_duplicate_and_overlong_on_put_card() {
        let v = temp_vault();
        v.init("pw").unwrap();
        v.put_service_card(test_card("dup-a", "豆包搜索（国内版）")).unwrap();
        // 导入通道（daemon/mod.rs 的 CREDENTIAL_VAULT_IMPORT_FILE）也走同一 put_card_impl，
        // 全半角变体归一后同名必须拒绝，并写明撞车卡片 id。
        let e = v.put_service_card(test_card("dup-b", "豆包搜索(国内版)")).unwrap_err();
        assert_eq!(e.code, ErrorCode::BadRequest);
        assert!(e.message.contains("dup-a"), "must name colliding card id: {}", e.message);
        // 更新自身不算撞名
        v.put_service_card(test_card("dup-a", "豆包搜索（国内版）")).unwrap();
        // 超长名导入同样注册即拒
        let long = "这".repeat(21);
        let e = v.put_service_card(test_card("import-long", &long)).unwrap_err();
        assert_eq!(e.code, ErrorCode::BadRequest);
        assert!(e.message.contains("40") && e.message.contains("42"), "{}", e.message);
    }

    #[test]
    fn card_name_and_other_card_id_cross_collision_rejected_both_directions() {
        // 重要②：写入层双向拒注——新卡名归一后不得等于既有卡标识；新卡标识
        // 不得等于既有卡名的归一值（否则运行期「名称优先」静默吞掉标识兜底）。
        // 构造约束：卡号只允许 ASCII 字母/数字/-/_，故既有卡名取纯 ASCII 且形如
        // 合法卡号（CrossName），方向二才能过 validate() 走到互撞闸。
        let v = temp_vault();
        v.init("pw").unwrap();
        v.put_service_card(test_card("card-a", "CrossName")).unwrap();
        // 方向一：新卡名归一后 = 既有卡标识 → 拒注并写明撞车卡
        let e = v.put_service_card(test_card("cross-by-name", "card-a")).unwrap_err();
        assert_eq!(e.code, ErrorCode::BadRequest);
        assert!(e.message.contains("标识撞车") && e.message.contains("card-a"), "{}", e.message);
        // 方向二：新卡标识 = 既有卡名的归一值 → 拒注并写明撞车卡
        let e = v
            .put_service_card(test_card("CrossName", "另一张卡"))
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::BadRequest);
        assert!(e.message.contains("名称撞车") && e.message.contains("card-a"), "{}", e.message);
        // 自身更新（同名同 id）不受影响
        v.put_service_card(test_card("card-a", "CrossName")).unwrap();
    }

    #[test]
    fn host_label_gate_rejects_normalized_duplicate_and_bad_chars() {
        let v = temp_vault();
        v.init("pw").unwrap();
        let spec = |alias: &str| HostSpec {
            alias: alias.to_string(),
            host: "192.0.2.10".into(),
            port: 22,
            user: "root".into(),
            notes: String::new(),
            auth: AuthMethod::Password { password: "pw".into() },
            jump_hosts: vec![],
            env: Default::default(),
            become_root: None,
        };
        let id = v.add_host(spec("生产 主机（全角）")).unwrap();
        assert_eq!(v.get_host_config(&id).unwrap().alias, "生产 主机（全角）");
        let e = v.add_host(spec("生产 主机(全角)")).unwrap_err();
        assert_eq!(e.code, ErrorCode::BadRequest);
        assert!(e.message.contains(&id), "must name colliding host id: {}", e.message);
        for bad in ["", " 前导", "bad/标签", "bad|标签", "bad\u{0}标签"] {
            assert!(v.add_host(spec(bad)).is_err(), "bad host label accepted: {bad:?}");
        }
        // 更新自身（标签不变）允许；改成撞名标签拒绝
        v.update_host(&id, spec("生产 主机（全角）")).unwrap();
        let id2 = v.add_host(spec("另一台主机")).unwrap();
        let e = v.update_host(&id2, spec("生产 主机(全角)")).unwrap_err();
        assert_eq!(e.code, ErrorCode::BadRequest);
    }

    #[test]
    fn init_unlock_roundtrip() {
        let v = temp_vault();
        assert!(!v.is_initialized().unwrap());
        v.init("hunter2").unwrap();
        assert!(v.is_initialized().unwrap());
        assert!(v.is_unlocked());
        v.lock();
        assert!(!v.is_unlocked());
        v.unlock("hunter2").unwrap();
        assert!(v.is_unlocked());
    }

    #[test]
    fn wrong_password_rejected() {
        let v = temp_vault();
        v.init("correct").unwrap();
        v.lock();
        let err = v.unlock("wrong").unwrap_err();
        assert_eq!(err.code, ErrorCode::VaultBadPassword);
        assert!(!v.is_unlocked());
    }

    #[test]
    fn host_crud_and_secret_seal() {
        let v = temp_vault();
        v.init("pw").unwrap();
        let spec = HostSpec {
            alias: "box1".into(),
            host: "1.2.3.4".into(),
            port: 22,
            user: "root".into(),
            notes: String::new(),
            auth: AuthMethod::Password {
                password: "s3cr3t".into(),
            },
            jump_hosts: vec![],
            env: Default::default(),
            become_root: None,
        };
        let id = v.add_host(spec).unwrap();
        let cfg = v.get_host_config(&id).unwrap();
        match &cfg.auth {
            AuthMethod::Password { password } => assert_eq!(password, "s3cr3t"),
            _ => panic!("wrong auth"),
        }
        // redaction hides the secret
        let red = cfg.redacted();
        match red.auth {
            AuthMethod::Password { password } => assert_eq!(password, "***"),
            _ => panic!(),
        }
        // reveal requires correct master password
        assert!(v.reveal_credentials(&id, "nope").is_err());
        let (auth, _) = v.reveal_credentials(&id, "pw").unwrap();
        matches!(auth, AuthMethod::Password { .. });

        v.remove_host(&id).unwrap();
        assert_eq!(
            v.get_host_config(&id).unwrap_err().code,
            ErrorCode::HostNotFound
        );
    }

    #[test]
    fn update_host_keeps_redacted_secrets_and_become_root_password() {
        let v = temp_vault();
        v.init("pw").unwrap();
        let id = v
            .add_host(HostSpec {
                alias: "box1".into(),
                host: "1.2.3.4".into(),
                port: 22,
                user: "ubuntu".into(),
                notes: String::new(),
                auth: AuthMethod::Password {
                    password: "ssh-secret".into(),
                },
                jump_hosts: vec![],
                env: Default::default(),
                become_root: Some(BecomeRootConfig {
                    enabled: true,
                    command: "su -".into(),
                    password: "root-secret".into(),
                    prompt_timeout_ms: 5000,
                }),
            })
            .unwrap();

        v.update_host(
            &id,
            HostSpec {
                alias: "renamed".into(),
                host: "1.2.3.4".into(),
                port: 22,
                user: "ubuntu".into(),
                notes: String::new(),
                auth: AuthMethod::Password {
                    password: "***".into(),
                },
                jump_hosts: vec![],
                env: Default::default(),
                become_root: Some(BecomeRootConfig {
                    enabled: true,
                    command: "su -".into(),
                    password: "***".into(),
                    prompt_timeout_ms: 9000,
                }),
            },
        )
        .unwrap();

        let cfg = v.get_host_config(&id).unwrap();
        match cfg.auth {
            AuthMethod::Password { password } => assert_eq!(password, "ssh-secret"),
            _ => panic!("wrong auth"),
        }
        let become_root = cfg.become_root.unwrap();
        assert_eq!(become_root.password, "root-secret");
        assert_eq!(become_root.prompt_timeout_ms, 9000);
    }

    #[test]
    fn locked_vault_refuses_host_ops() {
        let v = temp_vault();
        v.init("pw").unwrap();
        v.lock();
        let spec = HostSpec {
            alias: "x".into(),
            host: "h".into(),
            port: 22,
            user: "u".into(),
            notes: String::new(),
            auth: AuthMethod::Password {
                password: "p".into(),
            },
            jump_hosts: vec![],
            env: Default::default(),
            become_root: None,
        };
        assert_eq!(v.add_host(spec).unwrap_err().code, ErrorCode::VaultLocked);
    }

    #[test]
    fn host_key_tofu() {
        let v = temp_vault();
        v.init("pw").unwrap();
        assert!(v.get_host_key("h", 22).unwrap().is_none());
        v.record_host_key("h", 22, "SHA256:abc").unwrap();
        assert_eq!(v.get_host_key("h", 22).unwrap().unwrap(), "SHA256:abc");
        // second record is ignored (TOFU keeps first)
        v.record_host_key("h", 22, "SHA256:different").unwrap();
        assert_eq!(v.get_host_key("h", 22).unwrap().unwrap(), "SHA256:abc");
    }
}

#[cfg(test)]
mod management_grant_tests {
    use super::*;

    #[test]
    fn management_grant_defaults_closed_and_expires_after_30_minutes() {
        let start = Instant::now();
        let mut grant = ManagementGrant::default();
        assert!(!grant.is_open(start));
        grant.open(start);
        assert_eq!(grant.remaining_seconds(start), 1800);
        assert!(grant.is_open(start + Duration::from_secs(1799)));
        assert!(!grant.is_open(start + Duration::from_secs(1800)));
        assert_eq!(grant.remaining_seconds(start + Duration::from_secs(1801)), 0);
    }

    #[test]
    fn management_grant_manual_close_and_restart_do_not_keep_authority() {
        let start = Instant::now();
        let mut grant = ManagementGrant::default();
        grant.open(start);
        grant.close();
        assert!(!grant.is_open(start));
        assert!(!ManagementGrant::default().is_open(start));
    }
}
