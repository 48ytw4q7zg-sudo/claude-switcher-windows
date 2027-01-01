//! store（账号快照库）数据结构与读写。
//!
//! C2 加密设计：
//! - 只加密敏感字段 keychain_password（OAuth blob）；其余明文便于调试。
//! - 主密钥 32B：macOS 存独立 Keychain 项；Windows 存 Credential Manager（keyring）。
//! - 密文表示 "enc:v1:" + base64(nonce(12B) || ciphertext)；nonce 每次重新随机。
//! - 旧明文向后兼容：不以 ENC_PREFIX 开头视为明文，下次落盘自动加密。

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

use crate::credentials;
use crate::jsonio::write_json_pretty;
use crate::paths;

pub const ENC_PREFIX: &str = "enc:v1:";
pub const DEFAULT_CLASH_GROUP: &str = "Auto-Claude";

/// 遥测去关联 env keys。
pub const ENV_DISABLE_TELEMETRY: &str = "DISABLE_TELEMETRY";
pub const ENV_DISABLE_NONESSENTIAL_TRAFFIC: &str = "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC";
/// 会覆盖 OAuth 的认证环境变量（提示用户清理）。
pub const AUTH_ENV_KEYS: &[&str] = &[
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "CLAUDE_CODE_OAUTH_TOKEN",
    "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR",
    "CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR",
];
pub const PROFILE_ENV_KEYS: &[&str] = &["TZ", "LANG", "LC_ALL"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredProfile {
    pub id: String,
    pub name: String,
    pub notes: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub last_switched_at: Option<DateTime<Utc>>,
    pub claude_json: Value,
    pub settings_json: Option<Value>,
    /// 认证类 settings 字段（apiKeyHelper 和 AUTH_ENV_KEYS）单独 AES-GCM 加密保存。
    /// 这样既不把密钥以明文留在 store，也不会在保存快照时把原配置删掉。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_auth_settings: Option<String>,
    pub keychain_password: Option<String>,
    pub meta: ProfileMeta,
    /// P2-1：该账号最近一次 5 小时用量百分比（缓存，用于「余量最多」推荐）。
    /// 账号为当前活跃账号时由 usage 周期性回写；可能过时，仅作推荐依据。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_percent: Option<f64>,
    #[serde(default)]
    pub clash: Option<ProfileClashBinding>,
    #[serde(default)]
    pub runtime: Option<ProfileRuntimeBinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileClashBinding {
    pub enabled: bool,
    pub group: String,
    pub node: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProfileRuntimeBinding {
    pub timezone: Option<String>,
    pub locale: Option<String>,
    pub chrome_profile: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProfileMeta {
    pub email: Option<String>,
    pub account_uuid: Option<String>,
    pub organization_uuid: Option<String>,
    pub organization_name: Option<String>,
    pub user_id_hash: Option<String>,
    pub has_oauth_account: bool,
    pub has_keychain_credentials: bool,
    pub has_trusted_device_token: bool,
    pub subscription_type: Option<String>,
    pub rate_limit_tier: Option<String>,
}

/// F-5：第三方供应商账号（Anthropic 兼容端点）。
///
/// 与 OAuth 账号（[`StoredProfile`]）并列：通过 `ANTHROPIC_BASE_URL` +
/// `ANTHROPIC_AUTH_TOKEN` 指向自定义端点。auth token 用 store 主密钥加密落盘，
/// 明文不进 store；`managed_env_keys` 记录本功能写入 settings.json 的全部 env 键，
/// 切走时按此清理，避免残留。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderProfile {
    pub id: String,
    pub name: String,
    /// 供应商基础 URL（写入 ANTHROPIC_BASE_URL）。
    pub base_url: String,
    /// 加密后的 auth token（AES-GCM），明文不落盘。
    pub encrypted_auth_token: String,
    /// 模型相关 env（如 ANTHROPIC_MODEL / ANTHROPIC_SMALL_FAST_MODEL），不含密钥。
    #[serde(default)]
    pub model_env: BTreeMap<String, String>,
    /// 本功能管理的 env 键（基础认证键 + 模型键），切走时按此删除。
    #[serde(default)]
    pub managed_env_keys: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Claude Desktop 桌面版（`%APPDATA%\Claude`）的账号快照元数据。
///
/// 与 `StoredProfile`（Claude Code CLI）并列存在：CLI 接管 `~/.claude` 下的
/// OAuth/会话状态，Desktop 快照则是对整个 `%APPDATA%\Claude` 目录的递归拷贝。
/// 磁盘上的真实快照在 `app_data_dir()/desktop-accounts/<id>`，这里只登记索引。
///
/// 全部可选/新字段都带 `#[serde(default)]`：旧 store JSON 没有 `desktop_profiles`
/// 字段时仍能正常反序列化（向后兼容）。
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DesktopProfile {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub notes: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(default)]
    pub last_switched_at: Option<DateTime<Utc>>,
    /// 相对 `app_data_dir()` 的快照目录路径，如 `desktop-accounts/<id>`。
    pub snapshot_rel: String,
    #[serde(default)]
    pub size_bytes: u64,
    #[serde(default)]
    pub meta: Option<Value>,
}

/// 遥测去关联模式（三态，前后端契约里序列化成 camelCase 字符串）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TelemetryMode {
    Default,
    DisableTelemetry,
    EssentialOnly,
}

impl TelemetryMode {
    pub fn env_key(self) -> Option<&'static str> {
        match self {
            TelemetryMode::Default => None,
            TelemetryMode::DisableTelemetry => Some(ENV_DISABLE_TELEMETRY),
            TelemetryMode::EssentialOnly => Some(ENV_DISABLE_NONESSENTIAL_TRAFFIC),
        }
    }
}

/// 老 store 缺字段 / 全新安装时默认 DisableTelemetry（默认开启去关联）。
fn default_telemetry_mode() -> TelemetryMode {
    TelemetryMode::DisableTelemetry
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Store {
    pub profiles: Vec<StoredProfile>,
    pub current_profile_id: Option<String>,
    #[serde(default)]
    pub pending_new_account: Option<PendingNewAccount>,
    #[serde(default = "default_telemetry_mode")]
    pub telemetry_mode: TelemetryMode,
    /// Claude Desktop 桌面版账号快照列表（旧 store 无此字段时反序列化为空）。
    #[serde(default)]
    pub desktop_profiles: Vec<DesktopProfile>,
    /// 当前已载入 Claude Desktop 活目录的账号 id。
    ///
    /// 切换前必须把活目录回存到这个账号的快照（上游 `Save-Account $cur` 语义），
    /// 否则每次切换都把活账号静默回退到上次 capture 的状态。
    #[serde(default)]
    pub current_desktop_profile_id: Option<String>,
    /// F-5：第三方供应商账号列表（旧 store 无此字段时反序列化为空）。
    #[serde(default)]
    pub provider_profiles: Vec<ProviderProfile>,
    /// F-5：当前生效的供应商账号 id；为 None 表示当前走 OAuth 账号。
    #[serde(default)]
    pub current_provider_id: Option<String>,
    /// Desktop 切换已提交事务 ID；必须与切换目标在同一次原子保存中写入。
    #[serde(default)]
    pub last_desktop_transaction_id: Option<String>,
}

impl Default for Store {
    fn default() -> Self {
        Store {
            profiles: Vec::new(),
            current_profile_id: None,
            pending_new_account: None,
            telemetry_mode: default_telemetry_mode(),
            desktop_profiles: Vec::new(),
            current_desktop_profile_id: None,
            provider_profiles: Vec::new(),
            current_provider_id: None,
            last_desktop_transaction_id: None,
        }
    }
}

/// 导入专用：返回清空了「运行时状态」与「不可迁移元数据」的副本（纯函数）。
///
/// 导入的是账号材料，不是原机器的当前状态：
/// - `current_profile_id` / `current_desktop_profile_id` 是原机器正在使用的账号，
///   带过来会让界面显示「某账号在用」而实际登录的并不是它；
/// - `desktop_profiles` 是快照目录的元数据，而快照目录本身不在导出文件里，
///   带过来全是「快照目录缺失」的坏条目。
///
/// 导入实现与测试都必须走这个函数，避免两处各写一份清空逻辑、改一处漏一处。
pub fn sanitize_imported_store(mut store: Store) -> Store {
    store.current_profile_id = None;
    store.current_desktop_profile_id = None;
    store.desktop_profiles.clear();
    store
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingNewAccount {
    pub id: String,
    pub name: String,
    pub notes: Option<String>,
    pub group: String,
    pub node: String,
    pub runtime: ProfileRuntimeBinding,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProfileSummary {
    pub id: String,
    pub name: String,
    pub notes: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub last_switched_at: Option<DateTime<Utc>>,
    pub meta: ProfileMeta,
    pub clash: Option<ProfileClashBinding>,
    pub runtime: Option<ProfileRuntimeBinding>,
    /// F-3：访问令牌状态（纯本地按 expiresAt 计算）；无 keychain blob 时为 None。
    pub token_status: Option<crate::token_status::TokenStatus>,
    pub is_current: bool,
}

/// 新账号的默认运行时绑定（时区 / 语言 / Chrome Profile）。
///
/// 只保留**明确无误**的地区关键词映射，其余一律留空让用户自己填：
/// - 早前版本用 `contains("us")` / `contains("38")` 做子串判断，
///   `russia`、`austria`、`Japan38` 都会被误判成美国区；
/// - `Profile 4` / `Profile 35` 是上游作者自己机器上的 Chrome Profile 编号，
///   对其它用户毫无意义，照抄只会把账号绑到错误的浏览器 profile。
///
/// 时区/语言只是 Claude Code 的运行时提示，猜错的代价高于留空。
pub fn default_runtime_for_profile(name: &str, node: Option<&str>) -> ProfileRuntimeBinding {
    let haystack = format!(
        "{} {}",
        name.to_lowercase(),
        node.unwrap_or("").to_lowercase()
    );
    // 尼日利亚/南非区：明确的非洲节点关键词。
    if haystack.contains("nigeria") || haystack.contains("尼日") || haystack.contains("南非") {
        return ProfileRuntimeBinding {
            timezone: Some("Africa/Lagos".to_string()),
            locale: Some("en_US.UTF-8".to_string()),
            chrome_profile: None,
        };
    }
    // 美国区：只认明确写法，不做 `us` / 数字子串猜测。
    if haystack.contains("united states")
        || haystack.contains("usa")
        || haystack.contains("美国")
        || haystack.contains("洛杉")
        || haystack.contains("los angeles")
    {
        return ProfileRuntimeBinding {
            timezone: Some("America/Los_Angeles".to_string()),
            locale: Some("en_US.UTF-8".to_string()),
            chrome_profile: None,
        };
    }
    ProfileRuntimeBinding::default()
}

// ───────────────────────── store 加密主密钥 ─────────────────────────

/// store 主密钥存取后端（read / write 两个动作）。
///
/// 抽成 trait 的原因：
/// - 生产环境走 Windows Credential Manager（keyring）；
/// - 测试环境用内存实现，**绝不读写真实凭据库**，避免测试中断时残留测试密钥、
///   或把真实主密钥覆盖掉。
pub trait KeyBackend {
    /// 读取主密钥的 base64 表示；不存在返回 Ok(None)。
    fn read_key(&self) -> Result<Option<String>, String>;
    /// 写入主密钥的 base64 表示。
    fn write_key(&self, value: &str) -> Result<(), String>;
}

type BoxedKeyBackend = Box<dyn KeyBackend + Send + Sync>;

/// 生产后端：Windows Credential Manager（keyring）。
struct CredentialManagerKeyBackend;

impl KeyBackend for CredentialManagerKeyBackend {
    fn read_key(&self) -> Result<Option<String>, String> {
        let username = credentials::current_username()?;
        let entry = keyring::Entry::new(credentials::STORE_KEY_KEYCHAIN_SERVICE, &username)
            .map_err(|e| format!("读取 store 加密密钥失败: {e}"))?;
        match entry.get_password() {
            Ok(b64) => Ok(Some(b64)),
            Err(keyring::Error::NoEntry) => Ok(None),
            // 关键：Windows Credential Manager 在「条目存在但读不出」（DPAPI 解密失败、
            // 凭据库损坏、条目被其它安全策略挡住）时返回的是 PlatformFailure 而非 NoEntry。
            // 若这里把它当「不存在」返回 Ok(None)，调用方 load_or_create_store_key 就会
            // 铸一把新密钥并覆盖旧条目——所有已加密快照永久无法解密。
            // 因此除 NoEntry 之外的一切错误都必须是致命 Err，绝不静默降级。
            Err(e) => Err(format!(
                "读取 store 加密密钥失败（条目存在但无法读取，请勿覆盖保存 store）: {e}"
            )),
        }
    }

    fn write_key(&self, value: &str) -> Result<(), String> {
        let username = credentials::current_username()?;
        let entry = keyring::Entry::new(credentials::STORE_KEY_KEYCHAIN_SERVICE, &username)
            .map_err(|e| format!("定位 store 加密密钥条目失败: {e}"))?;
        entry
            .set_password(value)
            .map_err(|e| format!("写入 store 加密密钥失败: {e}"))
    }
}

/// 生产后端的进程级单例（零大小，可在 const 上下文构造）。
static PRODUCTION_KEY_BACKEND: CredentialManagerKeyBackend = CredentialManagerKeyBackend;

/// 测试可替换的后端：`None` 表示用生产后端，`Some(...)` 为测试注入的后端。
/// 用 `RwLock<Option<...>>` 而非 `OnceLock<Box<...>>`，是因为测试需要在
/// 结束后还原回生产后端（`Box::new` 又不能在 static const 上下文里分配）。
static ACTIVE_KEY_BACKEND: std::sync::RwLock<Option<BoxedKeyBackend>> =
    std::sync::RwLock::new(None);

/// 串行化密钥相关测试：替换全局后端期间不允许其它测试并行走密钥路径。
#[cfg(test)]
static KEY_BACKEND_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// 在当前生效的后端上执行一段读取逻辑。
fn with_active_key_backend<T>(f: impl FnOnce(&dyn KeyBackend) -> T) -> T {
    let guard = ACTIVE_KEY_BACKEND
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    match guard.as_ref() {
        Some(backend) => f(backend.as_ref()),
        None => f(&PRODUCTION_KEY_BACKEND),
    }
}

/// 测试用的后端替换守卫：创建即注入内存后端，Drop 时还原生产后端。
#[cfg(test)]
pub struct TestKeyBackendGuard {
    // 持有串行锁直到守卫离开作用域。
    _serial: std::sync::MutexGuard<'static, ()>,
}

#[cfg(test)]
impl TestKeyBackendGuard {
    /// 注入一个全新的空内存后端（其它模块测试也可调用）。
    pub fn install_in_memory() -> Self {
        let serial = KEY_BACKEND_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut active = ACTIVE_KEY_BACKEND
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *active = Some(Box::new(InMemoryKeyBackend::new()));
        TestKeyBackendGuard { _serial: serial }
    }
}

#[cfg(test)]
impl Drop for TestKeyBackendGuard {
    fn drop(&mut self) {
        let mut active = ACTIVE_KEY_BACKEND
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *active = None;
    }
}

/// 内存后端（测试用）：密钥只存在进程内存里，不碰真实凭据库。
#[cfg(test)]
pub struct InMemoryKeyBackend {
    inner: std::sync::Mutex<Option<String>>,
}

#[cfg(test)]
impl InMemoryKeyBackend {
    fn new() -> Self {
        InMemoryKeyBackend {
            inner: std::sync::Mutex::new(None),
        }
    }
}

#[cfg(test)]
impl KeyBackend for InMemoryKeyBackend {
    fn read_key(&self) -> Result<Option<String>, String> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Ok(guard.clone())
    }

    fn write_key(&self, value: &str) -> Result<(), String> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = Some(value.to_string());
        Ok(())
    }
}

/// 读取 store 加密主密钥：不存在返回 Ok(None)。
/// **解密路径只用这个**——绝不在缺密钥时生成新密钥（否则会铸新钥解旧密，
/// 污染恢复路径导致已加密数据不可逆丢失）。
fn read_store_key() -> Result<Option<[u8; 32]>, String> {
    with_active_key_backend(|backend| {
        let Some(b64) = backend.read_key()? else {
            return Ok(None);
        };
        let bytes = BASE64
            .decode(b64.trim().as_bytes())
            .map_err(|e| format!("store 加密密钥 base64 解码失败: {e}"))?;
        let key: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| "store 加密密钥长度异常（应为 32 字节）".to_string())?;
        Ok(Some(key))
    })
}

/// 进程内的密钥创建锁。
/// 首次运行时托盘刷新线程与命令线程可能同时发现「没有密钥」并各生成一把，
/// 后写入的覆盖先写入的——先加密的数据从此解不开。用 Mutex 串行化，
/// 持锁后再读一次，第二个线程就会拿到第一个线程写好的密钥。
static STORE_KEY_CREATE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// store 加密主密钥的状态（三态）。
///
/// 区分 `Missing` 与 `Unavailable` 很重要：前者是「凭据库里确实没有这个条目」，
/// 后者是「条目可能存在但读不出」（DPAPI 失败、凭据库损坏、被安全策略挡住）。
/// 把 Unavailable 当 Missing 处理会导致铸新钥覆盖旧数据。
pub enum StoreKeyStatus {
    /// 密钥在位。
    Present,
    /// 确实没有密钥（全新安装 / 尚未保存过任何账号）。
    Missing,
    /// 读不出密钥（原因见 [`CredentialManagerKeyBackend::read_key`] 的注释）。
    Unavailable(String),
}

/// 本机 store 加密主密钥的状态（**只读，绝不铸造**）。
pub fn store_key_status() -> StoreKeyStatus {
    match read_store_key() {
        Ok(Some(_)) => StoreKeyStatus::Present,
        Ok(None) => StoreKeyStatus::Missing,
        Err(e) => StoreKeyStatus::Unavailable(e),
    }
}

/// 磁盘上的 store 文件是否含 `enc:v1:` 密文。
///
/// 用于判断「导入时能不能安全地铸造新密钥」：若本机已有密文快照却没有密钥，
/// 铸新钥会让那些旧快照永久解不开——这种场景必须拒绝导入。反之（没有 store，
/// 或 store 里全是明文）铸造新密钥是无害的。
pub fn existing_store_has_ciphertext() -> bool {
    let Ok(path) = paths::store_path() else {
        return false;
    };
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return false;
    };
    // 直接搜前缀：不必解析结构，密文只可能出现在凭文字段的值里。
    raw.contains(ENC_PREFIX)
}

/// **加密路径专用**：读现有密钥，缺失才生成 32B 新密钥写入凭据存储。
fn load_or_create_store_key() -> Result<[u8; 32], String> {
    // 快路径：不加锁读一次，命中就直接返回（绝大多数调用走这里）。
    if let Some(key) = read_store_key()? {
        return Ok(key);
    }

    // 慢路径：持锁后再读一次，避免并发铸钥互相覆盖。
    let _guard = STORE_KEY_CREATE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(key) = read_store_key()? {
        return Ok(key);
    }

    let mut key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    let b64 = BASE64.encode(key);

    with_active_key_backend(|backend| backend.write_key(&b64))?;
    Ok(key)
}

/// 把明文加密成 "enc:v1:" + base64(nonce(12B) || ciphertext)。
pub fn encrypt_secret(plaintext: &str) -> Result<String, String> {
    let key_bytes = load_or_create_store_key()?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key_bytes));
    let mut nonce_bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_bytes())
        .map_err(|e| format!("加密 token 失败: {e}"))?;
    let mut blob = Vec::with_capacity(12 + ciphertext.len());
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&ciphertext);
    Ok(format!("{ENC_PREFIX}{}", BASE64.encode(blob)))
}

/// 解密 "enc:v1:..."；不以 ENC_PREFIX 开头视为旧明文原样返回（向后兼容）。
pub fn decrypt_secret(value: &str) -> Result<String, String> {
    let Some(b64) = value.strip_prefix(ENC_PREFIX) else {
        return Ok(value.to_string());
    };
    let blob = BASE64
        .decode(b64.as_bytes())
        .map_err(|e| format!("解密 token 失败（base64 解码）: {e}"))?;
    if blob.len() < 12 {
        return Err("解密 token 失败：密文长度不足（缺少 nonce）".to_string());
    }
    let (nonce_bytes, ciphertext) = blob.split_at(12);
    let nonce = Nonce::from_slice(nonce_bytes);
    let key_bytes = read_store_key()?.ok_or_else(|| {
        "解密 token 失败：找不到 store 加密主密钥（claude-switcher-store-key）。\
         可能密钥被删除 / 换机 / 系统用户名变化，已加密数据无法解开。\
         请勿在此状态下覆盖保存 store，先恢复该凭据项。"
            .to_string()
    })?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key_bytes));
    let plaintext = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|e| format!("解密 token 失败（认证/解密错误，密钥不匹配或数据被篡改）: {e}"))?;
    String::from_utf8(plaintext).map_err(|e| format!("解密 token 失败（非 UTF-8 明文）: {e}"))
}

/// 把可能为明文的 keychain_password 落盘前加密；已是密文则透传避免二次加密。
pub fn encrypt_keychain_field(value: &str) -> Result<String, String> {
    if value.starts_with(ENC_PREFIX) {
        return Ok(value.to_string());
    }
    encrypt_secret(value)
}

// ───────────────────────── store 读写 ─────────────────────────

/// 仅将明确的 NotFound 视为首次运行。权限/IO 错误、目录和符号链接都必须失败，
/// 否则后续普通写入可能把一个不可读的现有账号库覆盖成空库。
fn store_file_exists_and_is_regular(path: &std::path::Path) -> Result<bool, String> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(format!(
                    "账号库路径「{}」是符号链接，已拒绝读取或覆盖",
                    path.display()
                ));
            }
            if !metadata.is_file() {
                return Err(format!(
                    "账号库路径「{}」不是普通文件，已拒绝读取或覆盖",
                    path.display()
                ));
            }
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!(
            "无法检查账号库路径「{}」：{}",
            path.display(),
            crate::fsx::humanize_io_error(&error)
        )),
    }
}

fn read_store_file(path: &std::path::Path) -> Result<Option<String>, String> {
    if !store_file_exists_and_is_regular(path)? {
        return Ok(None);
    }
    std::fs::read_to_string(path).map(Some).map_err(|error| {
        format!(
            "无法读取账号库「{}」：{}",
            path.display(),
            crate::fsx::humanize_io_error(&error)
        )
    })
}

pub fn load_store() -> Result<Store, String> {
    paths::ensure_app_dirs()?;
    let path = paths::store_path()?;
    let Some(raw) = read_store_file(&path)? else {
        return Ok(Store::default());
    };
    let mut store: Store =
        serde_json::from_str(&raw).map_err(|e| format!("store.private.json 解析失败: {e}"))?;

    for profile in &mut store.profiles {
        if let Some(enc) = profile.keychain_password.take() {
            let plain = decrypt_secret(&enc)
                .map_err(|e| format!("解密账号「{}」的凭据失败: {e}", profile.name))?;
            profile.keychain_password = Some(plain);
        }
        if let Some(enc) = profile.encrypted_auth_settings.take() {
            let auth: Value = serde_json::from_str(
                &decrypt_secret(&enc)
                    .map_err(|e| format!("解密账号「{}」的认证配置失败: {e}", profile.name))?,
            )
            .map_err(|e| format!("认证配置 JSON 解析失败: {e}"))?;
            restore_auth_settings(&mut profile.settings_json, Some(auth));
        }
        if profile.runtime.is_none() {
            profile.runtime = Some(default_runtime_for_profile(
                &profile.name,
                profile.clash.as_ref().map(|binding| binding.node.as_str()),
            ));
        }
    }
    Ok(store)
}

/// 将 settings_json 拆成「可明文保存的其余配置」与「需要加密的认证字段」。
/// 认证字段完整保留为 JSON 后交给 encrypt_secret，加载时再原样合并回去。
pub fn split_auth_settings(settings: Option<Value>) -> (Option<Value>, Option<Value>) {
    let Some(Value::Object(mut obj)) = settings else {
        return (None, None);
    };
    let mut auth = serde_json::Map::new();
    if let Some(value) = obj.remove("apiKeyHelper") {
        auth.insert("apiKeyHelper".to_string(), value);
    }
    if let Some(env) = obj.get_mut("env").and_then(|v| v.as_object_mut()) {
        let mut auth_env = serde_json::Map::new();
        for key in AUTH_ENV_KEYS {
            if let Some(value) = env.remove(*key) {
                auth_env.insert((*key).to_string(), value);
            }
        }
        if !auth_env.is_empty() {
            auth.insert("env".to_string(), Value::Object(auth_env));
        }
    }
    if obj
        .get("env")
        .and_then(|v| v.as_object())
        .map(|env| env.is_empty())
        .unwrap_or(false)
    {
        obj.remove("env");
    }
    let plain = if obj.is_empty() {
        None
    } else {
        Some(Value::Object(obj))
    };
    let secret = if auth.is_empty() {
        None
    } else {
        Some(Value::Object(auth))
    };
    (plain, secret)
}

/// 把解密后的认证字段合并回 settings，供切号/恢复时写回。
///
/// `env` 要做**深度合并**：拆分后明文部分可能仍有非认证键（TZ 等），
/// 认证部分也带一个只含认证键的 env 块——整块覆盖会把明文侧的键丢掉。
/// 顶层其它键（apiKeyHelper 等）直接覆盖即可（拆分时必然从明文侧移除过）。
pub fn restore_auth_settings(settings: &mut Option<Value>, auth: Option<Value>) {
    let Some(Value::Object(auth)) = auth else {
        return;
    };
    let mut target = settings.take().unwrap_or_else(|| serde_json::json!({}));
    if !target.is_object() {
        target = serde_json::json!({});
    }
    let obj = target.as_object_mut().expect("settings 已确保为 object");

    let auth_env = auth.get("env").and_then(|v| v.as_object()).cloned();
    for (key, value) in auth {
        if key == "env" {
            continue;
        }
        obj.insert(key, value);
    }
    if let Some(auth_env) = auth_env {
        let env = obj
            .entry("env".to_string())
            .or_insert_with(|| serde_json::json!({}));
        if !env.is_object() {
            *env = serde_json::json!({});
        }
        if let Some(env_obj) = env.as_object_mut() {
            for (key, value) in auth_env {
                env_obj.insert(key, value);
            }
        }
    }
    *settings = Some(target);
}

pub fn save_store(store: &Store) -> Result<(), String> {
    paths::ensure_app_dirs()?;
    let path = paths::store_path()?;
    // 即使从事务专用入口直接调用 save_store，也不允许把符号链接或目录当账本覆盖。
    store_file_exists_and_is_regular(&path)?;

    // 在 clone 上加密，不污染调用方内存里的明文。
    let mut to_persist = store.clone();
    for profile in &mut to_persist.profiles {
        if let Some(plain) = profile.keychain_password.take() {
            let enc = encrypt_keychain_field(&plain)
                .map_err(|e| format!("加密账号「{}」的凭据失败: {e}", profile.name))?;
            profile.keychain_password = Some(enc);
        }
        // 认证字段加密而非删除：保留原配置，切号/恢复时完整还原。
        let (plain_settings, secret_settings) = split_auth_settings(profile.settings_json.take());
        profile.settings_json = plain_settings;
        if let Some(secret) = secret_settings {
            profile.encrypted_auth_settings = Some(
                encrypt_secret(&secret.to_string())
                    .map_err(|e| format!("加密账号「{}」的认证配置失败: {e}", profile.name))?,
            );
        } else {
            profile.encrypted_auth_settings = None;
        }
    }

    let value = serde_json::to_value(&to_persist).map_err(|e| e.to_string())?;
    write_json_pretty(path, &value)
}

/// 进程内账号库互斥（H-2）：所有「读—改—写」必须持锁。
///
/// 避免后台托盘线程与用户命令线程并发 load/save：后写者用自己的旧快照整体覆盖
/// 前写者刚落盘的改动（表现为切换被回滚 / 账号丢失）。
static STORE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

// 重入检测（J-2）：`with_store` 闭包内再调 `with_store` 会在同一线程上
// 二次获取不可重入的进程锁 / OS 文件锁而自死锁。用 thread_local 标记
// 提前识别，立即返回错误而非挂死。
thread_local! {
    static IN_STORE_TX: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// 进入即标记当前线程正处于一次账号库事务，Drop 时复位。
struct ReentryGuard;

impl ReentryGuard {
    fn enter() -> Result<ReentryGuard, String> {
        if IN_STORE_TX.with(std::cell::Cell::get) {
            return Err("with_store 不可嵌套调用".to_string());
        }
        IN_STORE_TX.with(|cell| cell.set(true));
        Ok(ReentryGuard)
    }
}

impl Drop for ReentryGuard {
    fn drop(&mut self) {
        IN_STORE_TX.with(|cell| cell.set(false));
    }
}

/// 跨进程文件锁（J-1，fs4）：在 app_data_dir 的 `store.lock` 上取排他锁，
/// 与进程内 [`STORE_LOCK`] 配合，覆盖 load → 闭包 → save 全程。
/// 句柄关闭（Drop）即释放 OS 锁。
// 字段仅用于持有句柄、靠其 Drop 释放锁，从不直接读取；显式允许 dead_code。
#[allow(dead_code)]
struct CrossProcessLock(std::fs::File);

impl CrossProcessLock {
    fn acquire() -> Result<CrossProcessLock, String> {
        paths::ensure_app_dirs()?;
        let lock_path = paths::app_data_dir()?.join("store.lock");
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .map_err(|e| format!("无法创建账号库锁文件「{}」：{e}", lock_path.display()))?;
        // 显式用 fs4 的排他锁（std::fs::File 在新工具链上也有同名 inherent 方法，
        // 全限定语法确保走 fs4 而非 std）。
        fs4::FileExt::lock(&file).map_err(|e| format!("获取账号库跨进程锁失败: {e}"))?;
        Ok(CrossProcessLock(file))
    }
}

/// Desktop 快照/账号库的统一跨进程执行权。
///
/// 与 with_store 使用同一个 store.lock，保证导出、导入、Desktop 捕获/切换/删除
/// 互斥；闭包内只能调用本模块的 `*_locked` 方法，不能嵌套 with_store。
pub struct StoreTransactionGuard {
    _reentry: ReentryGuard,
    _process: CrossProcessLock,
    _thread: std::sync::MutexGuard<'static, ()>,
}

impl StoreTransactionGuard {
    pub fn load(&self) -> Result<Store, String> {
        load_store()
    }

    pub fn save(&self, store: &Store) -> Result<(), String> {
        save_store(store)
    }
}

pub fn with_store_transaction<T>(
    f: impl FnOnce(&StoreTransactionGuard) -> Result<T, String>,
) -> Result<T, String> {
    let reentry = ReentryGuard::enter()?;
    let process = CrossProcessLock::acquire()?;
    let thread = STORE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let guard = StoreTransactionGuard {
        _reentry: reentry,
        _process: process,
        _thread: thread,
    };
    f(&guard)
}

/// 在账号库互斥保护下执行一次「读—改—写」（H-2 / J-1 / J-2）。
///
/// - 先做重入检测（嵌套立即 Err，不死锁），再取跨进程文件锁，最后取进程内 Mutex。
/// - 持锁期间 load → 闭包修改 → `Ok` 时 save；`Err` 时不保存（旧数据保留）。
/// - 锁中毒（某线程持锁时 panic）用 `into_inner()` 恢复：账号库是单一真相源，
///   不能因一次 panic 让后续所有写操作永久失败。
pub fn with_store<T>(f: impl FnOnce(&mut Store) -> Result<T, String>) -> Result<T, String> {
    let _reentry = ReentryGuard::enter()?;
    let _process_lock = CrossProcessLock::acquire()?;
    let _guard = STORE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    // **P0-02**：存在未完成的完整迁移时，**所有普通写入**都必须被拒绝。
    //
    // 原实现只有部分入口自己检查 `has_pending_migration()`：迁移恢复失败后
    // 应用照常启动，用户仍能切号/建号/捕获快照，之后重试恢复会用旧备份
    // 覆盖掉这些新改动。门禁放在这里，任何普通写路径都绕不过去。
    // 恢复专用入口走 `with_store_transaction()`，不受本门禁阻塞。
    crate::export::ensure_no_pending_migration()?;
    // **P0-03**：未完成的 Desktop 删除同样阻断普通写入——
    // 否则新的删除/切换会覆盖固定路径的删除账本，上一笔的恢复依据丢失。
    if crate::desktop::has_pending_delete() {
        return Err(
            "存在未完成的 Desktop 快照删除事务，已暂停账号写操作；请先重启应用完成恢复".to_string(),
        );
    }
    let mut store_data = load_store()?;
    match f(&mut store_data) {
        Ok(value) => {
            save_store(&store_data)?;
            Ok(value)
        }
        Err(e) => Err(e),
    }
}

/// **P0-04**：在一个**持锁的一致视图**里读取账号库并执行闭包，**不写回**。
///
/// 用途：导出迁移包时必须同时看到「账号库」和「desktop-accounts 快照目录」的
/// 同一时刻状态。原来的做法是先 `load_store()` 再遍历目录——两步之间如果有
/// 另一个进程正在切换/捕获 Desktop 快照，就会导出一个混合了两代数据的包，
/// 而且加密校验完全通过（没人能发现）。
///
/// 锁顺序与 [`with_store`] 完全一致（跨进程锁 → 进程内 Mutex），因此导出
/// 期间任何会改账号库或快照的操作（切换/捕获/导入）都会被挡在门外。
/// 闭包内**禁止**调用任何获取 STORE_LOCK 的函数（会自死锁）。
pub fn with_store_read<T>(f: impl FnOnce(&Store) -> Result<T, String>) -> Result<T, String> {
    let _reentry = ReentryGuard::enter()?;
    let _process_lock = CrossProcessLock::acquire()?;
    let _guard = STORE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let store_data = load_store()?;
    f(&store_data)
}

/// 只读轻量元数据（H-9）：托盘菜单 / CLI / 状态只需要 id / 名称 / uuid / email。
#[derive(Debug, Clone)]
pub struct LightProfile {
    pub id: String,
    pub name: String,
    pub account_uuid: Option<String>,
    pub email: Option<String>,
}

/// 读账号库的轻量元数据（H-9）：直接解析磁盘 JSON，**不解密 keychain**。
///
/// 返回 `(profiles, current_profile_id)`。用于托盘菜单构建、CLI `--list/--status`、
/// 获取当前账号 uuid，避免后台线程反复解密整个账号库。
///
/// uuid/email 优先取 `meta`，回退 `claude_json.oauthAccount`（老账号 meta 可能为空）。
pub fn read_lightweight() -> Result<(Vec<LightProfile>, Option<String>), String> {
    let path = paths::store_path()?;
    let Some(raw) = read_store_file(&path)? else {
        return Ok((Vec::new(), None));
    };
    let value: Value =
        serde_json::from_str(&raw).map_err(|e| format!("store.private.json 解析失败: {e}"))?;
    let current_id = value
        .get("current_profile_id")
        .and_then(|v| v.as_str())
        .map(str::to_string);

    let mut lights = Vec::new();
    if let Some(arr) = value.get("profiles").and_then(|v| v.as_array()) {
        for p in arr {
            let id = p
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let name = p
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let account_uuid = p
                .pointer("/meta/account_uuid")
                .and_then(|v| v.as_str())
                .or_else(|| {
                    p.pointer("/claude_json/oauthAccount/accountUuid")
                        .and_then(|v| v.as_str())
                })
                .map(str::to_string);
            let email = p
                .pointer("/meta/email")
                .and_then(|v| v.as_str())
                .or_else(|| {
                    p.pointer("/claude_json/oauthAccount/email")
                        .and_then(|v| v.as_str())
                })
                .map(str::to_string);
            lights.push(LightProfile {
                id,
                name,
                account_uuid,
                email,
            });
        }
    }
    Ok((lights, current_id))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 加解密往返：走内存后端，不碰真实 Credential Manager（G-2）。
    #[test]
    fn encrypt_decrypt_roundtrip_in_memory() {
        let _guard = TestKeyBackendGuard::install_in_memory();
        let secret = "claudeAiOauth {\"accessToken\":\"abc-测试\"}";
        let enc = encrypt_secret(secret).unwrap();
        assert!(enc.starts_with(ENC_PREFIX));
        assert_ne!(enc, secret);
        assert_eq!(decrypt_secret(&enc).unwrap(), secret);
    }

    /// 解密路径缺密钥时必须报错，绝不静默铸新钥（G-2，内存后端验证）。
    #[test]
    fn decrypt_ciphertext_without_key_is_error_in_memory() {
        let _guard = TestKeyBackendGuard::install_in_memory();
        // 先加密拿到密文，再换一个「空」后端模拟密钥丢失。
        let enc = encrypt_secret("secret-token").unwrap();
        {
            let mut active = ACTIVE_KEY_BACKEND
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *active = Some(Box::new(InMemoryKeyBackend::new()));
        }
        let err = decrypt_secret(&enc).unwrap_err();
        assert!(err.contains("找不到 store 加密主密钥"));
    }

    #[test]
    fn decrypt_secret_passthrough_plaintext() {
        // 旧明文（不以 enc:v1: 开头）原样返回。
        assert_eq!(decrypt_secret("plain-blob").unwrap(), "plain-blob");
    }

    #[test]
    fn encrypt_keychain_field_idempotent_for_cipher() {
        let cipher_text = format!("{ENC_PREFIX}AAAA");
        assert_eq!(
            encrypt_keychain_field(&cipher_text).unwrap(),
            cipher_text,
            "已是密文的值应透传，不二次加密"
        );
    }

    #[test]
    fn load_store_only_treats_explicit_not_found_as_first_run() {
        let _env_lock = crate::test_support::env_lock();
        let dir = tempfile::tempdir().expect("创建临时 HOME");
        let _home = crate::test_support::set_env("USERPROFILE", dir.path());
        let store = load_store().expect("缺失账号库应按首次运行初始化");
        assert!(store.profiles.is_empty());
    }

    #[test]
    fn load_store_rejects_directory_instead_of_returning_an_empty_store() {
        let _env_lock = crate::test_support::env_lock();
        let dir = tempfile::tempdir().expect("创建临时 HOME");
        let _home = crate::test_support::set_env("USERPROFILE", dir.path());
        paths::ensure_app_dirs().expect("创建应用目录");
        let store_path = paths::store_path().expect("账号库路径");
        std::fs::create_dir(&store_path).expect("将账号库路径设为目录");
        let error = load_store().expect_err("目录不能被视为空账号库");
        assert!(
            error.contains("不是普通文件"),
            "应明确报告类型错误: {error}"
        );
        assert!(store_path.is_dir(), "失败路径必须保留，不能被覆盖");
    }

    #[test]
    fn load_store_rejects_malformed_json_without_replacing_it() {
        let _env_lock = crate::test_support::env_lock();
        let dir = tempfile::tempdir().expect("创建临时 HOME");
        let _home = crate::test_support::set_env("USERPROFILE", dir.path());
        paths::ensure_app_dirs().expect("创建应用目录");
        let store_path = paths::store_path().expect("账号库路径");
        let original = b"{not-json";
        std::fs::write(&store_path, original).expect("写入损坏测试样本");
        let error = load_store().expect_err("损坏 JSON 必须阻止加载");
        assert!(error.contains("解析失败"), "应报告 JSON 解析错误: {error}");
        assert_eq!(
            std::fs::read(&store_path).unwrap(),
            original,
            "损坏源文件必须原样保留"
        );
    }

    #[cfg(windows)]
    #[test]
    fn load_store_rejects_a_file_symlink() {
        use std::os::windows::fs::symlink_file;

        let _env_lock = crate::test_support::env_lock();
        let dir = tempfile::tempdir().expect("创建临时 HOME");
        let _home = crate::test_support::set_env("USERPROFILE", dir.path());
        paths::ensure_app_dirs().expect("创建应用目录");
        let target = dir.path().join("external-store.json");
        std::fs::write(&target, r#"{"profiles":[]}"#).expect("外部目标");
        let store_path = paths::store_path().expect("账号库路径");
        symlink_file(&target, &store_path).expect("创建符号链接");
        let error = load_store().expect_err("符号链接不能成为账号库");
        assert!(error.contains("符号链接"), "应明确报告符号链接: {error}");
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            r#"{"profiles":[]}"#
        );
    }

    #[test]
    fn store_default_telemetry_is_disable() {
        let store = Store::default();
        assert_eq!(store.telemetry_mode, TelemetryMode::DisableTelemetry);
    }

    /// 旧版 store JSON（无 desktop_profiles 字段）必须能照常反序列化——
    /// 这是迁移 desktop.rs 时对老用户 store 的非破坏承诺。
    #[test]
    fn store_deserializes_without_desktop_profiles_field() {
        let old_json = r#"{
            "profiles": [],
            "current_profile_id": null
        }"#;
        let store: Store = serde_json::from_str(old_json).expect("旧 store JSON 应能解析");
        assert!(
            store.desktop_profiles.is_empty(),
            "缺字段时 desktop_profiles 必须默认空列表"
        );
        // 新结构序列化后必须带上该字段（即使为空），保证落盘格式稳定。
        let value = serde_json::to_value(&store).expect("序列化 store 成功");
        assert!(value.get("desktop_profiles").is_some());
    }

    /// 地区启发式不能误判：`russia` / `austria` 含 "us" 子串、`Japan38` 含 "38"，
    /// 早期版本会把它们全绑到美国时区。现在这些必须落到「不猜」的默认值。
    #[test]
    fn default_runtime_does_not_misfire_on_substrings() {
        for name in ["russia-node", "austria", "Japan38", "sydney", "frankfurt"] {
            let runtime = default_runtime_for_profile(name, None);
            assert_eq!(
                runtime.timezone, None,
                "「{name}」不应被猜出时区（子串误判）"
            );
            assert_eq!(
                runtime.chrome_profile, None,
                "「{name}」不应被绑到别人的 Chrome Profile"
            );
        }
    }

    #[test]
    fn default_runtime_matches_explicit_regions() {
        let ng = default_runtime_for_profile("尼日", Some("Nigeria-1"));
        assert_eq!(ng.timezone.as_deref(), Some("Africa/Lagos"));
        let us = default_runtime_for_profile("美国号", None);
        assert_eq!(us.timezone.as_deref(), Some("America/Los_Angeles"));
        // 都不应写死 Chrome Profile。
        assert_eq!(ng.chrome_profile, None);
        assert_eq!(us.chrome_profile, None);
    }

    /// 认证字段拆分后：明文部分不再含密钥，加密部分完整保留原配置。
    #[test]
    fn split_auth_settings_separates_secrets() {
        let settings = serde_json::json!({
            "env": {
                "ANTHROPIC_API_KEY": "sk-ant-secret",
                "TZ": "Africa/Lagos",
                "CUSTOM_KEEP": "1"
            },
            "permissions": { "defaultMode": "bypassPermissions" }
        });
        let (plain, secret) = split_auth_settings(Some(settings));
        let plain = plain.expect("非敏感配置必须保留");
        assert!(plain["env"].get("ANTHROPIC_API_KEY").is_none());
        assert_eq!(plain["env"]["TZ"], "Africa/Lagos");
        assert_eq!(plain["env"]["CUSTOM_KEEP"], "1");
        assert_eq!(plain["permissions"]["defaultMode"], "bypassPermissions");

        let secret = secret.expect("认证字段必须被拆出（而非删除）");
        assert_eq!(secret["env"]["ANTHROPIC_API_KEY"], "sk-ant-secret");
    }

    #[test]
    fn split_auth_settings_all_secret_yields_none_plain() {
        let settings = serde_json::json!({
            "apiKeyHelper": "/path/to/helper",
            "env": { "ANTHROPIC_AUTH_TOKEN": "tok" }
        });
        let (plain, secret) = split_auth_settings(Some(settings));
        assert!(plain.is_none(), "全是认证字段时明文部分为空");
        let secret = secret.expect("认证字段不能丢");
        assert_eq!(secret["apiKeyHelper"], "/path/to/helper");
        assert_eq!(secret["env"]["ANTHROPIC_AUTH_TOKEN"], "tok");
    }

    /// 拆分再合并必须无损往返：切号/恢复时认证配置要原样写回。
    #[test]
    fn split_then_restore_roundtrips_auth_settings() {
        let settings = serde_json::json!({
            "apiKeyHelper": "/path/to/helper",
            "env": { "ANTHROPIC_AUTH_TOKEN": "tok", "TZ": "UTC" },
            "permissions": { "defaultMode": "bypassPermissions" }
        });
        let (plain, secret) = split_auth_settings(Some(settings));
        let mut merged = plain;
        restore_auth_settings(&mut merged, secret);
        let merged = merged.expect("合并结果不应为 None");
        assert_eq!(merged["apiKeyHelper"], "/path/to/helper");
        assert_eq!(merged["env"]["ANTHROPIC_AUTH_TOKEN"], "tok");
        assert_eq!(merged["env"]["TZ"], "UTC");
        assert_eq!(merged["permissions"]["defaultMode"], "bypassPermissions");
    }

    #[test]
    fn split_auth_settings_handles_empty_and_non_object() {
        assert_eq!(split_auth_settings(None), (None, None));
        let (plain, secret) = split_auth_settings(Some(serde_json::json!("string")));
        assert!(plain.is_none());
        assert!(secret.is_none());
        // 无认证字段时 secret 为 None（不产生空加密块）。
        let (plain, secret) =
            split_auth_settings(Some(serde_json::json!({ "env": { "TZ": "UTC" } })));
        assert!(secret.is_none());
        assert_eq!(plain.unwrap()["env"]["TZ"], "UTC");
    }

    #[test]
    fn telemetry_env_key_mapping() {
        assert_eq!(TelemetryMode::Default.env_key(), None);
        assert_eq!(
            TelemetryMode::DisableTelemetry.env_key(),
            Some(ENV_DISABLE_TELEMETRY)
        );
        assert_eq!(
            TelemetryMode::EssentialOnly.env_key(),
            Some(ENV_DISABLE_NONESSENTIAL_TRAFFIC)
        );
    }

    /// J-2 重入检测：同一线程已在事务中时，第二次进入立即报错而非死锁；
    /// Drop 复位后可再次进入。thread_local 按线程隔离，不影响其他测试。
    #[test]
    fn reentry_guard_blocks_nested_entry() {
        let first = ReentryGuard::enter();
        assert!(first.is_ok(), "首次进入应成功");
        let second = ReentryGuard::enter();
        assert!(second.is_err(), "嵌套进入应立即报错");
        if let Err(message) = second {
            assert!(message.contains("不可嵌套"));
        }
        drop(first);
        let third = ReentryGuard::enter();
        assert!(third.is_ok(), "Drop 复位后应能再次进入");
    }

    /// J-1 跨进程锁：fs4 排他锁在临时目录隔离验证——已持锁时第二个句柄
    /// try_lock 失败；释放后可再次获取。不碰真实账号库。
    #[test]
    fn fs4_exclusive_lock_blocks_second_handle_in_tempdir() {
        let dir = tempfile::tempdir().expect("创建临时目录");
        let lock_path = dir.path().join("store.lock");
        let file1 = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .expect("打开锁文件");
        fs4::FileExt::lock(&file1).expect("获取排他锁");

        let file2 = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .expect("打开第二个句柄");
        assert!(
            fs4::FileExt::try_lock(&file2).is_err(),
            "锁已被持有时第二个句柄 try_lock 必须失败"
        );

        drop(file1);
        fs4::FileExt::lock(&file2).expect("释放后应能再次获取锁");
    }
}
