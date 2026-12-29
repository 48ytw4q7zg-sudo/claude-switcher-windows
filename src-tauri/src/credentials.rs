//! 凭据存取（Windows 专用）。
//!
//! 官方凭据文件 `<claude_dir>\.credentials.json`，内容与 macOS Keychain blob 相同。
//! `claude_dir` = `CLAUDE_CONFIG_DIR`（若设置）否则 `%USERPROFILE%\.claude`；
//! 注意 `CLAUDE_CONFIG_DIR` 已经指向配置目录本身，凭据就在它下面，不再多一层 `.claude`。
//!
//! 统一暴露 read / write / clear / remove_legacy 四个动作。
//! 文案统一用 [`CREDENTIAL_STORE_LABEL`]。macOS Keychain 分支已按
//! 「只做 Windows」的产品决定移除。

use std::fs;
use std::path::PathBuf;

use crate::platform::imp;

/// 凭据存储的显示名称（用户可见文案、报错信息用）。
pub const CREDENTIAL_STORE_LABEL: &str = "凭据文件";
/// store 加密主密钥的存储项名。
pub const STORE_KEY_KEYCHAIN_SERVICE: &str = "claude-switcher-store-key";

pub fn current_username() -> Result<String, String> {
    imp::current_username()
}

/// 读取当前 OAuth 凭据（明文 JSON blob）。不存在返回 Ok(None)。
pub fn read_password() -> Result<Option<String>, String> {
    let path = credentials_path()?;
    if !crate::links::path_exists_or_link(&path) {
        return Ok(None);
    }
    let text =
        fs::read_to_string(&path).map_err(|e| format!("读取 .credentials.json 失败: {e}"))?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    Ok(Some(trimmed.to_string()))
}

/// 写入 OAuth 凭据。Windows 上原子写入凭据文件。
///
/// 配置目录被用户改到用户 profile 之外（例如 `D:\claude-alt`）时，凭据文件继承的
/// 是盘符根 ACL（同机其他本地账户可能读到）。此时额外收敛为「当前用户 + SYSTEM」。
/// 默认位置在 profile 内、本来就私有，不做多余 icacls。
pub fn write_password(password: &str) -> Result<(), String> {
    let path = credentials_path()?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    // 覆盖而非先删后写：remove+write 的窗口期崩溃会直接丢凭据。
    // 外置配置目录先收敛空临时文件 ACL，再写入 OAuth 内容；ACL 失败时旧目标保持不变。
    let external_config = !imp::is_under_user_profile(&path);
    let write_result = if external_config {
        crate::fsx::write_atomically_with_preflight(&path, password, |temporary_path| {
            if imp::secure_private_file(temporary_path) {
                Ok(())
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "无法将临时凭据文件 ACL 收敛为当前用户和 SYSTEM",
                ))
            }
        })
    } else {
        crate::fsx::write_atomically(&path, password)
    };
    write_result.map_err(|e| {
        format!(
            "写入 .credentials.json 失败: {}",
            crate::fsx::humanize_io_error(&e)
        )
    })?;
    if external_config {
        crate::log_info(&format!(
            "外置配置目录中的凭据已在写入前收敛权限：{}",
            path.to_string_lossy()
        ));
    }
    Ok(())
}

/// 清空凭据；不存在视为已清空，其他错误交给事务调用方处理。
pub fn clear_password() -> Result<(), String> {
    let path = credentials_path()?;
    match crate::fsx::remove_file_with_retry(&path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!(
            "清除凭据文件失败（{}）：{}",
            path.display(),
            crate::fsx::humanize_io_error(&error)
        )),
    }
}

/// 清理早期版本的遗留凭据条目。Windows 上 `.credentials.json` 是主存储，
/// 「清理遗留」是空操作，绝不能删。
pub fn clear_legacy_password() -> Result<(), String> {
    Ok(())
}

/// 删除遗留的 `~/.claude/.credentials.json`：Windows 上它是主存储，
/// 空操作（见 [`clear_legacy_password`]）。
pub fn remove_legacy_credentials_file() -> Result<(), String> {
    Ok(())
}

// ───────────────────────── 路径 ─────────────────────────

/// 手动指定 Claude 配置目录的覆盖文件：`~/.claude-switcher/claude-config-dir.txt`，
/// 内容是**一行路径**。
///
/// 为什么需要它：从开始菜单 / 开机自启启动的 GUI 程序**读不到**用户在终端里
/// `$env:CLAUDE_CONFIG_DIR=...` 临时设置的环境变量（只能看到系统/用户级变量）。
/// 用户设了该变量却从开始菜单启动本工具时，凭据会被写进 Claude Code 不读的位置，
/// 切号表面成功实际无效。这个文件让用户在界面里指定一次，永久生效。
fn manual_config_dir_override() -> Option<PathBuf> {
    let path = crate::paths::app_data_dir()
        .ok()?
        .join("claude-config-dir.txt");
    let raw = std::fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(PathBuf::from(trimmed))
}

/// Claude 配置目录解析优先级：
/// 1. 手动指定文件 `~/.claude-switcher/claude-config-dir.txt`（GUI 启动也能生效）；
/// 2. 环境变量 `CLAUDE_CONFIG_DIR`（终端启动时生效）；
/// 3. `~/.claude`。
///
/// 官方支持 CLAUDE_CONFIG_DIR 重定向配置位置；不跟随会导致「切号写进了
/// Claude Code 不读的位置」，表面成功实际无效。
pub fn claude_dir() -> Result<PathBuf, String> {
    if let Some(dir) = manual_config_dir_override() {
        return Ok(dir);
    }
    if let Some(dir) = std::env::var_os("CLAUDE_CONFIG_DIR") {
        let trimmed = dir.to_string_lossy().trim().to_string();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    Ok(crate::paths::home_dir()?.join(".claude"))
}

/// Windows 凭据文件路径。
pub fn credentials_path() -> Result<PathBuf, String> {
    Ok(claude_dir()?.join(".credentials.json"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clearing_credentials_reports_failure_and_preserves_unremovable_target() {
        let _lock = crate::test_support::env_lock();
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config");
        let _home = crate::test_support::set_env("USERPROFILE", dir.path());
        let _config = crate::test_support::set_env("CLAUDE_CONFIG_DIR", &config);
        let target = config.join(".credentials.json");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("preserve.txt"), "fixture").unwrap();
        assert!(clear_password().is_err());
        assert_eq!(
            fs::read_to_string(target.join("preserve.txt")).unwrap(),
            "fixture"
        );
    }

    #[cfg(windows)]
    #[test]
    fn external_credentials_write_removes_inherited_broad_acl() {
        let _lock = crate::test_support::env_lock();
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("profile");
        let config = dir.path().join("external-config");
        fs::create_dir_all(&profile).unwrap();
        fs::create_dir_all(&config).unwrap();
        let _home = crate::test_support::set_env("USERPROFILE", &profile);
        let _config = crate::test_support::set_env("CLAUDE_CONFIG_DIR", &config);

        // Give a broad local-users ACE to the directory. The credential temp
        // file inherits it unless secure_private_file removes inherited access.
        let inherited = crate::platform::imp::silent_command("icacls")
            .arg(&config)
            .args(["/grant", "*S-1-5-32-545:(OI)(CI)F"])
            .output()
            .expect("icacls must be available on the Windows CI runner");
        assert!(
            inherited.status.success(),
            "failed to create inherited ACL fixture: {}",
            String::from_utf8_lossy(&inherited.stderr)
        );

        let whoami = crate::platform::imp::silent_command("whoami")
            .arg("/user")
            .output()
            .expect("whoami must be available on the Windows CI runner");
        assert!(whoami.status.success());
        let identity = String::from_utf8_lossy(&whoami.stdout);
        let user_line = identity
            .lines()
            .find(|line| line.contains("S-1-"))
            .expect("whoami must report the current user's SID");
        let user_name = user_line
            .split_whitespace()
            .next()
            .expect("whoami must report the current user's name")
            .to_string();

        write_password("synthetic-external-oauth-fixture").unwrap();
        assert_eq!(
            read_password().unwrap().as_deref(),
            Some("synthetic-external-oauth-fixture")
        );

        let path = credentials_path().unwrap();
        // Read the actual file DACL with the Windows-native icacls utility.
        // This avoids depending on PowerShell's optional Security module
        // being importable in hosted runners.
        let acl = crate::platform::imp::silent_command("icacls")
            .arg(&path)
            .output()
            .expect("icacls must be available on the Windows CI runner");
        assert!(
            acl.status.success(),
            "icacls failed: {}",
            String::from_utf8_lossy(&acl.stderr)
        );
        let acl_text = String::from_utf8_lossy(&acl.stdout).to_lowercase();
        assert!(
            acl_text.contains(&user_name.to_lowercase()),
            "credential ACL must retain the current user ({user_name}): {acl_text}"
        );
        assert!(
            acl_text.contains("system"),
            "credential ACL must retain SYSTEM: {acl_text}"
        );
        assert!(
            !acl_text.contains("builtin\\users"),
            "credential ACL must not inherit BUILTIN\\Users access: {acl_text}"
        );
    }

    #[test]
    fn clearing_credentials_removes_a_file_and_is_idempotent() {
        let _lock = crate::test_support::env_lock();
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config");
        let _home = crate::test_support::set_env("USERPROFILE", dir.path());
        let _config = crate::test_support::set_env("CLAUDE_CONFIG_DIR", &config);
        fs::create_dir_all(&config).unwrap();
        let target = config.join(".credentials.json");
        fs::write(&target, "{}").unwrap();
        clear_password().unwrap();
        assert!(!target.exists());
        clear_password().unwrap();
    }
}
