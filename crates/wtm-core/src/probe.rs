//! Bounded, non-interactive system queries. Scripts are compiled-in, never user code.
use std::io::{Read, Write};
use std::os::windows::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::time::{Duration, Instant};

/// PowerShell statement (semicolon- and newline-terminated) prepended to
/// `-Command` scripts to lock `$env:PSModulePath` to system module roots
/// using `.NET` static calls before any PowerShell cmdlets resolve.
pub const PINNED_PS_MODULE_PATH: &str = "$env:PSModulePath = [System.IO.Path]::Combine($PSHOME, 'Modules') + ';' + [System.IO.Path]::Combine([System.Environment]::GetFolderPath('ProgramFiles'), 'WindowsPowerShell\\Modules');\n";

fn verified_system_binary(base: &Path, relative: &str) -> Result<PathBuf, String> {
    let rel = Path::new(relative);
    if relative.is_empty() || !rel.components().all(|c| matches!(c, Component::Normal(_))) {
        return Err(format!("Unsafe relative executable path: {relative}"));
    }
    let exe = base.join(rel);
    wtm_sys::security::ensure_only_admins_control(&exe).map_err(|e| e.to_string())?;
    Ok(exe)
}

/// Resolves an executable relative to `System32` after verifying its ACLs.
pub fn system_executable(relative: &str) -> Result<PathBuf, String> {
    let system = wtm_sys::shell::system_directory().map_err(|e| e.to_string())?;
    verified_system_binary(&system, relative)
}

/// Resolves an executable relative to the Windows root directory after verifying its ACLs.
pub fn windows_executable(relative: &str) -> Result<PathBuf, String> {
    let system = wtm_sys::shell::system_directory().map_err(|e| e.to_string())?;
    let windows = system
        .parent()
        .ok_or_else(|| "Windows directory is unavailable".to_string())?;
    verified_system_binary(windows, relative)
}

/// Resolves Windows PowerShell (`System32\WindowsPowerShell\v1.0\powershell.exe`) after verifying its ACLs.
pub fn system_powershell() -> Result<PathBuf, String> {
    system_executable("WindowsPowerShell/v1.0/powershell.exe")
}

const MAX_REPLY: usize = 1024 * 1024;
static ACTIVE: AtomicUsize = AtomicUsize::new(0);
/// How long a test gives Windows PowerShell to answer. Its first start on
/// a fresh CI runner can take longer than the 10 s allowed before (a
/// release CI job timed out on a one-line script).
#[cfg(test)]
pub(crate) const TEST_TIMEOUT: Duration = Duration::from_secs(60);
struct Slot;
impl Drop for Slot {
    fn drop(&mut self) {
        ACTIVE.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(crate) fn json(
    script: &str,
    input: &serde_json::Value,
    timeout: Duration,
) -> Result<serde_json::Value, String> {
    let input = serde_json::to_vec(input).map_err(|e| e.to_string())?;
    if input.len() > 64 * 1024 {
        return Err("Query input exceeds its limit".into());
    }
    ACTIVE
        .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            (n < 2).then_some(n + 1)
        })
        .map_err(|_| "Another system query is busy; retry shortly".to_owned())?;
    let _slot = Slot;
    let exe = system_powershell()?;
    let script = format!(
        "[Console]::InputEncoding = New-Object System.Text.UTF8Encoding($false);\n{PINNED_PS_MODULE_PATH}{script}"
    );
    let mut child = Command::new(exe)
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .creation_flags(0x08000000)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    let stdout = child.stdout.take().expect("piped stdout");
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    if let Err(e) = std::thread::Builder::new()
        .name("system-query-output".into())
        .spawn(move || {
            let mut bytes = Vec::new();
            let result = stdout
                .take(MAX_REPLY as u64)
                .read_to_end(&mut bytes)
                .map(|_| bytes);
            let _ = tx.send(result);
        })
    {
        let _ = child.kill();
        let _ = child.wait();
        return Err(e.to_string());
    }
    let mut stdin = child.stdin.take().expect("piped stdin");
    if let Err(e) = std::thread::Builder::new()
        .name("system-query-input".into())
        .spawn(move || {
            let _ = stdin.write_all(&input);
        })
    {
        let _ = child.kill();
        let _ = child.wait();
        return Err(e.to_string());
    }
    let start = Instant::now();
    let result = read_reply(timeout, || start.elapsed(), |wait| rx.recv_timeout(wait));
    // A query may close stdout without exiting; never leave its process behind.
    for _ in 0..10 {
        if !matches!(child.try_wait(), Ok(None)) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    if matches!(child.try_wait(), Ok(None)) {
        let _ = child.kill();
    }
    let status = child.wait().map_err(|e| e.to_string())?;
    if !status.success() && result.is_ok() {
        return Err(format!("System query exited with {status}"));
    }
    result
}

fn read_reply(
    timeout: Duration,
    elapsed: impl Fn() -> Duration,
    receive: impl FnOnce(Duration) -> Result<std::io::Result<Vec<u8>>, RecvTimeoutError>,
) -> Result<serde_json::Value, String> {
    let remaining = timeout.saturating_sub(elapsed());
    let reply = if remaining.is_zero() {
        Err(RecvTimeoutError::Timeout)
    } else {
        let reply = receive(remaining);
        if elapsed() >= timeout {
            Err(RecvTimeoutError::Timeout)
        } else {
            reply
        }
    };
    match reply {
        Ok(Ok(bytes)) if bytes.len() < MAX_REPLY => serde_json::from_slice(&bytes)
            .map_err(|e| format!("Invalid system query response: {e}")),
        Ok(Ok(_)) => Err("System query response exceeds its limit".into()),
        Ok(Err(e)) => Err(e.to_string()),
        Err(RecvTimeoutError::Disconnected) => Err("System query stopped".into()),
        Err(RecvTimeoutError::Timeout) => Err("System query timed out".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn query_rejects_a_reply_after_the_remaining_budget() {
        let timeout = Duration::from_secs(2);
        let clock = Cell::new(Duration::from_millis(1_950));
        let ready_at = Duration::from_millis(2_001);
        let result = read_reply(
            timeout,
            || clock.get(),
            |wait| {
                let until_reply = ready_at - clock.get();
                clock.set(clock.get() + wait.min(until_reply));
                if until_reply <= wait {
                    Ok(Ok(b"true".to_vec()))
                } else {
                    Err(RecvTimeoutError::Timeout)
                }
            },
        );
        assert_eq!(result, Err("System query timed out".to_owned()));
        assert_eq!(clock.get(), timeout);
    }

    #[test]
    fn query_input_roundtrips_unicode_without_using_the_console_code_page() {
        let value = serde_json::json!({"version":"1.0-β","label":"Türkçe 測試"});
        let output=super::json("[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false); [Console]::In.ReadToEnd() | ConvertFrom-Json | ConvertTo-Json -Compress",&value,super::TEST_TIMEOUT).unwrap();
        assert_eq!(output, value);
        assert!(
            super::json(
                "throw 'must not run'",
                &serde_json::json!("x".repeat(70_000)),
                std::time::Duration::from_secs(1)
            )
            .unwrap_err()
            .contains("input exceeds")
        );
    }

    #[test]
    fn system_helpers_resolve_trusted_binaries_and_reject_traversal() {
        let ps = system_powershell().unwrap();
        assert!(ps.is_file());
        assert!(!PINNED_PS_MODULE_PATH.contains("Join-Path"));
        assert!(windows_executable("explorer.exe").unwrap().is_file());
        assert!(system_executable("").is_err());
        assert!(system_executable("..\\explorer.exe").is_err());
        assert!(system_executable("C:\\Windows\\System32\\cmd.exe").is_err());
    }
}
