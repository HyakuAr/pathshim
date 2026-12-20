use std::ffi::OsStr;
use std::fs;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::null_mut;

use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, GetLastError, HWND};
use windows_sys::Win32::Storage::FileSystem::{
    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW, SYNCHRONIZE,
};
use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows_sys::Win32::System::ProcessStatus::{
    K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
};
use windows_sys::Win32::System::Threading::{
    GetExitCodeProcess, INFINITE, OpenMutexW, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    HWND_BROADCAST, SMTO_ABORTIFHUNG, SW_HIDE, SendMessageTimeoutW, WM_SETTINGCHANGE,
};
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_EXPAND_SZ};
use winreg::{RegKey, RegValue};

use crate::error::{Error, Result};

pub const SYSTEM_ENV_SUBKEY: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
pub const USER_ENV_SUBKEY: &str = "Environment";
pub const TRAY_MUTEX_NAME: &str = r"Local\PathShimTrayMutex";
pub const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
pub const RUN_VALUE_NAME: &str = "PathShimTray";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PathScope {
    System,
    User,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TrayStatus {
    pub active: bool,
    pub pid: Option<u32>,
    pub working_set_bytes: Option<u64>,
}

pub fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

pub fn read_system_path() -> Result<String> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let key = hklm
        .open_subkey_with_flags(SYSTEM_ENV_SUBKEY, KEY_READ)
        .map_err(|e| Error::Registry(format!("open HKLM environment: {e}")))?;
    read_raw_reg_string(&key, "Path")
}

pub fn read_user_path() -> Result<String> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let key = hkcu
        .open_subkey_with_flags(USER_ENV_SUBKEY, KEY_READ)
        .map_err(|e| Error::Registry(format!("open HKCU environment: {e}")))?;
    match read_raw_reg_string(&key, "Path") {
        Ok(val) => Ok(val),
        Err(Error::Registry(_)) => Ok(String::new()),
        Err(e) => Err(e),
    }
}

pub fn write_user_path(new_path: &str) -> Result<()> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let key = hkcu
        .open_subkey_with_flags(USER_ENV_SUBKEY, KEY_WRITE)
        .map_err(|e| Error::Registry(format!("open HKCU environment for write: {e}")))?;
    write_expand_sz(&key, "Path", new_path)?;
    broadcast_environment_change();
    Ok(())
}

/// Writes `HKLM\...\Environment\Path`. Callers must hold administrative privileges.
pub fn write_system_path_direct(new_path: &str) -> Result<()> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let key = hklm
        .open_subkey_with_flags(SYSTEM_ENV_SUBKEY, KEY_WRITE)
        .map_err(|e| Error::Registry(format!("open HKLM environment for write: {e}")))?;
    write_expand_sz(&key, "Path", new_path)?;
    broadcast_environment_change();
    Ok(())
}

fn read_raw_reg_string(key: &RegKey, name: &str) -> Result<String> {
    let raw = key
        .get_raw_value(name)
        .map_err(|e| Error::Registry(format!("read `{name}`: {e}")))?;
    if raw.bytes.len() % 2 != 0 {
        return Err(Error::Registry(format!(
            "`{name}` has odd UTF-16 byte length"
        )));
    }
    let u16s: Vec<u16> = raw
        .bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    let trimmed = match u16s.iter().position(|&ch| ch == 0) {
        Some(pos) => &u16s[..pos],
        None => &u16s[..],
    };
    Ok(String::from_utf16_lossy(trimmed))
}

fn write_expand_sz(key: &RegKey, name: &str, value: &str) -> Result<()> {
    let wide = to_wide_null(value);
    let mut bytes = Vec::with_capacity(wide.len() * 2);
    for unit in wide {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let reg_val = RegValue {
        bytes: bytes.into(),
        vtype: REG_EXPAND_SZ,
    };
    key.set_raw_value(name, &reg_val)
        .map_err(|e| Error::Registry(format!("write `{name}`: {e}")))
}

pub fn split_path(raw: &str) -> Vec<String> {
    raw.split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

pub fn join_path(entries: &[String]) -> String {
    entries
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(";")
}

pub fn expand_env_vars(input: &str) -> String {
    let wide = to_wide_null(input);
    unsafe {
        let required = ExpandEnvironmentStringsW(wide.as_ptr(), null_mut(), 0);
        if required == 0 {
            return input.to_owned();
        }
        let mut buf = vec![0u16; required as usize];
        let written = ExpandEnvironmentStringsW(wide.as_ptr(), buf.as_mut_ptr(), required);
        if written == 0 {
            return input.to_owned();
        }
        let len = (written as usize).saturating_sub(1).min(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }
}

/// Normalizes a Windows directory path for case- and slash-insensitive comparison.
pub fn normalize_path_key(raw: &str) -> String {
    let expanded = expand_env_vars(raw.trim());
    let replaced = expanded.replace('/', "\\");
    let is_unc = replaced.starts_with(r"\\");

    let mut collapsed = String::with_capacity(replaced.len());
    let mut prev_sep = false;
    for (idx, ch) in replaced.chars().enumerate() {
        if ch == '\\' {
            if is_unc && idx < 2 {
                collapsed.push('\\');
                prev_sep = true;
                continue;
            }
            if !prev_sep {
                collapsed.push('\\');
            }
            prev_sep = true;
        } else {
            collapsed.push(ch);
            prev_sep = false;
        }
    }

    let trimmed = if collapsed.len() > 3 {
        collapsed.trim_end_matches('\\')
    } else {
        collapsed.as_str()
    };
    trimmed.to_ascii_lowercase()
}

/// Computes a deterministic 64-bit FNV-1a hex digest for integrity checks.
pub fn fnv1a_hex(data: &[u8]) -> String {
    const OFFSET_BASIS: u64 = 0xcbf29ce484222325;
    const PRIME: u64 = 0x00000100000001B3;
    let mut hash = OFFSET_BASIS;
    for &byte in data {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(PRIME);
    }
    format!("{hash:016x}")
}

/// Broadcasts `WM_SETTINGCHANGE` so Explorer and newly opened shells pick up
/// environment changes immediately without rebooting.
pub fn broadcast_environment_change() {
    let env_wide = to_wide_null("Environment");
    let mut _result: usize = 0;
    unsafe {
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            env_wide.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            2_000,
            &mut _result,
        );
    }
}

/// Atomically replaces `dest` with `src` on Windows using `MoveFileExW`.
pub fn atomic_replace(src: &Path, dest: &Path) -> Result<()> {
    let src_w = to_wide_null(&src.to_string_lossy());
    let dest_w = to_wide_null(&dest.to_string_lossy());
    let ok = unsafe {
        MoveFileExW(
            src_w.as_ptr(),
            dest_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        return Err(Error::io_path(dest, std::io::Error::last_os_error()));
    }
    Ok(())
}

/// Launches `helper_exe` elevated via UAC (`ShellExecuteExW` with `runas`) and
/// waits for completion.
pub fn run_elevated_helper(helper_exe: &Path, op_file: &Path) -> Result<()> {
    let verb = to_wide_null("runas");
    let file = to_wide_null(&helper_exe.to_string_lossy());
    let params = to_wide_null(&format!("\"{}\"", op_file.to_string_lossy()));

    let mut sei: SHELLEXECUTEINFOW = unsafe { zeroed() };
    sei.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.hwnd = null_mut() as HWND;
    sei.lpVerb = verb.as_ptr();
    sei.lpFile = file.as_ptr();
    sei.lpParameters = params.as_ptr();
    sei.nShow = SW_HIDE;

    let launched = unsafe { ShellExecuteExW(&mut sei) };
    if launched == 0 {
        let code = unsafe { GetLastError() };
        if code == ERROR_CANCELLED {
            return Err(Error::ElevationCancelled);
        }
        return Err(Error::Io(std::io::Error::from_raw_os_error(code as i32)));
    }

    if sei.hProcess.is_null() {
        return Err(Error::ElevationFailed(1));
    }

    unsafe {
        WaitForSingleObject(sei.hProcess, INFINITE);
        let mut exit_code: u32 = 1;
        GetExitCodeProcess(sei.hProcess, &mut exit_code);
        CloseHandle(sei.hProcess);
        if exit_code != 0 {
            return Err(Error::ElevationFailed(exit_code));
        }
    }
    Ok(())
}

pub fn query_tray_status(pid_file: &Path) -> TrayStatus {
    let mutex_w = to_wide_null(TRAY_MUTEX_NAME);
    let handle = unsafe { OpenMutexW(SYNCHRONIZE, 0, mutex_w.as_ptr()) };
    if handle.is_null() {
        return TrayStatus {
            active: false,
            pid: None,
            working_set_bytes: None,
        };
    }
    unsafe {
        CloseHandle(handle);
    }

    let pid = fs::read_to_string(pid_file)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok());
    let working_set_bytes = pid.and_then(query_process_working_set);

    TrayStatus {
        active: true,
        pid,
        working_set_bytes,
    }
}

fn query_process_working_set(pid: u32) -> Option<u64> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut counters: PROCESS_MEMORY_COUNTERS_EX = zeroed();
        counters.cb = size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
        let ok = K32GetProcessMemoryInfo(
            handle,
            (&mut counters as *mut PROCESS_MEMORY_COUNTERS_EX).cast::<PROCESS_MEMORY_COUNTERS>(),
            counters.cb,
        );
        CloseHandle(handle);
        if ok != 0 {
            Some(counters.PrivateUsage as u64)
        } else {
            None
        }
    }
}

pub fn is_autostart_enabled() -> bool {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    hkcu.open_subkey_with_flags(RUN_SUBKEY, KEY_READ)
        .ok()
        .and_then(|k| k.get_value::<String, _>(RUN_VALUE_NAME).ok())
        .is_some()
}

pub fn set_autostart(tray_exe: &Path, enabled: bool) -> Result<()> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let key = hkcu
        .open_subkey_with_flags(RUN_SUBKEY, KEY_WRITE)
        .map_err(|e| Error::Registry(format!("open HKCU Run key: {e}")))?;
    if enabled {
        let cmd = format!("\"{}\"", tray_exe.to_string_lossy());
        key.set_value(RUN_VALUE_NAME, &cmd)
            .map_err(|e| Error::Registry(format!("set Run value: {e}")))?;
    } else {
        let _ = key.delete_value(RUN_VALUE_NAME);
    }
    Ok(())
}

/// Validates that a proposed System `PATH` still includes Windows' `System32`
/// directory before writing to `HKLM`.
pub fn contains_system32(raw_path: &str) -> bool {
    let sys_root = expand_env_vars("%SystemRoot%");
    let expected = normalize_path_key(&format!("{sys_root}\\system32"));
    split_path(raw_path)
        .iter()
        .any(|entry| normalize_path_key(entry) == expected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_slashes_case_and_trailing_backslash() {
        assert_eq!(
            normalize_path_key(r"C:\Program Files\\nodejs\"),
            r"c:\program files\nodejs"
        );
        assert_eq!(
            normalize_path_key(r"C:/Program Files/nodejs"),
            r"c:\program files\nodejs"
        );
        assert_eq!(normalize_path_key(r"C:\"), r"c:\");
    }

    #[test]
    fn splits_and_joins_cleanly() {
        let parts = split_path("C:\\A;;C:\\B; ;C:\\C");
        assert_eq!(parts, vec!["C:\\A", "C:\\B", "C:\\C"]);
        assert_eq!(join_path(&parts), "C:\\A;C:\\B;C:\\C");
    }

    #[test]
    fn validates_system32_presence() {
        assert!(contains_system32(r"C:\Windows\System32;C:\Tools"));
        assert!(contains_system32(r"%SystemRoot%\system32;C:\Tools"));
        assert!(!contains_system32(r"C:\Tools;D:\Bin"));
    }
}
