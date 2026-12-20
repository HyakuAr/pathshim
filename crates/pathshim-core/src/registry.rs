use std::ffi::OsStr;
use std::fs;
use std::io::ErrorKind;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, GetLastError, HANDLE, HWND};
use windows_sys::Win32::Storage::FileSystem::{
    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW, SYNCHRONIZE,
};
use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows_sys::Win32::System::ProcessStatus::{
    K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
};
use windows_sys::Win32::System::Threading::{
    CreateMutexW, GetExitCodeProcess, INFINITE, OpenMutexW, OpenProcess,
    PROCESS_QUERY_LIMITED_INFORMATION, ReleaseMutex, WaitForSingleObject,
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
pub const STATE_MUTEX_NAME: &str = r"Local\PathShimStateMutex";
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
    pub private_bytes: Option<u64>,
}

/// Cross-process named mutex guard synchronizing reads/writes of `manifest.json`,
/// `.index`, and `<shims_dir>` between `pathshim-ui` and `pathshim-tray`.
pub struct StateLock {
    handle: HANDLE,
}

impl StateLock {
    pub fn acquire() -> Result<Self> {
        let name = to_wide_null(STATE_MUTEX_NAME);
        let handle = unsafe { CreateMutexW(null(), 0, name.as_ptr()) };
        if handle.is_null() {
            return Err(Error::Io(std::io::Error::last_os_error()));
        }
        // WAIT_OBJECT_0 (0) and WAIT_ABANDONED (0x80) both grant ownership.
        let wait = unsafe { WaitForSingleObject(handle, INFINITE) };
        if wait != 0 && wait != 0x0000_0080 {
            unsafe {
                CloseHandle(handle);
            }
            return Err(Error::Io(std::io::Error::last_os_error()));
        }
        Ok(Self { handle })
    }
}

impl Drop for StateLock {
    fn drop(&mut self) {
        unsafe {
            ReleaseMutex(self.handle);
            CloseHandle(self.handle);
        }
    }
}

pub fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

pub fn read_system_path() -> Result<String> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let key = hklm
        .open_subkey_with_flags(SYSTEM_ENV_SUBKEY, KEY_READ)
        .map_err(|e| Error::Registry(format!("open HKLM environment: {e}")))?;
    read_raw_reg_string(&key, "Path")?
        .ok_or_else(|| Error::Registry("HKLM Environment\\Path value not found".into()))
}

pub fn read_user_path() -> Result<String> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let key = match hkcu.open_subkey_with_flags(USER_ENV_SUBKEY, KEY_READ) {
        Ok(k) => k,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(String::new()),
        Err(e) => return Err(Error::Registry(format!("open HKCU environment: {e}"))),
    };
    Ok(read_raw_reg_string(&key, "Path")?.unwrap_or_default())
}

pub fn write_user_path(new_path: &str) -> Result<()> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let (key, _) = hkcu
        .create_subkey_with_flags(USER_ENV_SUBKEY, KEY_WRITE)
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

fn read_raw_reg_string(key: &RegKey, name: &str) -> Result<Option<String>> {
    let raw = match key.get_raw_value(name) {
        Ok(v) => v,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(Error::Registry(format!("read `{name}`: {e}"))),
    };
    if !raw.bytes.len().is_multiple_of(2) {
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
    Ok(Some(String::from_utf16_lossy(trimmed)))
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

/// Splits a Windows `PATH` string on `;` while respecting double-quoted entries
/// that may contain embedded semicolons.
pub fn split_path(raw: &str) -> Vec<String> {
    let mut entries = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;

    for ch in raw.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                current.push(ch);
            }
            ';' if !in_quotes => {
                let trimmed = current.trim();
                if !trimmed.is_empty() {
                    entries.push(trimmed.to_owned());
                }
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    let trimmed = current.trim();
    if !trimmed.is_empty() {
        entries.push(trimmed.to_owned());
    }
    entries
}

/// Strips matching surrounding double quotes from a Windows `PATH` entry.
pub fn strip_outer_quotes(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    }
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
    let unquoted = strip_outer_quotes(input);
    let wide = to_wide_null(unquoted);
    unsafe {
        let required = ExpandEnvironmentStringsW(wide.as_ptr(), null_mut(), 0);
        if required == 0 {
            return unquoted.to_owned();
        }
        let mut buf = vec![0u16; required as usize];
        let written = ExpandEnvironmentStringsW(wide.as_ptr(), buf.as_mut_ptr(), required);
        if written == 0 {
            return unquoted.to_owned();
        }
        let len = (written as usize).saturating_sub(1).min(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }
}

/// Normalizes a Windows directory path for case-, quote-, and slash-insensitive comparison.
pub fn normalize_path_key(raw: &str) -> String {
    let expanded = expand_env_vars(raw);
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
    trimmed.to_lowercase()
}

/// Computes a deterministic 64-bit FNV-1a hex digest.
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

/// Pure-Rust SHA-256 hex digest (FIPS 180-4) used to authenticate UAC payloads
/// across the elevation boundary without external crypto dependencies.
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64) * 8;
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write;
        let _ = write!(out, "{word:08x}");
    }
    out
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

/// Atomically replaces `dest` with `src` on Windows using `MoveFileExW`,
/// retrying briefly on transient sharing violations.
pub fn atomic_replace(src: &Path, dest: &Path) -> Result<()> {
    let src_w = to_wide_null(&src.to_string_lossy());
    let dest_w = to_wide_null(&dest.to_string_lossy());
    for attempt in 0..5 {
        let ok = unsafe {
            MoveFileExW(
                src_w.as_ptr(),
                dest_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok != 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if attempt < 4 && matches!(err.raw_os_error(), Some(5 | 32 | 33)) {
            thread::sleep(Duration::from_millis(25 * (attempt + 1)));
            continue;
        }
        return Err(Error::io_path(dest, err));
    }
    unreachable!()
}

/// Launches `helper_exe` elevated via UAC (`ShellExecuteExW` with `runas`),
/// passing both the payload path and its SHA-256 digest in the command line so
/// the elevated helper can reject any TOCTOU tampering during the UAC prompt.
pub fn run_elevated_helper(helper_exe: &Path, op_file: &Path, payload_sha256: &str) -> Result<()> {
    let verb = to_wide_null("runas");
    let file = to_wide_null(&helper_exe.to_string_lossy());
    let params = to_wide_null(&format!(
        "\"{}\" {}",
        op_file.to_string_lossy(),
        payload_sha256
    ));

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
            private_bytes: None,
        };
    }
    unsafe {
        CloseHandle(handle);
    }

    let pid = fs::read_to_string(pid_file)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok());
    let private_bytes = pid.and_then(query_process_private_bytes);

    TrayStatus {
        active: true,
        pid,
        private_bytes,
    }
}

fn query_process_private_bytes(pid: u32) -> Option<u64> {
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
    let (key, _) = hkcu
        .create_subkey_with_flags(RUN_SUBKEY, KEY_WRITE)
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
    if raw_path.contains(['\0', '\r', '\n']) {
        return false;
    }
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
    fn normalizes_slashes_quotes_case_and_trailing_backslash() {
        assert_eq!(
            normalize_path_key(r#""C:\Program Files\\nodejs\""#),
            r"c:\program files\nodejs"
        );
        assert_eq!(
            normalize_path_key(r"C:/Program Files/nodejs"),
            r"c:\program files\nodejs"
        );
        assert_eq!(normalize_path_key(r"C:\"), r"c:\");
    }

    #[test]
    fn splits_quoted_semicolons_and_joins_cleanly() {
        let parts = split_path(r#"C:\A;;"C:\Dir;With;Semi";C:\C"#);
        assert_eq!(parts, vec![r"C:\A", r#""C:\Dir;With;Semi""#, r"C:\C"]);
        assert_eq!(join_path(&parts), r#"C:\A;"C:\Dir;With;Semi";C:\C"#);
    }

    #[test]
    fn validates_system32_and_rejects_nul_bypass() {
        assert!(contains_system32(r"C:\Windows\System32;C:\Tools"));
        assert!(contains_system32(r#""%SystemRoot%\system32";C:\Tools"#));
        assert!(!contains_system32(r"C:\Tools;D:\Bin"));
        assert!(!contains_system32("C:\\Tools\0;C:\\Windows\\System32"));
    }

    #[test]
    fn sha256_matches_standard_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
