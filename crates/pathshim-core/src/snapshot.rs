use std::fs;
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::manifest::write_atomic;
use crate::paths::AppPaths;
use crate::registry::{fnv1a_hex, read_system_path, read_user_path};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub id: String,
    pub created_at: DateTime<Utc>,
    pub reason: String,
    pub system_path: String,
    pub user_path: String,
    pub checksum: String,
}

impl Snapshot {
    pub fn compute_checksum(system_path: &str, user_path: &str) -> String {
        let mut payload = Vec::with_capacity(system_path.len() + user_path.len() + 1);
        payload.extend_from_slice(system_path.as_bytes());
        payload.push(0x1F);
        payload.extend_from_slice(user_path.as_bytes());
        fnv1a_hex(&payload)
    }

    pub fn verify(&self) -> bool {
        self.checksum == Self::compute_checksum(&self.system_path, &self.user_path)
    }
}

pub fn create_live_snapshot(paths: &AppPaths, reason: impl Into<String>) -> Result<Snapshot> {
    let system_path = read_system_path()?;
    let user_path = read_user_path()?;
    create_snapshot(paths, reason, system_path, user_path)
}

pub fn create_snapshot(
    paths: &AppPaths,
    reason: impl Into<String>,
    system_path: String,
    user_path: String,
) -> Result<Snapshot> {
    paths.ensure_dirs()?;
    let now = Utc::now();
    let base_id = now.format("%Y%m%d-%H%M%S").to_string();
    let mut id = base_id.clone();
    let mut seq = 1u32;
    while paths.snapshots_dir.join(format!("{id}.json")).exists() {
        id = format!("{base_id}-{seq:02}");
        seq += 1;
    }

    let checksum = Snapshot::compute_checksum(&system_path, &user_path);
    let snap = Snapshot {
        id: id.clone(),
        created_at: now,
        reason: reason.into(),
        system_path,
        user_path,
        checksum,
    };

    let snap_path = paths.snapshots_dir.join(format!("{id}.json"));
    let json = serde_json::to_vec_pretty(&snap)?;
    write_atomic(&snap_path, &json, false)?;

    // Always keep a zero-dependency PowerShell recovery script pointing at the
    // latest pre-modification state so PATH can be restored even if PathShim is
    // uninstalled or deleted.
    write_emergency_restore_script(paths, &snap)?;

    Ok(snap)
}

pub fn list_snapshots(paths: &AppPaths) -> Result<Vec<Snapshot>> {
    if !paths.snapshots_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(&paths.snapshots_dir)
        .map_err(|e| Error::io_path(&paths.snapshots_dir, e))?
        .flatten()
    {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if let Ok(raw) = fs::read_to_string(&p)
            && let Ok(snap) = serde_json::from_str::<Snapshot>(&raw)
        {
            out.push(snap);
        }
    }
    out.sort_by_key(|a| std::cmp::Reverse(a.created_at));
    Ok(out)
}

pub fn load_snapshot(paths: &AppPaths, id: &str) -> Result<Snapshot> {
    if !is_valid_snapshot_id(id) {
        return Err(Error::InvalidOperation(format!(
            "invalid snapshot id `{id}`"
        )));
    }
    let p = snapshot_file(paths, id);
    let raw = fs::read_to_string(&p).map_err(|e| Error::io_path(&p, e))?;
    let snap: Snapshot = serde_json::from_str(&raw)?;
    if !snap.verify() {
        return Err(Error::CorruptSnapshot(id.to_owned()));
    }
    Ok(snap)
}

fn is_valid_snapshot_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn snapshot_file(paths: &AppPaths, id: &str) -> PathBuf {
    paths.snapshots_dir.join(format!("{id}.json"))
}

fn write_emergency_restore_script(paths: &AppPaths, snap: &Snapshot) -> Result<()> {
    let usr_b64 = base64_encode(snap.user_path.as_bytes());
    let sys_b64 = base64_encode(snap.system_path.as_bytes());
    let safe_reason: String = snap
        .reason
        .chars()
        .map(|c| match c {
            '\r' | '\n' | '\u{2028}' | '\u{2029}' | '\0' => ' ',
            other => other,
        })
        .collect();

    let script = format!(
        r#"#Requires -Version 5.1
# PathShim Emergency PATH Recovery Script
# Snapshot ID : {id}
# Created UTC : {ts}
# Reason      : {safe_reason}
#
# Uses .NET Registry APIs directly (ExpandString) instead of setx so long PATH
# values (>1024 / >2047 characters) are restored without truncation.

$ErrorActionPreference = 'Stop'

$UserPath   = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{usr_b64}'))
$SystemPath = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{sys_b64}'))

function Broadcast-EnvironmentChange {{
    Add-Type -Namespace Win32 -Name NativeMethods -MemberDefinition @'
        [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        public static extern IntPtr SendMessageTimeout(
            IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam,
            uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);
'@ -ErrorAction SilentlyContinue
    $out = [UIntPtr]::Zero
    [void][Win32.NativeMethods]::SendMessageTimeout(
        [IntPtr]0xffff, 0x001A, [UIntPtr]::Zero, 'Environment', 2, 2000, [ref]$out
    )
}}

$userKey = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
if ($null -eq $userKey) {{ throw 'Failed to open or create HKCU\Environment' }}
$userKey.SetValue('Path', $UserPath, [Microsoft.Win32.RegistryValueKind]::ExpandString)
$userKey.Close()
Write-Host "Restored User PATH ($($UserPath.Length) chars)." -ForegroundColor Green

$principal = New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent()
)
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {{
    $sysKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(
        'SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $true
    )
    if ($null -eq $sysKey) {{ throw 'Failed to open HKLM Environment key' }}
    $sysKey.SetValue('Path', $SystemPath, [Microsoft.Win32.RegistryValueKind]::ExpandString)
    $sysKey.Close()
    Write-Host "Restored System PATH ($($SystemPath.Length) chars)." -ForegroundColor Green
}} else {{
    Write-Host 'Re-run this script as Administrator to also restore System PATH.' -ForegroundColor Yellow
}}

Broadcast-EnvironmentChange
Write-Host 'Done. Open a new terminal to verify PATH.' -ForegroundColor Cyan
"#,
        id = snap.id,
        ts = snap.created_at.to_rfc3339(),
    );

    // Prepend UTF-8 BOM so Windows PowerShell 5.1 parses the script as UTF-8.
    let mut with_bom = Vec::with_capacity(3 + script.len());
    with_bom.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
    with_bom.extend_from_slice(script.as_bytes());
    write_atomic(&paths.restore_script_path, &with_bom, false)
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
        out.push(TABLE[(n & 63) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
        out.push('=');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_verifies_and_generates_bom_base64_restore_script() {
        let base = std::env::temp_dir().join(format!("pathshim_snap_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let paths = AppPaths::from_roots(base.join("data"), base.join("recovery"));

        let snap = create_snapshot(
            &paths,
            "unit test\r\ninjection",
            r"C:\Windows\System32;C:\Tools".to_owned(),
            r"C:\Users\José\O’Connor\.cargo\bin".to_owned(),
        )
        .unwrap();

        assert!(snap.verify());
        let loaded = load_snapshot(&paths, &snap.id).unwrap();
        assert_eq!(loaded.system_path, snap.system_path);
        assert!(paths.restore_script_path.is_file());

        let raw_bytes = fs::read(&paths.restore_script_path).unwrap();
        assert_eq!(&raw_bytes[..3], &[0xEF, 0xBB, 0xBF]);
        let script = std::str::from_utf8(&raw_bytes[3..]).unwrap();
        assert!(script.contains("RegistryValueKind]::ExpandString"));
        assert!(script.contains("FromBase64String"));
        assert!(!script.contains("O’Connor"));

        assert!(load_snapshot(&paths, r"..\evil").is_err());

        let _ = fs::remove_dir_all(&base);
    }
}
