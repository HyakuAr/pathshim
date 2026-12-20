use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::paths::AppPaths;
use crate::registry::{
    PathScope, expand_env_vars, normalize_path_key, read_system_path, read_user_path, split_path,
};

pub const PATH_SOFT_LIMIT: usize = 2_047;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntryCategory {
    OsProtected,
    DllOnly,
    SharedDlls,
    SafeToMerge,
    Duplicate,
    AlreadyManaged,
    Empty,
    Missing,
    ManagedShims,
}

impl EntryCategory {
    pub fn is_locked(self) -> bool {
        matches!(self, Self::OsProtected | Self::DllOnly | Self::ManagedShims)
    }

    pub fn is_default_mergeable(self) -> bool {
        matches!(
            self,
            Self::SafeToMerge
                | Self::Duplicate
                | Self::AlreadyManaged
                | Self::Empty
                | Self::Missing
        )
    }

    pub fn is_protected_group(self) -> bool {
        matches!(
            self,
            Self::OsProtected | Self::DllOnly | Self::SharedDlls | Self::ManagedShims
        )
    }

    pub fn is_duplicate_or_dead(self) -> bool {
        matches!(
            self,
            Self::Duplicate | Self::AlreadyManaged | Self::Empty | Self::Missing
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TargetKind {
    Exe,
    Cmd,
    Ps1,
}

impl TargetKind {
    pub fn as_index_tag(self) -> &'static str {
        match self {
            Self::Exe => "exe",
            Self::Cmd => "cmd",
            Self::Ps1 => "ps1",
        }
    }

    pub fn from_extension(ext: &str) -> Option<Self> {
        match ext.to_ascii_lowercase().as_str() {
            "exe" | "com" => Some(Self::Exe),
            "cmd" | "bat" => Some(Self::Cmd),
            "ps1" => Some(Self::Ps1),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredTarget {
    pub name: String,
    pub kind: TargetKind,
    pub path: PathBuf,
}

#[derive(Debug, Clone)]
pub struct PathEntryInfo {
    pub id: usize,
    pub raw: String,
    pub expanded: PathBuf,
    pub normalized_key: String,
    pub scope: PathScope,
    pub char_cost: usize,
    pub exe_count: usize,
    pub script_count: usize,
    pub ps1_count: usize,
    pub dll_count: usize,
    pub duplicate_count: usize,
    pub is_cross_scope_duplicate: bool,
    pub category: EntryCategory,
}

#[derive(Debug, Clone)]
pub struct ScanReport {
    pub system_raw: String,
    pub user_raw: String,
    pub system_chars: usize,
    pub user_chars: usize,
    pub entries: Vec<PathEntryInfo>,
}

impl ScanReport {
    pub fn total_count(&self) -> usize {
        self.entries.len()
    }

    pub fn safe_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.category == EntryCategory::SafeToMerge)
            .count()
    }

    pub fn duplicate_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.category.is_duplicate_or_dead())
            .count()
    }

    pub fn protected_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.category.is_protected_group())
            .count()
    }

    pub fn safe_chars_savable(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.category.is_default_mergeable())
            .map(|e| e.char_cost)
            .sum()
    }
}

pub fn scan_live_path(paths: &AppPaths) -> Result<ScanReport> {
    let system_raw = read_system_path()?;
    let user_raw = read_user_path()?;
    let managed_keys = crate::manifest::Manifest::load(paths)
        .map(|m| {
            m.watched_folders()
                .iter()
                .map(|p| normalize_path_key(&p.to_string_lossy()))
                .collect::<HashSet<_>>()
        })
        .unwrap_or_default();
    Ok(scan_raw_paths_with_managed(
        &system_raw,
        &user_raw,
        &paths.shims_dir,
        &managed_keys,
    ))
}

pub fn scan_raw_paths(system_raw: &str, user_raw: &str, shims_dir: &Path) -> ScanReport {
    scan_raw_paths_with_managed(system_raw, user_raw, shims_dir, &HashSet::new())
}

pub fn scan_raw_paths_with_managed(
    system_raw: &str,
    user_raw: &str,
    shims_dir: &Path,
    managed_folder_keys: &HashSet<String>,
) -> ScanReport {
    let system_entries = split_path(system_raw);
    let user_entries = split_path(user_raw);

    let shims_key = normalize_path_key(&shims_dir.to_string_lossy());
    let protected_roots = build_os_protected_keys();

    // Count occurrences of every normalized path per scope so redundant copies
    // can be presented cleanly and deduplicated safely.
    let mut occ_counts: HashMap<(PathScope, String), usize> = HashMap::new();
    let mut cross_scope_seen: HashSet<String> = HashSet::new();

    for entry in &system_entries {
        let key = normalize_path_key(entry);
        *occ_counts
            .entry((PathScope::System, key.clone()))
            .or_insert(0) += 1;
        cross_scope_seen.insert(key);
    }
    for entry in &user_entries {
        let key = normalize_path_key(entry);
        *occ_counts.entry((PathScope::User, key)).or_insert(0) += 1;
    }

    let mut entries = Vec::new();
    let mut emitted_keys: HashSet<(PathScope, String)> = HashSet::new();
    let mut next_id = 0usize;

    let all_raw = system_entries
        .iter()
        .map(|s| (PathScope::System, s.as_str()))
        .chain(user_entries.iter().map(|s| (PathScope::User, s.as_str())));

    for (scope, raw) in all_raw {
        let key = normalize_path_key(raw);
        if !emitted_keys.insert((scope, key.clone())) {
            continue;
        }

        let count_in_scope = occ_counts.get(&(scope, key.clone())).copied().unwrap_or(1);
        let duplicated_from_system = scope == PathScope::User && cross_scope_seen.contains(&key);

        let expanded_str = expand_env_vars(raw);
        let has_unresolved_var = has_unexpanded_env_var(&expanded_str);
        let expanded = PathBuf::from(&expanded_str);
        let inspection = inspect_directory(&expanded);

        if duplicated_from_system {
            entries.push(PathEntryInfo {
                id: next_id,
                raw: raw.to_owned(),
                expanded,
                normalized_key: key,
                scope,
                char_cost: count_in_scope * (raw.len() + 1),
                exe_count: inspection.exe_count,
                script_count: inspection.script_count,
                ps1_count: inspection.ps1_count,
                dll_count: inspection.dll_count,
                duplicate_count: count_in_scope + 1,
                is_cross_scope_duplicate: true,
                category: EntryCategory::Duplicate,
            });
            next_id += 1;
            continue;
        }

        // Emit a dedicated cleanup row for redundant duplicates when an entry
        // appears multiple times in the same scope.
        if count_in_scope > 1 {
            let extra = count_in_scope - 1;
            entries.push(PathEntryInfo {
                id: next_id,
                raw: raw.to_owned(),
                expanded: expanded.clone(),
                normalized_key: key.clone(),
                scope,
                char_cost: extra * (raw.len() + 1),
                exe_count: inspection.exe_count,
                script_count: inspection.script_count,
                ps1_count: inspection.ps1_count,
                dll_count: inspection.dll_count,
                duplicate_count: count_in_scope,
                is_cross_scope_duplicate: false,
                category: EntryCategory::Duplicate,
            });
            next_id += 1;
        }

        let category = classify_entry(
            &key,
            &shims_key,
            &protected_roots,
            managed_folder_keys,
            &inspection,
            has_unresolved_var,
        );
        entries.push(PathEntryInfo {
            id: next_id,
            raw: raw.to_owned(),
            expanded,
            normalized_key: key,
            scope,
            char_cost: raw.len() + 1,
            exe_count: inspection.exe_count,
            script_count: inspection.script_count,
            ps1_count: inspection.ps1_count,
            dll_count: inspection.dll_count,
            duplicate_count: 1,
            is_cross_scope_duplicate: false,
            category,
        });
        next_id += 1;
    }

    ScanReport {
        system_chars: system_raw.len(),
        user_chars: user_raw.len(),
        system_raw: system_raw.to_owned(),
        user_raw: user_raw.to_owned(),
        entries,
    }
}

#[derive(Debug, Default)]
struct DirInspection {
    exists: bool,
    readable: bool,
    exe_count: usize,
    script_count: usize,
    ps1_count: usize,
    dll_count: usize,
}

fn inspect_directory(dir: &Path) -> DirInspection {
    if !dir.is_dir() {
        return DirInspection::default();
    }
    let mut info = DirInspection {
        exists: true,
        readable: false,
        ..Default::default()
    };

    let Ok(read_dir) = fs::read_dir(dir) else {
        return info;
    };
    info.readable = true;

    for entry in read_dir.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        match ext.to_ascii_lowercase().as_str() {
            "exe" | "com" => info.exe_count += 1,
            "cmd" | "bat" => info.script_count += 1,
            "ps1" => info.ps1_count += 1,
            "dll" => info.dll_count += 1,
            _ => {}
        }
    }

    info
}

fn classify_entry(
    key: &str,
    shims_key: &str,
    protected_roots: &[String],
    managed_folder_keys: &HashSet<String>,
    info: &DirInspection,
    has_unresolved_var: bool,
) -> EntryCategory {
    if key == shims_key {
        return EntryCategory::ManagedShims;
    }
    if protected_roots
        .iter()
        .any(|p| key == p || key.starts_with(&format!("{p}\\")))
    {
        return EntryCategory::OsProtected;
    }
    if managed_folder_keys.contains(key) {
        return EntryCategory::AlreadyManaged;
    }
    if !info.exists {
        // Keep unexpanded %VAR% entries locked so optional/session variables are never pruned.
        return if has_unresolved_var {
            EntryCategory::OsProtected
        } else {
            EntryCategory::Missing
        };
    }
    if !info.readable {
        return EntryCategory::OsProtected;
    }

    let runnable = info.exe_count + info.script_count + info.ps1_count;
    if runnable == 0 {
        return if info.dll_count > 0 {
            EntryCategory::DllOnly
        } else {
            EntryCategory::Empty
        };
    }

    if info.dll_count >= 10 || looks_like_shared_runtime_dir(key, info.dll_count) {
        return EntryCategory::SharedDlls;
    }

    EntryCategory::SafeToMerge
}

fn build_os_protected_keys() -> Vec<String> {
    let mut roots = Vec::new();
    let sys_root = expand_env_vars("%SystemRoot%");
    for suffix in [
        "",
        r"\system32",
        r"\system32\wbem",
        r"\system32\windowspowershell",
        r"\system32\openssh",
    ] {
        roots.push(normalize_path_key(&format!("{sys_root}{suffix}")));
    }
    let local_app = expand_env_vars("%LOCALAPPDATA%");
    if !local_app.contains('%') {
        roots.push(normalize_path_key(&format!(
            r"{local_app}\Microsoft\WindowsApps"
        )));
    }
    let prog_files = expand_env_vars("%ProgramFiles%");
    if !prog_files.contains('%') {
        roots.push(normalize_path_key(&format!(r"{prog_files}\WSL")));
    }
    roots
}

fn looks_like_shared_runtime_dir(key: &str, dll_count: usize) -> bool {
    if dll_count == 0 {
        return false;
    }
    const SHARED_RUNTIME_MARKERS: &[&str] = &[
        "\\msys64\\",
        "\\mingw",
        "\\ucrt64\\",
        "\\vulkansdk\\",
        "\\cuda\\",
        "\\windows kits\\",
        "\\vc\\tools\\msvc\\",
        "\\jdk",
        "\\zulu",
        "\\dotnet",
        "\\wireshark",
    ];
    SHARED_RUNTIME_MARKERS.iter().any(|m| key.contains(m))
}

/// Discovers shim-eligible executables in a directory. When both `foo.exe` and
/// `foo.cmd` exist in the same folder, `.exe` takes precedence over `.cmd`/`.bat`,
/// which takes precedence over `.ps1`.
pub fn discover_targets_in_dir(dir: &Path) -> Vec<DiscoveredTarget> {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return Vec::new();
    };

    let mut best_by_name: HashMap<String, DiscoveredTarget> = HashMap::new();

    for entry in read_dir.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        let Some(kind) = TargetKind::from_extension(ext) else {
            continue;
        };
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let key = stem.to_lowercase();
        if key.is_empty() || key.starts_with('.') {
            continue;
        }

        let replace = match best_by_name.get(&key) {
            None => true,
            Some(existing) => kind_rank(kind) < kind_rank(existing.kind),
        };
        if replace {
            best_by_name.insert(
                key,
                DiscoveredTarget {
                    name: stem.to_owned(),
                    kind,
                    path,
                },
            );
        }
    }

    let mut targets: Vec<_> = best_by_name.into_values().collect();
    targets.sort_by_key(|a| a.name.to_ascii_lowercase());
    targets
}

fn has_unexpanded_env_var(expanded: &str) -> bool {
    let bytes = expanded.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if let Some(rel_end) = bytes[i + 1..].iter().position(|&b| b == b'%') {
                if rel_end > 0 {
                    return true;
                }
                i += 2;
                continue;
            }
            break;
        }
        i += 1;
    }
    false
}

fn kind_rank(kind: TargetKind) -> u8 {
    match kind {
        TargetKind::Exe => 0,
        TargetKind::Cmd => 1,
        TargetKind::Ps1 => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;

    #[test]
    fn classifies_dll_only_safe_empty_and_duplicates() {
        let base = std::env::temp_dir().join(format!("pathshim_scan_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        let dll_dir = base.join("cuda_dlls");
        let cli_dir = base.join("my_cli");
        let empty_dir = base.join("empty_dir");
        let shims_dir = base.join("shims");
        fs::create_dir_all(&dll_dir).unwrap();
        fs::create_dir_all(&cli_dir).unwrap();
        fs::create_dir_all(&empty_dir).unwrap();
        fs::create_dir_all(&shims_dir).unwrap();

        File::create(dll_dir.join("cublas64.dll")).unwrap();
        File::create(cli_dir.join("tool.exe")).unwrap();
        File::create(cli_dir.join("helper.cmd")).unwrap();

        let sys_raw = format!(
            "{};{};{};{}",
            dll_dir.display(),
            cli_dir.display(),
            cli_dir.display(),
            empty_dir.display()
        );
        let report = scan_raw_paths(&sys_raw, "", &shims_dir);

        assert!(
            report
                .entries
                .iter()
                .any(|e| e.expanded == dll_dir && e.category == EntryCategory::DllOnly)
        );
        assert!(
            report
                .entries
                .iter()
                .any(|e| e.expanded == cli_dir && e.category == EntryCategory::Duplicate)
        );
        assert!(
            report
                .entries
                .iter()
                .any(|e| e.expanded == cli_dir && e.category == EntryCategory::SafeToMerge)
        );
        assert!(
            report
                .entries
                .iter()
                .any(|e| e.expanded == empty_dir && e.category == EntryCategory::Empty)
        );

        let _ = fs::remove_dir_all(&base);
    }
}
