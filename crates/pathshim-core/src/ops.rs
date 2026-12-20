use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::manifest::{Manifest, SourceKind};
use crate::paths::{AppPaths, sibling_exe};
use crate::registry::{
    PathScope, contains_system32, fnv1a_hex, join_path, normalize_path_key, read_system_path,
    read_user_path, run_elevated_helper, split_path, write_user_path,
};
use crate::scanner::{EntryCategory, PathEntryInfo};
use crate::shim_mgr::{SyncReport, sync_shims};
use crate::snapshot::{Snapshot, create_snapshot, load_snapshot};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElevationRequest {
    pub expected_system_hash: String,
    pub new_system_path: String,
    pub snapshot_id: String,
}

#[derive(Debug, Clone)]
pub struct MergeOutcome {
    pub snapshot: Snapshot,
    pub sync: SyncReport,
    pub system_chars_saved: usize,
    pub user_chars_saved: usize,
    pub merged_count: usize,
}

/// Merges the selected PATH scanner entries into PathShim.
///
/// Order of operations guarantees zero downtime and safe rollback:
/// 1. Snapshot current System and User PATH + write `EMERGENCY_RESTORE.ps1`.
/// 2. Add non-duplicate folders to `manifest.json` and sync shims on disk.
/// 3. Update User PATH (non-admin) with `<shims_dir>` prepended.
/// 4. If System PATH changed, invoke `pathshim-elevate.exe` via UAC.
///    If the user cancels UAC, rollback manifest and User PATH changes cleanly.
pub fn merge_selected_entries(
    paths: &AppPaths,
    selected: &[PathEntryInfo],
) -> Result<MergeOutcome> {
    if selected.is_empty() {
        return Err(Error::InvalidOperation("no entries selected".into()));
    }

    let current_sys = read_system_path()?;
    let current_usr = read_user_path()?;

    let snapshot = create_snapshot(
        paths,
        format!("merge {} PATH entries", selected.len()),
        current_sys.clone(),
        current_usr.clone(),
    )?;

    let previous_manifest = Manifest::load(paths)?;
    let mut manifest = previous_manifest.clone();

    let mut dedup_sys_keys: HashSet<String> = HashSet::new();
    let mut dedup_usr_keys: HashSet<String> = HashSet::new();
    let mut remove_sys_keys: HashSet<String> = HashSet::new();
    let mut remove_usr_keys: HashSet<String> = HashSet::new();
    let mut added_any_shims = false;

    for entry in selected {
        if entry.category.is_locked() {
            continue;
        }
        match entry.category {
            EntryCategory::Duplicate => match entry.scope {
                PathScope::System => {
                    dedup_sys_keys.insert(entry.normalized_key.clone());
                }
                PathScope::User => {
                    dedup_usr_keys.insert(entry.normalized_key.clone());
                }
            },
            EntryCategory::Empty | EntryCategory::Missing => match entry.scope {
                PathScope::System => {
                    remove_sys_keys.insert(entry.normalized_key.clone());
                }
                PathScope::User => {
                    remove_usr_keys.insert(entry.normalized_key.clone());
                }
            },
            EntryCategory::SafeToMerge | EntryCategory::SharedDlls => {
                if entry.expanded.is_dir() {
                    manifest.add_source(
                        entry.expanded.clone(),
                        SourceKind::Folder,
                        Some(entry.scope),
                    );
                    added_any_shims = true;
                }
                match entry.scope {
                    PathScope::System => {
                        remove_sys_keys.insert(entry.normalized_key.clone());
                    }
                    PathScope::User => {
                        remove_usr_keys.insert(entry.normalized_key.clone());
                    }
                }
            }
            EntryCategory::OsProtected | EntryCategory::DllOnly | EntryCategory::ManagedShims => {}
        }
    }

    let new_sys = transform_path_entries(&current_sys, &dedup_sys_keys, &remove_sys_keys, None);
    let shims_to_ensure = added_any_shims.then_some(paths.shims_dir.as_path());
    let new_usr = transform_path_entries(
        &current_usr,
        &dedup_usr_keys,
        &remove_usr_keys,
        shims_to_ensure,
    );

    if new_sys != current_sys && !contains_system32(&new_sys) {
        return Err(Error::InvalidOperation(
            "refusing to write System PATH without System32".into(),
        ));
    }

    // Create shims on disk before removing any directory from PATH.
    let sync = sync_shims(paths, &mut manifest)?;

    // Apply elevated System PATH update first so if the user cancels UAC we
    // haven't modified User PATH yet and can roll back manifest cleanly.
    if new_sys != current_sys
        && let Err(err) = apply_system_path_elevated(&current_sys, &new_sys, &snapshot.id)
    {
        let mut rollback = previous_manifest;
        let _ = sync_shims(paths, &mut rollback);
        return Err(err);
    }

    if new_usr != current_usr {
        write_user_path(&new_usr)?;
    }

    Ok(MergeOutcome {
        snapshot,
        sync,
        system_chars_saved: current_sys.len().saturating_sub(new_sys.len()),
        user_chars_saved: current_usr.len().saturating_sub(new_usr.len()),
        merged_count: selected.len(),
    })
}

/// Adds a user-selected binary or folder directly to PathShim without touching
/// System PATH, ensuring the shims directory is registered in User PATH.
pub fn add_manual_source(paths: &AppPaths, target: PathBuf) -> Result<SyncReport> {
    let kind = if target.is_dir() {
        SourceKind::Folder
    } else if target.is_file() {
        SourceKind::Binary
    } else {
        return Err(Error::InvalidOperation(format!(
            "path does not exist: {}",
            target.display()
        )));
    };

    let mut manifest = Manifest::load(paths)?;
    manifest.add_source(target, kind, None);
    let sync = sync_shims(paths, &mut manifest)?;

    ensure_shims_in_user_path(paths)?;
    Ok(sync)
}

/// Removes a managed source from PathShim. When `restore_to_path` is true and
/// the source originally came from System or User PATH, it is restored there.
pub fn remove_managed_source(
    paths: &AppPaths,
    source_path: &Path,
    restore_to_path: bool,
) -> Result<SyncReport> {
    let mut manifest = Manifest::load(paths)?;
    let removed = manifest
        .remove_source_by_path(source_path)
        .ok_or_else(|| Error::InvalidOperation("source not found in manifest".into()))?;

    if restore_to_path && let Some(scope) = removed.original_scope {
        let current_sys = read_system_path()?;
        let current_usr = read_user_path()?;
        let snapshot = create_snapshot(
            paths,
            format!("unmerge {}", removed.path.display()),
            current_sys.clone(),
            current_usr.clone(),
        )?;

        let path_str = removed.path.to_string_lossy().to_string();
        match scope {
            PathScope::User => {
                let updated = append_entry_if_missing(&current_usr, &path_str);
                if updated != current_usr {
                    write_user_path(&updated)?;
                }
            }
            PathScope::System => {
                let updated = append_entry_if_missing(&current_sys, &path_str);
                if updated != current_sys {
                    apply_system_path_elevated(&current_sys, &updated, &snapshot.id)?;
                }
            }
        }
    }

    sync_shims(paths, &mut manifest)
}

/// Restores both System and User PATH from a verified snapshot. Prompts UAC
/// only when System PATH differs from the snapshot.
pub fn restore_snapshot_by_id(paths: &AppPaths, snapshot_id: &str) -> Result<Snapshot> {
    let target = load_snapshot(paths, snapshot_id)?;
    let current_sys = read_system_path()?;
    let current_usr = read_user_path()?;

    // Save a safety checkpoint before rolling back so even a rollback is reversible.
    let pre = create_snapshot(
        paths,
        format!("before restore of {}", target.id),
        current_sys.clone(),
        current_usr.clone(),
    )?;

    if target.system_path != current_sys {
        if !contains_system32(&target.system_path) {
            return Err(Error::InvalidOperation(
                "snapshot System PATH does not contain System32".into(),
            ));
        }
        apply_system_path_elevated(&current_sys, &target.system_path, &pre.id)?;
    }

    if target.user_path != current_usr {
        write_user_path(&target.user_path)?;
    }

    Ok(target)
}

fn ensure_shims_in_user_path(paths: &AppPaths) -> Result<()> {
    let current_usr = read_user_path()?;
    let shims_str = paths.shims_dir.to_string_lossy().to_string();
    let updated = prepend_entry_if_missing(&current_usr, &shims_str);
    if updated != current_usr {
        let current_sys = read_system_path().unwrap_or_default();
        let _ = create_snapshot(
            paths,
            "register PathShim shims directory in User PATH",
            current_sys,
            current_usr,
        );
        write_user_path(&updated)?;
    }
    Ok(())
}

fn apply_system_path_elevated(current_sys: &str, new_sys: &str, snapshot_id: &str) -> Result<()> {
    let helper = sibling_exe("pathshim-elevate.exe").ok_or_else(|| {
        Error::InvalidOperation("pathshim-elevate.exe not found next to application".into())
    })?;

    let req = ElevationRequest {
        expected_system_hash: fnv1a_hex(current_sys.as_bytes()),
        new_system_path: new_sys.to_owned(),
        snapshot_id: snapshot_id.to_owned(),
    };
    let op_file = env::temp_dir().join(format!(
        "pathshim-elevate-{}-{}.json",
        std::process::id(),
        fnv1a_hex(new_sys.as_bytes())
    ));
    let payload = serde_json::to_vec(&req)?;
    fs::write(&op_file, payload).map_err(|e| Error::io_path(&op_file, e))?;

    let res = run_elevated_helper(&helper, &op_file);
    let _ = fs::remove_file(&op_file);
    res
}

fn transform_path_entries(
    raw: &str,
    dedup_keys: &HashSet<String>,
    remove_keys: &HashSet<String>,
    prepend_shims: Option<&Path>,
) -> String {
    let mut kept = Vec::new();
    let mut seen_dedup = HashSet::new();

    for entry in split_path(raw) {
        let key = normalize_path_key(&entry);
        if remove_keys.contains(&key) {
            continue;
        }
        if dedup_keys.contains(&key) && !seen_dedup.insert(key) {
            continue;
        }
        kept.push(entry);
    }

    if let Some(shims) = prepend_shims {
        let shims_str = shims.to_string_lossy().to_string();
        let shims_key = normalize_path_key(&shims_str);
        if !kept.iter().any(|e| normalize_path_key(e) == shims_key) {
            kept.insert(0, shims_str);
        }
    }

    join_path(&kept)
}

fn prepend_entry_if_missing(raw: &str, entry: &str) -> String {
    let key = normalize_path_key(entry);
    let mut items = split_path(raw);
    if !items.iter().any(|e| normalize_path_key(e) == key) {
        items.insert(0, entry.to_owned());
    }
    join_path(&items)
}

fn append_entry_if_missing(raw: &str, entry: &str) -> String {
    let key = normalize_path_key(entry);
    let mut items = split_path(raw);
    if !items.iter().any(|e| normalize_path_key(e) == key) {
        items.push(entry.to_owned());
    }
    join_path(&items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dedup_keeps_first_copy_and_remove_drops_all() {
        let raw = r"C:\Windows\System32;C:\App;C:\App;C:\App;C:\MergeMe";
        let mut dedup = HashSet::new();
        dedup.insert(normalize_path_key(r"C:\App"));
        let mut remove = HashSet::new();
        remove.insert(normalize_path_key(r"C:\MergeMe"));

        let out = transform_path_entries(raw, &dedup, &remove, Some(Path::new(r"C:\Shims")));
        assert_eq!(out, r"C:\Shims;C:\Windows\System32;C:\App");
    }
}
