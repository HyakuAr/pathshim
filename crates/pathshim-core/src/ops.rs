use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::manifest::{Manifest, SourceKind};
use crate::paths::{AppPaths, sibling_exe};
use crate::registry::{
    PathScope, StateLock, contains_system32, fnv1a_hex, join_path, normalize_path_key,
    read_system_path, read_user_path, run_elevated_helper, sha256_hex, split_path, write_user_path,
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
/// 3. If System PATH changed, invoke `pathshim-elevate.exe` via UAC first;
///    if cancelled, roll back manifest and shims cleanly before touching User PATH.
/// 4. Re-read User PATH and apply User PATH updates with `<shims_dir>` prepended.
pub fn merge_selected_entries(
    paths: &AppPaths,
    selected: &[PathEntryInfo],
) -> Result<MergeOutcome> {
    if selected.is_empty() {
        return Err(Error::InvalidOperation("no entries selected".into()));
    }

    let _lock = StateLock::acquire()?;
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
            EntryCategory::Duplicate => {
                if entry.is_cross_scope_duplicate {
                    remove_usr_keys.insert(entry.normalized_key.clone());
                } else {
                    match entry.scope {
                        PathScope::System => {
                            dedup_sys_keys.insert(entry.normalized_key.clone());
                        }
                        PathScope::User => {
                            dedup_usr_keys.insert(entry.normalized_key.clone());
                        }
                    }
                }
            }
            EntryCategory::Empty | EntryCategory::Missing | EntryCategory::AlreadyManaged => {
                match entry.scope {
                    PathScope::System => {
                        remove_sys_keys.insert(entry.normalized_key.clone());
                    }
                    PathScope::User => {
                        remove_usr_keys.insert(entry.normalized_key.clone());
                    }
                }
            }
            EntryCategory::SafeToMerge | EntryCategory::SharedDlls => {
                // Verify directory is still accessible before removing it from PATH.
                if !entry.expanded.is_dir() {
                    continue;
                }
                manifest.add_source_with_raw(
                    entry.expanded.clone(),
                    SourceKind::Folder,
                    Some(entry.scope),
                    Some(entry.raw.clone()),
                );
                added_any_shims = true;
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
    if new_sys != current_sys && !contains_system32(&new_sys) {
        return Err(Error::InvalidOperation(
            "refusing to write System PATH without System32".into(),
        ));
    }

    // Create shims on disk before removing any directory from PATH.
    let sync = sync_shims(paths, &mut manifest)?;

    // Apply elevated System PATH update first so if the user cancels UAC we
    // haven't modified User PATH yet and can roll back manifest cleanly.
    let mut system_changed = false;
    if new_sys != current_sys {
        if let Err(err) = apply_system_path_elevated(paths, &current_sys, &new_sys, &snapshot.id) {
            let mut rollback = previous_manifest;
            let _ = sync_shims(paths, &mut rollback);
            return Err(err);
        }
        system_changed = true;
    }

    // Re-read User PATH after the potentially long UAC prompt to avoid clobbering
    // concurrent edits from other processes.
    let latest_usr = read_user_path()?;
    let shims_to_ensure = added_any_shims.then_some(paths.shims_dir.as_path());
    let new_usr = transform_path_entries(
        &latest_usr,
        &dedup_usr_keys,
        &remove_usr_keys,
        shims_to_ensure,
    );

    if new_usr != latest_usr
        && let Err(err) = write_user_path(&new_usr)
    {
        if system_changed {
            return Err(Error::InvalidOperation(format!(
                "System PATH updated, but User PATH write failed ({err}). Restore snapshot {} or run EMERGENCY_RESTORE.ps1.",
                snapshot.id
            )));
        }
        let mut rollback = previous_manifest;
        let _ = sync_shims(paths, &mut rollback);
        return Err(err);
    }

    Ok(MergeOutcome {
        snapshot,
        sync,
        system_chars_saved: current_sys.len().saturating_sub(new_sys.len()),
        user_chars_saved: latest_usr.len().saturating_sub(new_usr.len()),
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

    let _lock = StateLock::acquire()?;
    let mut manifest = Manifest::load(paths)?;
    manifest.add_source(target, kind, None);
    let sync = sync_shims(paths, &mut manifest)?;

    ensure_shims_in_user_path(paths)?;
    Ok(sync)
}

/// Sets a command target override under the cross-process state lock and syncs shims.
pub fn set_shim_override_locked(
    paths: &AppPaths,
    cmd_lower: String,
    target: PathBuf,
) -> Result<SyncReport> {
    let _lock = StateLock::acquire()?;
    let mut manifest = Manifest::load(paths)?;
    manifest.overrides.insert(cmd_lower, target);
    sync_shims(paths, &mut manifest)
}

/// Removes a managed source from PathShim. When `restore_to_path` is true and
/// the source originally came from System or User PATH, it is restored there.
pub fn remove_managed_source(
    paths: &AppPaths,
    source_path: &Path,
    restore_to_path: bool,
) -> Result<SyncReport> {
    let _lock = StateLock::acquire()?;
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

        let restore_entry = removed
            .original_raw
            .clone()
            .unwrap_or_else(|| removed.path.to_string_lossy().to_string());
        match scope {
            PathScope::User => {
                let updated = append_entry_if_missing(&current_usr, &restore_entry);
                if updated != current_usr {
                    write_user_path(&updated)?;
                }
            }
            PathScope::System => {
                let updated = append_entry_if_missing(&current_sys, &restore_entry);
                if updated != current_sys {
                    apply_system_path_elevated(paths, &current_sys, &updated, &snapshot.id)?;
                }
            }
        }
    }

    sync_shims(paths, &mut manifest)
}

/// Restores all sources that originated from System or User PATH back to their
/// original scope and clears all managed sources and shims.
pub fn unmerge_all_sources(paths: &AppPaths) -> Result<SyncReport> {
    let _lock = StateLock::acquire()?;
    let mut manifest = Manifest::load(paths)?;
    if manifest.sources.is_empty() {
        return sync_shims(paths, &mut manifest);
    }

    let current_sys = read_system_path()?;
    let current_usr = read_user_path()?;

    let mut new_sys = current_sys.clone();
    let mut user_restores = Vec::new();

    for src in &manifest.sources {
        if let Some(scope) = src.original_scope {
            let entry = src
                .original_raw
                .clone()
                .unwrap_or_else(|| src.path.to_string_lossy().to_string());
            match scope {
                PathScope::System => new_sys = append_entry_if_missing(&new_sys, &entry),
                PathScope::User => user_restores.push(entry),
            }
        }
    }

    let snapshot = create_snapshot(
        paths,
        format!("unmerge all ({} sources)", manifest.sources.len()),
        current_sys.clone(),
        current_usr,
    )?;

    if new_sys != current_sys {
        apply_system_path_elevated(paths, &current_sys, &new_sys, &snapshot.id)?;
    }

    let latest_usr = read_user_path()?;
    let mut new_usr = latest_usr.clone();
    for entry in &user_restores {
        new_usr = append_entry_if_missing(&new_usr, entry);
    }
    let mut remove_shims = HashSet::new();
    remove_shims.insert(normalize_path_key(&paths.shims_dir.to_string_lossy()));
    new_usr = transform_path_entries(&new_usr, &HashSet::new(), &remove_shims, None);

    if new_usr != latest_usr {
        write_user_path(&new_usr)?;
    }

    manifest.sources.clear();
    manifest.overrides.clear();
    sync_shims(paths, &mut manifest)
}

/// Restores both System and User PATH from a verified snapshot. Prompts UAC
/// only when System PATH differs from the snapshot.
pub fn restore_snapshot_by_id(paths: &AppPaths, snapshot_id: &str) -> Result<Snapshot> {
    let _lock = StateLock::acquire()?;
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
        apply_system_path_elevated(paths, &current_sys, &target.system_path, &pre.id)?;
    }

    if target.user_path != current_usr {
        write_user_path(&target.user_path)?;
    }

    Ok(target)
}

#[derive(Debug, Clone, Default)]
pub struct DriftReport {
    pub user_removed: Vec<String>,
    pub system_drift: Vec<String>,
}

/// Checks User and System PATH against folders currently managed by PathShim.
///
/// - Any managed folder that reappeared in **User PATH** is removed
///   automatically (after syncing shims and taking a recovery snapshot) as long
///   as `<shims_dir>` is registered in User PATH.
/// - Any managed folder that reappeared in **System PATH** is reported in
///   `DriftReport::system_drift` so the tray can notify the user without
///   triggering unsolicited UAC prompts.
pub fn reconcile_path_drift(paths: &AppPaths) -> Result<DriftReport> {
    let _lock = StateLock::acquire()?;
    let mut manifest = Manifest::load(paths)?;
    if !manifest.auto_clean_drift || manifest.sources.is_empty() {
        return Ok(DriftReport::default());
    }

    let managed_keys: HashSet<String> = manifest
        .watched_folders()
        .iter()
        .map(|p| normalize_path_key(&p.to_string_lossy()))
        .collect();
    if managed_keys.is_empty() {
        return Ok(DriftReport::default());
    }

    let current_usr = read_user_path()?;
    let current_sys = read_system_path()?;
    let shims_key = normalize_path_key(&paths.shims_dir.to_string_lossy());

    // Refuse to strip anything from PATH if PathShim's shims directory itself is not active.
    let shims_active = split_path(&current_usr)
        .iter()
        .chain(split_path(&current_sys).iter())
        .any(|e| normalize_path_key(e) == shims_key);
    if !shims_active {
        return Ok(DriftReport::default());
    }

    let (new_usr, user_removed) = strip_managed_duplicates(&current_usr, &managed_keys);
    let (_, system_drift) = strip_managed_duplicates(&current_sys, &managed_keys);

    if !user_removed.is_empty() && new_usr != current_usr {
        create_snapshot(
            paths,
            format!(
                "auto-clean {} drifted User PATH entries",
                user_removed.len()
            ),
            current_sys,
            current_usr,
        )?;
        // Refresh shims first so any newly updated executables are linked before removal.
        sync_shims(paths, &mut manifest)?;
        write_user_path(&new_usr)?;
    }

    Ok(DriftReport {
        user_removed,
        system_drift,
    })
}

/// Toggles `manifest.auto_clean_drift` under `StateLock` and returns the new state.
pub fn toggle_auto_clean_drift_locked(paths: &AppPaths) -> Result<bool> {
    let _lock = StateLock::acquire()?;
    let mut manifest = Manifest::load(paths)?;
    manifest.auto_clean_drift = !manifest.auto_clean_drift;
    manifest.save(paths)?;
    Ok(manifest.auto_clean_drift)
}

fn strip_managed_duplicates(raw: &str, managed_keys: &HashSet<String>) -> (String, Vec<String>) {
    let mut kept = Vec::new();
    let mut removed = Vec::new();
    for entry in split_path(raw) {
        let key = normalize_path_key(&entry);
        if managed_keys.contains(&key) {
            removed.push(entry);
        } else {
            kept.push(entry);
        }
    }
    (join_path(&kept), removed)
}

fn ensure_shims_in_user_path(paths: &AppPaths) -> Result<()> {
    let current_usr = read_user_path()?;
    let shims_str = paths.shims_dir.to_string_lossy().to_string();
    let updated = prepend_entry_if_missing(&current_usr, &shims_str);
    if updated != current_usr {
        let current_sys = read_system_path()?;
        create_snapshot(
            paths,
            "register PathShim shims directory in User PATH",
            current_sys,
            current_usr,
        )?;
        write_user_path(&updated)?;
    }
    Ok(())
}

fn apply_system_path_elevated(
    paths: &AppPaths,
    current_sys: &str,
    new_sys: &str,
    snapshot_id: &str,
) -> Result<()> {
    let helper = sibling_exe("pathshim-elevate.exe").ok_or_else(|| {
        Error::InvalidOperation("pathshim-elevate.exe not found next to application".into())
    })?;

    paths.ensure_dirs()?;
    let req = ElevationRequest {
        expected_system_hash: fnv1a_hex(current_sys.as_bytes()),
        new_system_path: new_sys.to_owned(),
        snapshot_id: snapshot_id.to_owned(),
    };
    let payload = serde_json::to_vec(&req)?;
    let digest = sha256_hex(&payload);

    let op_file = paths.data_dir.join(format!(
        "elevate-{}-{}.json",
        std::process::id(),
        &digest[..16]
    ));
    fs::write(&op_file, &payload).map_err(|e| Error::io_path(&op_file, e))?;

    let res = run_elevated_helper(&helper, &op_file, &digest);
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

    #[test]
    fn cross_scope_duplicate_is_removed_from_user_path() {
        let usr_raw = r"C:\SharedTool;C:\UserOnly";
        let mut remove = HashSet::new();
        remove.insert(normalize_path_key(r"C:\SharedTool"));
        let out = transform_path_entries(usr_raw, &HashSet::new(), &remove, None);
        assert_eq!(out, r"C:\UserOnly");
    }

    #[test]
    fn strip_managed_duplicates_removes_only_managed_entries() {
        let raw = r"C:\Shims;C:\Users\Demo\.cargo\bin;C:\KeepMe;C:\Users\Demo\.cargo\bin\";
        let mut managed = HashSet::new();
        managed.insert(normalize_path_key(r"C:\Users\Demo\.cargo\bin"));
        let (cleaned, removed) = strip_managed_duplicates(raw, &managed);
        assert_eq!(cleaned, r"C:\Shims;C:\KeepMe");
        assert_eq!(removed.len(), 2);
    }
}
