use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::paths::AppPaths;
use crate::registry::{PathScope, atomic_replace, normalize_path_key};
use crate::scanner::TargetKind;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub const MANIFEST_VERSION: u32 = 1;
pub const DEFAULT_DRIFT_CHECK_SECS: u64 = 60;
pub const MIN_DRIFT_CHECK_SECS: u64 = 10;

const fn default_true() -> bool {
    true
}

const fn default_drift_check_secs() -> u64 {
    DEFAULT_DRIFT_CHECK_SECS
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SourceKind {
    Folder,
    Binary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedSource {
    pub id: String,
    pub path: PathBuf,
    pub kind: SourceKind,
    pub original_scope: Option<PathScope>,
    /// Preserves unexpanded/raw PATH text (e.g. `%JAVA_HOME%\bin`) for lossless unmerge.
    #[serde(default)]
    pub original_raw: Option<String>,
    pub priority: u32,
    pub enabled: bool,
    pub added_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub version: u32,
    #[serde(default)]
    pub next_source_seq: u64,
    /// When enabled, `pathshim-tray` periodically removes managed folders that
    /// installers re-add to User PATH and notifies on System PATH drift.
    #[serde(default = "default_true")]
    pub auto_clean_drift: bool,
    /// Recurrence interval in seconds for periodic PATH drift checks.
    #[serde(default = "default_drift_check_secs")]
    pub drift_check_secs: u64,
    pub sources: Vec<ManagedSource>,
    /// Maps lowercase command name -> preferred target binary path.
    #[serde(default)]
    pub overrides: BTreeMap<String, PathBuf>,
    /// Tracks shim filenames created by PathShim so sync never deletes
    /// unrelated files placed in the shims directory.
    #[serde(default)]
    pub managed_shims: BTreeSet<String>,
    /// Tracks whether each managed shim filename is linked to the GUI runtime
    /// so unchanged shims are not deleted and re-linked while running.
    #[serde(default)]
    pub shim_is_gui: BTreeMap<String, bool>,
}

impl Default for Manifest {
    fn default() -> Self {
        Self {
            version: MANIFEST_VERSION,
            next_source_seq: 0,
            auto_clean_drift: true,
            drift_check_secs: DEFAULT_DRIFT_CHECK_SECS,
            sources: Vec::new(),
            overrides: BTreeMap::new(),
            managed_shims: BTreeSet::new(),
            shim_is_gui: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexEntry {
    pub command_lower: String,
    pub kind: TargetKind,
    pub target: PathBuf,
}

impl Manifest {
    pub fn load(paths: &AppPaths) -> Result<Self> {
        if !paths.manifest_path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(&paths.manifest_path)
            .map_err(|e| Error::io_path(&paths.manifest_path, e))?;
        match serde_json::from_str::<Self>(&raw) {
            Ok(m) => Ok(m),
            Err(primary_err) => {
                let backup = paths.manifest_path.with_extension("json.bak");
                if backup.exists() {
                    let bak_raw =
                        fs::read_to_string(&backup).map_err(|e| Error::io_path(&backup, e))?;
                    if let Ok(recovered) = serde_json::from_str::<Self>(&bak_raw) {
                        return Ok(recovered);
                    }
                }
                Err(Error::Json(primary_err))
            }
        }
    }

    pub fn save(&self, paths: &AppPaths) -> Result<()> {
        paths.ensure_dirs()?;
        let data = serde_json::to_vec_pretty(self)?;
        write_atomic(&paths.manifest_path, &data, true)
    }

    pub fn add_source(
        &mut self,
        path: PathBuf,
        kind: SourceKind,
        original_scope: Option<PathScope>,
    ) -> bool {
        self.add_source_with_raw(path, kind, original_scope, None)
    }

    pub fn add_source_with_raw(
        &mut self,
        path: PathBuf,
        kind: SourceKind,
        original_scope: Option<PathScope>,
        original_raw: Option<String>,
    ) -> bool {
        let key = normalize_path_key(&path.to_string_lossy());
        if self
            .sources
            .iter()
            .any(|s| normalize_path_key(&s.path.to_string_lossy()) == key)
        {
            return false;
        }
        let next_priority = self
            .sources
            .iter()
            .map(|s| s.priority)
            .max()
            .map(|p| p + 1)
            .unwrap_or(0);
        let floor = self.sources.len() as u64;
        self.next_source_seq = self.next_source_seq.max(floor) + 1;
        let id = format!("src-{:04}", self.next_source_seq);
        self.sources.push(ManagedSource {
            id,
            path,
            kind,
            original_scope,
            original_raw,
            priority: next_priority,
            enabled: true,
            added_at: Utc::now(),
        });
        true
    }

    pub fn remove_source_by_path(&mut self, path: &Path) -> Option<ManagedSource> {
        let key = normalize_path_key(&path.to_string_lossy());
        let pos = self
            .sources
            .iter()
            .position(|s| normalize_path_key(&s.path.to_string_lossy()) == key)?;
        Some(self.sources.remove(pos))
    }

    pub fn effective_drift_interval_secs(&self) -> u64 {
        self.drift_check_secs.max(MIN_DRIFT_CHECK_SECS)
    }

    pub fn watched_folders(&self) -> Vec<PathBuf> {
        self.sources
            .iter()
            .filter(|s| s.enabled && s.kind == SourceKind::Folder && s.path.is_dir())
            .map(|s| s.path.clone())
            .collect()
    }
}

/// Writes the flat tab-separated shim index read by `pathshim-shim`.
///
/// Format per line: `<lowercase_command>\t<exe|cmd|ps1>\t<absolute_target_path>`
pub fn write_shim_index(index_path: &Path, entries: &[IndexEntry]) -> Result<()> {
    let mut out = String::with_capacity(entries.len() * 64);
    for entry in entries {
        out.push_str(&entry.command_lower);
        out.push('\t');
        out.push_str(entry.kind.as_index_tag());
        out.push('\t');
        out.push_str(&entry.target.to_string_lossy());
        out.push('\n');
    }
    write_atomic(index_path, out.as_bytes(), false)
}

pub fn write_atomic(dest: &Path, bytes: &[u8], keep_backup: bool) -> Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| Error::io_path(parent, e))?;
    }

    if keep_backup && dest.exists() {
        let backup = PathBuf::from(format!("{}.bak", dest.display()));
        let _ = fs::copy(dest, &backup);
    }

    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = PathBuf::from(format!(
        "{}.tmp.{}.{seq}",
        dest.display(),
        std::process::id()
    ));
    {
        let mut file = File::create(&tmp).map_err(|e| Error::io_path(&tmp, e))?;
        file.write_all(bytes).map_err(|e| Error::io_path(&tmp, e))?;
        file.sync_all().map_err(|e| Error::io_path(&tmp, e))?;
    }

    atomic_replace(&tmp, dest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_roundtrip_and_dedup_sources() {
        let base =
            std::env::temp_dir().join(format!("pathshim_manifest_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let paths = AppPaths::from_roots(base.join("data"), base.join("recovery"));

        let mut m = Manifest::default();
        assert!(m.add_source(
            PathBuf::from(r"C:\Tools\bin"),
            SourceKind::Folder,
            Some(PathScope::User)
        ));
        assert!(!m.add_source(
            PathBuf::from(r"c:\tools\bin\"),
            SourceKind::Folder,
            Some(PathScope::User)
        ));
        m.save(&paths).unwrap();

        let loaded = Manifest::load(&paths).unwrap();
        assert_eq!(loaded.sources.len(), 1);
        assert_eq!(loaded.sources[0].path, PathBuf::from(r"C:\Tools\bin"));

        let mut m2 = loaded;
        assert!(m2.add_source(
            PathBuf::from(r"C:\Tools\other"),
            SourceKind::Folder,
            Some(PathScope::User)
        ));
        let first_id = m2.sources[0].id.clone();
        let second_id = m2.sources[1].id.clone();
        assert_ne!(first_id, second_id);
        m2.remove_source_by_path(Path::new(r"C:\Tools\bin"));
        assert!(m2.add_source(
            PathBuf::from(r"C:\Tools\third"),
            SourceKind::Folder,
            Some(PathScope::User)
        ));
        let third_id = m2.sources[1].id.clone();
        assert_ne!(third_id, first_id);
        assert_ne!(third_id, second_id);

        let _ = fs::remove_dir_all(&base);
    }
}
