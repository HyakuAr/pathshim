use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};
use crate::manifest::{IndexEntry, Manifest, SourceKind, write_shim_index};
use crate::paths::{AppPaths, sibling_exe};
use crate::pe::{PeSubsystem, detect_subsystem};
use crate::scanner::{DiscoveredTarget, TargetKind, discover_targets_in_dir};

#[derive(Debug, Clone)]
pub struct ResolvedShim {
    pub name: String,
    pub command_lower: String,
    pub kind: TargetKind,
    pub subsystem: PeSubsystem,
    pub target: PathBuf,
    pub alternatives: Vec<PathBuf>,
}

#[derive(Debug, Clone, Default)]
pub struct SyncReport {
    pub active_shims: Vec<ResolvedShim>,
    pub added: usize,
    pub removed: usize,
    pub collisions: usize,
}

/// Ensures the console and GUI shim launcher binaries are staged inside
/// `<shims_dir>\.runtime` so NTFS hard links can be created on the same volume.
pub fn ensure_shim_runtimes(paths: &AppPaths) -> Result<(PathBuf, PathBuf)> {
    paths.ensure_dirs()?;
    let dst_console = paths.console_shim_runtime();
    let dst_gui = paths.gui_shim_runtime();

    stage_runtime("pathshim-shim-console.exe", &dst_console)?;
    stage_runtime("pathshim-shim-gui.exe", &dst_gui)?;

    Ok((dst_console, dst_gui))
}

fn stage_runtime(exe_name: &str, dest: &Path) -> Result<()> {
    if let Some(src) = sibling_exe(exe_name) {
        let should_copy = match (fs::metadata(&src), fs::metadata(dest)) {
            (Ok(s), Ok(d)) => s.len() != d.len() || s.modified().ok() > d.modified().ok(),
            (Ok(_), Err(_)) => true,
            _ => false,
        };
        if should_copy {
            fs::copy(&src, dest).map_err(|e| Error::io_path(dest, e))?;
        }
        return Ok(());
    }

    if dest.is_file() {
        return Ok(());
    }

    Err(Error::MissingShimRuntime(PathBuf::from(exe_name)))
}

/// Computes the effective command resolution table from a manifest without
/// touching the filesystem.
pub fn resolve_shims(manifest: &Manifest) -> Vec<ResolvedShim> {
    let mut sources: Vec<_> = manifest.sources.iter().filter(|s| s.enabled).collect();
    sources.sort_by_key(|s| s.priority);

    let mut candidates: BTreeMap<String, Vec<DiscoveredTarget>> = BTreeMap::new();

    for source in sources {
        match source.kind {
            SourceKind::Folder => {
                for target in discover_targets_in_dir(&source.path) {
                    let key = target.name.to_ascii_lowercase();
                    candidates.entry(key).or_default().push(target);
                }
            }
            SourceKind::Binary => {
                if !source.path.is_file() {
                    continue;
                }
                let Some(ext) = source.path.extension().and_then(|e| e.to_str()) else {
                    continue;
                };
                let Some(kind) = TargetKind::from_extension(ext) else {
                    continue;
                };
                let Some(stem) = source.path.file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                let key = stem.to_ascii_lowercase();
                if key.is_empty() {
                    continue;
                }
                candidates.entry(key).or_default().push(DiscoveredTarget {
                    name: stem.to_owned(),
                    kind,
                    path: source.path.clone(),
                });
            }
        }
    }

    let mut resolved = Vec::with_capacity(candidates.len());
    for (key, list) in candidates {
        if list.is_empty() {
            continue;
        }
        let chosen_idx = manifest
            .overrides
            .get(&key)
            .and_then(|preferred| {
                list.iter()
                    .position(|t| t.path.eq_ignore_ascii_case(preferred))
            })
            .unwrap_or(0);

        let winner = &list[chosen_idx];
        let subsystem = match winner.kind {
            TargetKind::Exe => detect_subsystem(&winner.path),
            TargetKind::Cmd | TargetKind::Ps1 => PeSubsystem::WindowsCui,
        };
        let alternatives = list
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != chosen_idx)
            .map(|(_, t)| t.path.clone())
            .collect();

        resolved.push(ResolvedShim {
            name: winner.name.clone(),
            command_lower: key,
            kind: winner.kind,
            subsystem,
            target: winner.path.clone(),
            alternatives,
        });
    }

    resolved
}

/// Synchronizes `<shims_dir>` and `<shims_dir>\.index` with the manifest.
pub fn sync_shims(paths: &AppPaths, manifest: &mut Manifest) -> Result<SyncReport> {
    let (console_runtime, gui_runtime) = ensure_shim_runtimes(paths)?;
    let resolved = resolve_shims(manifest);

    let mut desired_files: BTreeSet<String> = BTreeSet::new();
    let mut index_entries = Vec::with_capacity(resolved.len());
    let mut added = 0usize;
    let mut collisions = 0usize;

    for shim in &resolved {
        if !shim.alternatives.is_empty() {
            collisions += 1;
        }
        let filename = format!("{}.exe", shim.command_lower);
        let shim_path = paths.shims_dir.join(&filename);
        let runtime_src = match shim.subsystem {
            PeSubsystem::WindowsGui => &gui_runtime,
            PeSubsystem::WindowsCui | PeSubsystem::Other(_) => &console_runtime,
        };

        let existed = shim_path.exists();
        link_or_copy_shim(runtime_src, &shim_path)?;
        if !existed {
            added += 1;
        }

        desired_files.insert(filename);
        index_entries.push(IndexEntry {
            command_lower: shim.command_lower.clone(),
            kind: shim.kind,
            target: shim.target.clone(),
        });
    }

    write_shim_index(&paths.index_path, &index_entries)?;

    let mut removed = 0usize;
    let stale: Vec<String> = manifest
        .managed_shims
        .difference(&desired_files)
        .cloned()
        .collect();
    for file in stale {
        let p = paths.shims_dir.join(&file);
        if p.is_file() && fs::remove_file(&p).is_ok() {
            removed += 1;
        }
    }

    manifest.managed_shims = desired_files;
    manifest.save(paths)?;

    Ok(SyncReport {
        active_shims: resolved,
        added,
        removed,
        collisions,
    })
}

fn link_or_copy_shim(runtime_src: &Path, shim_dest: &Path) -> Result<()> {
    if shim_dest.exists() {
        let _ = fs::remove_file(shim_dest);
    }
    if fs::hard_link(runtime_src, shim_dest).is_ok() {
        return Ok(());
    }
    fs::copy(runtime_src, shim_dest).map_err(|e| Error::io_path(shim_dest, e))?;
    Ok(())
}

trait PathEqIgnoreCase {
    fn eq_ignore_ascii_case(&self, other: &Path) -> bool;
}

impl PathEqIgnoreCase for PathBuf {
    fn eq_ignore_ascii_case(&self, other: &Path) -> bool {
        self.to_string_lossy()
            .eq_ignore_ascii_case(&other.to_string_lossy())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::PathScope;
    use std::fs::File;

    #[test]
    fn resolves_priority_and_override_and_syncs_hardlinks() {
        let base = std::env::temp_dir().join(format!("pathshim_sync_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let paths = AppPaths::from_roots(base.join("data"), base.join("recovery"));
        paths.ensure_dirs().unwrap();

        fs::write(paths.console_shim_runtime(), b"MZ-dummy-console").unwrap();
        fs::write(paths.gui_shim_runtime(), b"MZ-dummy-gui").unwrap();

        let dir_a = base.join("a");
        let dir_b = base.join("b");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        File::create(dir_a.join("python.exe")).unwrap();
        File::create(dir_b.join("python.exe")).unwrap();
        File::create(dir_b.join("flutter.cmd")).unwrap();

        let mut manifest = Manifest::default();
        manifest.add_source(dir_a.clone(), SourceKind::Folder, Some(PathScope::User));
        manifest.add_source(dir_b.clone(), SourceKind::Folder, Some(PathScope::User));

        let report = sync_shims(&paths, &mut manifest).unwrap();
        assert_eq!(report.active_shims.len(), 2);
        assert_eq!(report.collisions, 1);
        assert!(paths.shims_dir.join("python.exe").is_file());
        assert!(paths.shims_dir.join("flutter.exe").is_file());

        let index = fs::read_to_string(&paths.index_path).unwrap();
        assert!(index.contains("flutter\tcmd\t"));
        assert!(index.contains(&dir_a.join("python.exe").to_string_lossy().to_string()));

        // Override python to dir_b and verify re-sync updates index.
        manifest
            .overrides
            .insert("python".to_owned(), dir_b.join("python.exe"));
        let _ = sync_shims(&paths, &mut manifest).unwrap();
        let index2 = fs::read_to_string(&paths.index_path).unwrap();
        assert!(index2.contains(&dir_b.join("python.exe").to_string_lossy().to_string()));

        let _ = fs::remove_dir_all(&base);
    }
}
