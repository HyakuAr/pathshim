use std::env;
use std::fs;
use std::path::PathBuf;

use crate::error::{Error, Result};

/// Standard filesystem layout used by PathShim.
///
/// Snapshots and emergency recovery scripts are stored outside the application
/// data directory so removing or reinstalling the app never deletes PATH backups.
#[derive(Debug, Clone)]
pub struct AppPaths {
    pub data_dir: PathBuf,
    pub shims_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub manifest_path: PathBuf,
    pub index_path: PathBuf,
    pub tray_pid_path: PathBuf,
    pub recovery_dir: PathBuf,
    pub snapshots_dir: PathBuf,
    pub restore_script_path: PathBuf,
}

impl AppPaths {
    pub fn discover() -> Result<Self> {
        let local_app_data =
            env::var_os("LOCALAPPDATA").ok_or(Error::MissingEnv("LOCALAPPDATA"))?;
        let user_profile = env::var_os("USERPROFILE").ok_or(Error::MissingEnv("USERPROFILE"))?;

        let data_dir = PathBuf::from(local_app_data).join("PathShim");
        let recovery_dir = PathBuf::from(user_profile).join(".pathshim-recovery");
        Ok(Self::from_roots(data_dir, recovery_dir))
    }

    pub fn from_roots(data_dir: PathBuf, recovery_dir: PathBuf) -> Self {
        let shims_dir = data_dir.join("shims");
        let runtime_dir = shims_dir.join(".runtime");
        let manifest_path = data_dir.join("manifest.json");
        let index_path = shims_dir.join(".index");
        let tray_pid_path = data_dir.join("tray.pid");
        let snapshots_dir = recovery_dir.join("snapshots");
        let restore_script_path = recovery_dir.join("EMERGENCY_RESTORE.ps1");

        Self {
            data_dir,
            shims_dir,
            runtime_dir,
            manifest_path,
            index_path,
            tray_pid_path,
            recovery_dir,
            snapshots_dir,
            restore_script_path,
        }
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        for dir in [
            &self.data_dir,
            &self.shims_dir,
            &self.runtime_dir,
            &self.recovery_dir,
            &self.snapshots_dir,
        ] {
            fs::create_dir_all(dir).map_err(|e| Error::io_path(dir, e))?;
        }
        Ok(())
    }

    pub fn console_shim_runtime(&self) -> PathBuf {
        self.runtime_dir.join("pathshim-shim-console.exe")
    }

    pub fn gui_shim_runtime(&self) -> PathBuf {
        self.runtime_dir.join("pathshim-shim-gui.exe")
    }
}

/// Locates a sibling executable next to the currently running binary.
pub fn sibling_exe(name: &str) -> Option<PathBuf> {
    let exe = env::current_exe().ok()?;
    let candidate = exe.parent()?.join(name);
    candidate.is_file().then_some(candidate)
}
