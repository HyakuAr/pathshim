use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;

use iced::widget::{column, container, row, text};
use iced::{Alignment, Element, Length, Task, window};
use pathshim_core::manifest::Manifest;
use pathshim_core::ops::{
    add_manual_source, merge_selected_entries, remove_managed_source, restore_snapshot_by_id,
};
use pathshim_core::paths::{AppPaths, sibling_exe};
use pathshim_core::registry::{TrayStatus, query_tray_status};
use pathshim_core::scanner::{EntryCategory, PathEntryInfo, ScanReport, scan_live_path};
use pathshim_core::shim_mgr::{ResolvedShim, resolve_shims, sync_shims};
use pathshim_core::snapshot::{Snapshot, create_live_snapshot, list_snapshots};

use crate::theme;
use crate::views;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    Scanner,
    Shims,
    Snapshots,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanFilter {
    All,
    SafeToMerge,
    Duplicates,
    Protected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShimSubTab {
    Active,
    Sources,
    Collisions,
}

#[derive(Debug, Clone)]
pub struct Toast {
    pub message: String,
    pub is_error: bool,
}

#[derive(Debug, Clone)]
pub enum Message {
    DragWindow,
    MinimizeWindow,
    ToggleMaximizeWindow,
    CloseWindow,
    ToggleTray,
    SelectTab(ActiveTab),
    SearchChanged(String),
    SelectFilter(ScanFilter),
    ToggleEntry(usize),
    ToggleAddChooser,
    PickFolder,
    PickBinary,
    BackupNow,
    MergeSelected,
    MergeAllSafe,
    SelectShimSubTab(ShimSubTab),
    SyncShimsNow,
    SetShimOverride(String, PathBuf),
    UnmergeSource(PathBuf),
    RemoveSource(PathBuf),
    OpenShimsFolder,
    RestoreSnapshot(String),
    OpenRecoveryFolder,
    DismissToast,
}

pub struct App {
    pub paths: AppPaths,
    pub active_tab: ActiveTab,
    pub scan: ScanReport,
    pub selected_ids: BTreeSet<usize>,
    pub search_query: String,
    pub filter: ScanFilter,
    pub manifest: Manifest,
    pub resolved_shims: Vec<ResolvedShim>,
    pub shim_sub_tab: ShimSubTab,
    pub snapshots: Vec<Snapshot>,
    pub tray_status: TrayStatus,
    pub show_add_chooser: bool,
    pub toast: Option<Toast>,
}

impl App {
    pub fn boot() -> (Self, Task<Message>) {
        let paths = AppPaths::discover().unwrap_or_else(|_| {
            AppPaths::from_roots(
                std::env::temp_dir().join("PathShim"),
                std::env::temp_dir().join(".pathshim-recovery"),
            )
        });
        let _ = paths.ensure_dirs();

        let scan = scan_live_path(&paths).unwrap_or(ScanReport {
            system_raw: String::new(),
            user_raw: String::new(),
            system_chars: 0,
            user_chars: 0,
            entries: Vec::new(),
        });

        let selected_ids = default_selection(&scan);
        let manifest = Manifest::load(&paths).unwrap_or_default();
        let resolved_shims = resolve_shims(&manifest);
        let snapshots = list_snapshots(&paths).unwrap_or_default();
        let tray_status = query_tray_status(&paths.tray_pid_path);

        let app = Self {
            paths,
            active_tab: ActiveTab::Scanner,
            scan,
            selected_ids,
            search_query: String::new(),
            filter: ScanFilter::All,
            manifest,
            resolved_shims,
            shim_sub_tab: ShimSubTab::Active,
            snapshots,
            tray_status,
            show_add_chooser: false,
            toast: None,
        };

        (app, Task::none())
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::DragWindow => {
                return window::latest().and_then(window::drag);
            }
            Message::MinimizeWindow => {
                return window::latest().and_then(|id| window::minimize(id, true));
            }
            Message::ToggleMaximizeWindow => {
                return window::latest().and_then(window::toggle_maximize);
            }
            Message::CloseWindow => {
                return window::latest().and_then(window::close);
            }
            Message::ToggleTray => {
                self.tray_status = query_tray_status(&self.paths.tray_pid_path);
                if !self.tray_status.active {
                    if let Some(tray_exe) = sibling_exe("pathshim-tray.exe") {
                        match Command::new(tray_exe).spawn() {
                            Ok(_) => {
                                std::thread::sleep(std::time::Duration::from_millis(120));
                                self.tray_status = query_tray_status(&self.paths.tray_pid_path);
                                self.set_toast("Background tray watcher started", false);
                            }
                            Err(e) => self.set_toast(format!("Failed to start tray: {e}"), true),
                        }
                    } else {
                        self.set_toast("pathshim-tray.exe not found beside GUI binary", true);
                    }
                } else {
                    self.tray_status = query_tray_status(&self.paths.tray_pid_path);
                }
            }
            Message::SelectTab(tab) => {
                self.active_tab = tab;
                self.show_add_chooser = false;
                self.tray_status = query_tray_status(&self.paths.tray_pid_path);
            }
            Message::SearchChanged(q) => {
                self.search_query = q;
            }
            Message::SelectFilter(f) => {
                self.filter = f;
            }
            Message::ToggleEntry(id) => {
                let locked = self
                    .scan
                    .entries
                    .iter()
                    .find(|e| e.id == id)
                    .map(|e| e.category.is_locked())
                    .unwrap_or(true);
                if !locked && !self.selected_ids.remove(&id) {
                    self.selected_ids.insert(id);
                }
            }
            Message::ToggleAddChooser => {
                self.show_add_chooser = !self.show_add_chooser;
            }
            Message::PickFolder => {
                self.show_add_chooser = false;
                if let Some(folder) = rfd::FileDialog::new()
                    .set_title("Select folder containing CLI binaries")
                    .pick_folder()
                {
                    match add_manual_source(&self.paths, folder.clone()) {
                        Ok(report) => {
                            self.refresh_all();
                            self.set_toast(
                                format!(
                                    "Added folder ({} active shims)",
                                    report.active_shims.len()
                                ),
                                false,
                            );
                        }
                        Err(e) => self.set_toast(e.to_string(), true),
                    }
                }
            }
            Message::PickBinary => {
                self.show_add_chooser = false;
                if let Some(file) = rfd::FileDialog::new()
                    .set_title("Select executable or script")
                    .add_filter(
                        "Executables & Scripts",
                        &["exe", "cmd", "bat", "ps1", "com"],
                    )
                    .pick_file()
                {
                    match add_manual_source(&self.paths, file) {
                        Ok(report) => {
                            self.refresh_all();
                            self.set_toast(
                                format!(
                                    "Added binary ({} active shims)",
                                    report.active_shims.len()
                                ),
                                false,
                            );
                        }
                        Err(e) => self.set_toast(e.to_string(), true),
                    }
                }
            }
            Message::BackupNow => match create_live_snapshot(&self.paths, "manual backup") {
                Ok(snap) => {
                    self.snapshots = list_snapshots(&self.paths).unwrap_or_default();
                    self.set_toast(
                        format!("Backup {} saved + EMERGENCY_RESTORE.ps1 updated", snap.id),
                        false,
                    );
                }
                Err(e) => self.set_toast(format!("Backup failed: {e}"), true),
            },
            Message::MergeSelected => {
                let entries: Vec<PathEntryInfo> = self
                    .scan
                    .entries
                    .iter()
                    .filter(|e| self.selected_ids.contains(&e.id) && !e.category.is_locked())
                    .cloned()
                    .collect();
                self.execute_merge(&entries);
            }
            Message::MergeAllSafe => {
                let entries: Vec<PathEntryInfo> = self
                    .scan
                    .entries
                    .iter()
                    .filter(|e| e.category.is_default_mergeable())
                    .cloned()
                    .collect();
                self.execute_merge(&entries);
            }
            Message::SelectShimSubTab(sub) => {
                self.shim_sub_tab = sub;
            }
            Message::SyncShimsNow => match sync_shims(&self.paths, &mut self.manifest) {
                Ok(report) => {
                    self.resolved_shims = report.active_shims;
                    self.set_toast(
                        format!(
                            "Synced shims (+{} / -{}, {} total)",
                            report.added,
                            report.removed,
                            self.resolved_shims.len()
                        ),
                        false,
                    );
                }
                Err(e) => self.set_toast(format!("Sync failed: {e}"), true),
            },
            Message::SetShimOverride(cmd, target) => {
                self.manifest.overrides.insert(cmd.clone(), target);
                match sync_shims(&self.paths, &mut self.manifest) {
                    Ok(report) => {
                        self.resolved_shims = report.active_shims;
                        self.set_toast(format!("Updated active target for `{cmd}`"), false);
                    }
                    Err(e) => self.set_toast(format!("Failed to update override: {e}"), true),
                }
            }
            Message::UnmergeSource(path) => match remove_managed_source(&self.paths, &path, true) {
                Ok(_) => {
                    self.refresh_all();
                    self.set_toast(
                        format!("Restored {} back to native PATH", path.display()),
                        false,
                    );
                }
                Err(e) => self.set_toast(e.to_string(), true),
            },
            Message::RemoveSource(path) => match remove_managed_source(&self.paths, &path, false) {
                Ok(_) => {
                    self.refresh_all();
                    self.set_toast(format!("Removed {} from PathShim", path.display()), false);
                }
                Err(e) => self.set_toast(e.to_string(), true),
            },
            Message::OpenShimsFolder => {
                let _ = self.paths.ensure_dirs();
                let _ = Command::new("explorer.exe")
                    .arg(&self.paths.shims_dir)
                    .spawn();
            }
            Message::RestoreSnapshot(id) => match restore_snapshot_by_id(&self.paths, &id) {
                Ok(snap) => {
                    self.refresh_all();
                    self.set_toast(format!("Restored PATH from snapshot {}", snap.id), false);
                }
                Err(e) => self.set_toast(format!("Restore failed: {e}"), true),
            },
            Message::OpenRecoveryFolder => {
                let _ = self.paths.ensure_dirs();
                let _ = Command::new("explorer.exe")
                    .arg(&self.paths.recovery_dir)
                    .spawn();
            }
            Message::DismissToast => {
                self.toast = None;
            }
        }
        Task::none()
    }

    pub fn view(&self) -> Element<'_, Message> {
        let mut content = column![
            views::titlebar::view(self),
            divider(),
            views::header::view(self),
            divider(),
        ]
        .height(Length::Fill);

        content = match self.active_tab {
            ActiveTab::Scanner => content.push(views::scanner::view(self)),
            ActiveTab::Shims => content.push(views::shims::view(self)),
            ActiveTab::Snapshots => content.push(views::snapshots::view(self)),
        };

        if let Some(toast) = &self.toast {
            let bar = container(
                row![
                    text(&toast.message).size(12),
                    iced::widget::space::horizontal(),
                    iced::widget::button(text("Dismiss").size(11))
                        .padding([2, 8])
                        .style(theme::secondary_button)
                        .on_press(Message::DismissToast),
                ]
                .align_y(Alignment::Center),
            )
            .width(Length::Fill)
            .padding([6, 12])
            .style(theme::toast_bar(toast.is_error));

            content = content.push(container(bar).padding(theme::pad4(0.0, 18.0, 10.0, 18.0)));
        }

        container(content)
            .width(Length::Fill)
            .height(Length::Fill)
            .style(theme::window_frame)
            .into()
    }

    fn execute_merge(&mut self, entries: &[PathEntryInfo]) {
        if entries.is_empty() {
            self.set_toast("No mergeable entries selected", true);
            return;
        }
        match merge_selected_entries(&self.paths, entries) {
            Ok(outcome) => {
                self.refresh_all();
                let total_saved = outcome.system_chars_saved + outcome.user_chars_saved;
                self.set_toast(
                    format!(
                        "Merged {} entries (-{} chars, {} active shims). Snapshot {} saved.",
                        outcome.merged_count,
                        format_num(total_saved),
                        outcome.sync.active_shims.len(),
                        outcome.snapshot.id
                    ),
                    false,
                );
            }
            Err(e) => self.set_toast(e.to_string(), true),
        }
    }

    fn refresh_all(&mut self) {
        if let Ok(scan) = scan_live_path(&self.paths) {
            self.selected_ids = default_selection(&scan);
            self.scan = scan;
        }
        self.manifest = Manifest::load(&self.paths).unwrap_or_default();
        self.resolved_shims = resolve_shims(&self.manifest);
        self.snapshots = list_snapshots(&self.paths).unwrap_or_default();
        self.tray_status = query_tray_status(&self.paths.tray_pid_path);
    }

    fn set_toast(&mut self, message: impl Into<String>, is_error: bool) {
        self.toast = Some(Toast {
            message: message.into(),
            is_error,
        });
    }

    pub fn filtered_entries(&self) -> Vec<&PathEntryInfo> {
        let q = self.search_query.trim().to_ascii_lowercase();
        let mut items: Vec<&PathEntryInfo> = self
            .scan
            .entries
            .iter()
            .filter(|e| {
                let matches_filter = match self.filter {
                    ScanFilter::All => true,
                    ScanFilter::SafeToMerge => e.category == EntryCategory::SafeToMerge,
                    ScanFilter::Duplicates => e.category.is_duplicate_or_dead(),
                    ScanFilter::Protected => e.category.is_protected_group(),
                };
                if !matches_filter {
                    return false;
                }
                if q.is_empty() {
                    return true;
                }
                e.raw.to_ascii_lowercase().contains(&q)
                    || e.expanded
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&q)
            })
            .collect();

        // Keep OS-protected and DLL-only items visibly pinned at the top, followed
        // by safe/duplicate items and shared-DLL cautions.
        items.sort_by_key(|e| (category_sort_rank(e.category), e.id));
        items
    }
}

fn category_sort_rank(cat: EntryCategory) -> u8 {
    match cat {
        EntryCategory::SafeToMerge => 0,
        EntryCategory::Duplicate => 1,
        EntryCategory::Empty | EntryCategory::Missing => 2,
        EntryCategory::SharedDlls => 3,
        EntryCategory::DllOnly => 4,
        EntryCategory::OsProtected => 5,
        EntryCategory::ManagedShims => 6,
    }
}

fn default_selection(scan: &ScanReport) -> BTreeSet<usize> {
    scan.entries
        .iter()
        .filter(|e| e.category.is_default_mergeable())
        .map(|e| e.id)
        .collect()
}

pub fn divider<'a>() -> Element<'a, Message> {
    container(iced::widget::space::horizontal())
        .width(Length::Fill)
        .height(Length::Fixed(1.0))
        .style(theme::divider_line)
        .into()
}

pub fn format_num(n: usize) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (idx, ch) in s.chars().rev().enumerate() {
        if idx > 0 && idx % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

pub fn middle_truncate(path: &str, max_chars: usize) -> String {
    let chars: Vec<char> = path.chars().collect();
    if chars.len() <= max_chars || max_chars < 12 {
        return path.to_owned();
    }
    let head = (max_chars - 3) * 2 / 5;
    let tail = (max_chars - 3) - head;
    let prefix: String = chars[..head].iter().collect();
    let suffix: String = chars[chars.len() - tail..].iter().collect();
    format!("{prefix}...{suffix}")
}
