use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;

use iced::widget::{button, column, container, row, space, text};
use iced::{Alignment, Element, Length, Task, window};
use pathshim_core::manifest::Manifest;
use pathshim_core::ops::{
    add_manual_source, merge_selected_entries, remove_managed_source, restore_snapshot_by_id,
    set_shim_override_locked, unmerge_all_sources,
};
use pathshim_core::paths::{AppPaths, sibling_exe};
use pathshim_core::registry::{TrayStatus, query_tray_status};
use pathshim_core::scanner::{EntryCategory, PathEntryInfo, ScanReport, scan_live_path};
use pathshim_core::shim_mgr::{ResolvedShim, resolve_shims, sync_shims_locked};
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
pub enum ConfirmAction {
    MergeAllSafe { count: usize, chars: usize },
    RestoreSnapshot { id: String },
    UnmergeAll { count: usize },
}

#[derive(Debug, Clone)]
pub struct Toast {
    pub message: String,
    pub is_error: bool,
}

#[derive(Debug, Clone)]
pub struct OpOutcome {
    pub toast: Option<Toast>,
    pub rescan_path: bool,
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
    Rescan,
    ToggleAddChooser,
    PickFolder,
    PickBinary,
    BackupNow,
    MergeSelected,
    RequestMergeAllSafe,
    SelectShimSubTab(ShimSubTab),
    SyncShimsNow,
    SetShimOverride(String, PathBuf),
    UnmergeSource(PathBuf),
    RequestUnmergeAll,
    RemoveSource(PathBuf),
    OpenShimsFolder,
    RequestRestoreSnapshot(String),
    OpenRecoveryFolder,
    ConfirmPending,
    CancelPending,
    OpFinished(OpOutcome),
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
    pub in_flight_ops: usize,
    pub pending_confirm: Option<ConfirmAction>,
    pub toast: Option<Toast>,
}

impl App {
    pub fn is_busy(&self) -> bool {
        self.in_flight_ops > 0
    }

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
        let (manifest, boot_toast) = match Manifest::load(&paths) {
            Ok(m) => (m, None),
            Err(e) => (
                Manifest::default(),
                Some(Toast {
                    message: format!("Failed to load manifest.json: {e}"),
                    is_error: true,
                }),
            ),
        };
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
            in_flight_ops: 0,
            pending_confirm: None,
            toast: boot_toast,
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
                if self.is_busy() {
                    return Task::none();
                }
                self.tray_status = query_tray_status(&self.paths.tray_pid_path);
                if !self.tray_status.active {
                    if let Some(tray_exe) = sibling_exe("pathshim-tray.exe") {
                        match Command::new(tray_exe).spawn() {
                            Ok(_) => {
                                let paths = self.paths.clone();
                                self.in_flight_ops += 1;
                                return Task::perform(
                                    async move {
                                        let mut started = false;
                                        for _ in 0..10 {
                                            std::thread::sleep(std::time::Duration::from_millis(
                                                60,
                                            ));
                                            if query_tray_status(&paths.tray_pid_path).active {
                                                started = true;
                                                break;
                                            }
                                        }
                                        OpOutcome {
                                            toast: Some(if started {
                                                Toast {
                                                    message: "Background tray watcher started"
                                                        .into(),
                                                    is_error: false,
                                                }
                                            } else {
                                                Toast {
                                                    message:
                                                        "Tray process exited before becoming ready"
                                                            .into(),
                                                    is_error: true,
                                                }
                                            }),
                                            rescan_path: false,
                                        }
                                    },
                                    Message::OpFinished,
                                );
                            }
                            Err(e) => self.set_toast(format!("Failed to start tray: {e}"), true),
                        }
                    } else {
                        self.set_toast("pathshim-tray.exe not found beside GUI binary", true);
                    }
                }
            }
            Message::SelectTab(tab) => {
                self.active_tab = tab;
                self.show_add_chooser = false;
                self.pending_confirm = None;
                self.tray_status = query_tray_status(&self.paths.tray_pid_path);
            }
            Message::SearchChanged(q) => {
                self.search_query = q;
            }
            Message::SelectFilter(f) => {
                self.filter = f;
            }
            Message::ToggleEntry(id) => {
                if self.is_busy() {
                    return Task::none();
                }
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
            Message::Rescan => {
                if !self.is_busy() {
                    self.pending_confirm = None;
                    self.refresh_all(true);
                    self.set_toast("Rescanned System and User PATH", false);
                }
            }
            Message::ToggleAddChooser => {
                if !self.is_busy() {
                    self.show_add_chooser = !self.show_add_chooser;
                }
            }
            Message::PickFolder => {
                if self.is_busy() {
                    return Task::none();
                }
                self.show_add_chooser = false;
                self.pending_confirm = None;
                self.in_flight_ops += 1;
                let paths = self.paths.clone();
                return Task::perform(
                    async move {
                        let picked = rfd::FileDialog::new()
                            .set_title("Select folder containing CLI binaries")
                            .pick_folder();
                        match picked {
                            None => OpOutcome {
                                toast: None,
                                rescan_path: false,
                            },
                            Some(folder) => match add_manual_source(&paths, folder) {
                                Ok(report) => OpOutcome {
                                    toast: Some(Toast {
                                        message: format!(
                                            "Added folder ({} active shims)",
                                            report.active_shims.len()
                                        ),
                                        is_error: false,
                                    }),
                                    rescan_path: true,
                                },
                                Err(e) => OpOutcome {
                                    toast: Some(Toast {
                                        message: e.to_string(),
                                        is_error: true,
                                    }),
                                    rescan_path: false,
                                },
                            },
                        }
                    },
                    Message::OpFinished,
                );
            }
            Message::PickBinary => {
                if self.is_busy() {
                    return Task::none();
                }
                self.show_add_chooser = false;
                self.pending_confirm = None;
                self.in_flight_ops += 1;
                let paths = self.paths.clone();
                return Task::perform(
                    async move {
                        let picked = rfd::FileDialog::new()
                            .set_title("Select executable or script")
                            .add_filter(
                                "Executables & Scripts",
                                &["exe", "cmd", "bat", "ps1", "com"],
                            )
                            .pick_file();
                        match picked {
                            None => OpOutcome {
                                toast: None,
                                rescan_path: false,
                            },
                            Some(file) => match add_manual_source(&paths, file) {
                                Ok(report) => OpOutcome {
                                    toast: Some(Toast {
                                        message: format!(
                                            "Added binary ({} active shims)",
                                            report.active_shims.len()
                                        ),
                                        is_error: false,
                                    }),
                                    rescan_path: true,
                                },
                                Err(e) => OpOutcome {
                                    toast: Some(Toast {
                                        message: e.to_string(),
                                        is_error: true,
                                    }),
                                    rescan_path: false,
                                },
                            },
                        }
                    },
                    Message::OpFinished,
                );
            }
            Message::BackupNow => {
                if self.is_busy() {
                    return Task::none();
                }
                self.pending_confirm = None;
                self.in_flight_ops += 1;
                let paths = self.paths.clone();
                return Task::perform(
                    async move {
                        match create_live_snapshot(&paths, "manual backup") {
                            Ok(snap) => OpOutcome {
                                toast: Some(Toast {
                                    message: format!(
                                        "Backup {} saved + EMERGENCY_RESTORE.ps1 updated",
                                        snap.id
                                    ),
                                    is_error: false,
                                }),
                                rescan_path: false,
                            },
                            Err(e) => OpOutcome {
                                toast: Some(Toast {
                                    message: format!("Backup failed: {e}"),
                                    is_error: true,
                                }),
                                rescan_path: false,
                            },
                        }
                    },
                    Message::OpFinished,
                );
            }
            Message::MergeSelected => {
                if self.is_busy() {
                    return Task::none();
                }
                self.pending_confirm = None;
                let entries: Vec<PathEntryInfo> = self
                    .scan
                    .entries
                    .iter()
                    .filter(|e| self.selected_ids.contains(&e.id) && !e.category.is_locked())
                    .cloned()
                    .collect();
                return self.spawn_merge(entries);
            }
            Message::RequestMergeAllSafe => {
                if self.is_busy() {
                    return Task::none();
                }
                let count = self
                    .scan
                    .entries
                    .iter()
                    .filter(|e| e.category.is_default_mergeable())
                    .count();
                let chars = self.scan.safe_chars_savable();
                if count > 0 {
                    self.pending_confirm = Some(ConfirmAction::MergeAllSafe { count, chars });
                }
            }
            Message::SelectShimSubTab(sub) => {
                self.shim_sub_tab = sub;
                self.pending_confirm = None;
            }
            Message::SyncShimsNow => {
                if self.is_busy() {
                    return Task::none();
                }
                self.pending_confirm = None;
                self.in_flight_ops += 1;
                let paths = self.paths.clone();
                return Task::perform(
                    async move {
                        match sync_shims_locked(&paths) {
                            Ok(report) => OpOutcome {
                                toast: Some(Toast {
                                    message: format!(
                                        "Synced shims (+{} / -{}, {} total)",
                                        report.added,
                                        report.removed,
                                        report.active_shims.len()
                                    ),
                                    is_error: false,
                                }),
                                rescan_path: false,
                            },
                            Err(e) => OpOutcome {
                                toast: Some(Toast {
                                    message: format!("Sync failed: {e}"),
                                    is_error: true,
                                }),
                                rescan_path: false,
                            },
                        }
                    },
                    Message::OpFinished,
                );
            }
            Message::SetShimOverride(cmd, target) => {
                if self.is_busy() {
                    return Task::none();
                }
                self.pending_confirm = None;
                self.in_flight_ops += 1;
                let paths = self.paths.clone();
                return Task::perform(
                    async move {
                        match set_shim_override_locked(&paths, cmd.clone(), target) {
                            Ok(_) => OpOutcome {
                                toast: Some(Toast {
                                    message: format!("Updated active target for `{cmd}`"),
                                    is_error: false,
                                }),
                                rescan_path: false,
                            },
                            Err(e) => OpOutcome {
                                toast: Some(Toast {
                                    message: format!("Failed to update override: {e}"),
                                    is_error: true,
                                }),
                                rescan_path: false,
                            },
                        }
                    },
                    Message::OpFinished,
                );
            }
            Message::UnmergeSource(path) => {
                if self.is_busy() {
                    return Task::none();
                }
                self.pending_confirm = None;
                self.in_flight_ops += 1;
                let paths = self.paths.clone();
                return Task::perform(
                    async move {
                        match remove_managed_source(&paths, &path, true) {
                            Ok(_) => OpOutcome {
                                toast: Some(Toast {
                                    message: format!(
                                        "Restored {} back to native PATH",
                                        path.display()
                                    ),
                                    is_error: false,
                                }),
                                rescan_path: true,
                            },
                            Err(e) => OpOutcome {
                                toast: Some(Toast {
                                    message: e.to_string(),
                                    is_error: true,
                                }),
                                rescan_path: false,
                            },
                        }
                    },
                    Message::OpFinished,
                );
            }
            Message::RequestUnmergeAll => {
                if !self.is_busy() && !self.manifest.sources.is_empty() {
                    self.pending_confirm = Some(ConfirmAction::UnmergeAll {
                        count: self.manifest.sources.len(),
                    });
                }
            }
            Message::RemoveSource(path) => {
                if self.is_busy() {
                    return Task::none();
                }
                self.pending_confirm = None;
                self.in_flight_ops += 1;
                let paths = self.paths.clone();
                return Task::perform(
                    async move {
                        match remove_managed_source(&paths, &path, false) {
                            Ok(_) => OpOutcome {
                                toast: Some(Toast {
                                    message: format!("Removed {} from PathShim", path.display()),
                                    is_error: false,
                                }),
                                rescan_path: false,
                            },
                            Err(e) => OpOutcome {
                                toast: Some(Toast {
                                    message: e.to_string(),
                                    is_error: true,
                                }),
                                rescan_path: false,
                            },
                        }
                    },
                    Message::OpFinished,
                );
            }
            Message::OpenShimsFolder => {
                let _ = self.paths.ensure_dirs();
                let _ = Command::new("explorer.exe")
                    .arg(&self.paths.shims_dir)
                    .spawn();
            }
            Message::RequestRestoreSnapshot(id) => {
                if !self.is_busy() {
                    self.pending_confirm = Some(ConfirmAction::RestoreSnapshot { id });
                }
            }
            Message::OpenRecoveryFolder => {
                let _ = self.paths.ensure_dirs();
                let _ = Command::new("explorer.exe")
                    .arg(&self.paths.recovery_dir)
                    .spawn();
            }
            Message::ConfirmPending => {
                if self.is_busy() {
                    return Task::none();
                }
                let Some(action) = self.pending_confirm.take() else {
                    return Task::none();
                };
                match action {
                    ConfirmAction::MergeAllSafe { .. } => {
                        let entries: Vec<PathEntryInfo> = self
                            .scan
                            .entries
                            .iter()
                            .filter(|e| e.category.is_default_mergeable())
                            .cloned()
                            .collect();
                        return self.spawn_merge(entries);
                    }
                    ConfirmAction::RestoreSnapshot { id } => {
                        self.in_flight_ops += 1;
                        let paths = self.paths.clone();
                        return Task::perform(
                            async move {
                                match restore_snapshot_by_id(&paths, &id) {
                                    Ok(snap) => OpOutcome {
                                        toast: Some(Toast {
                                            message: format!(
                                                "Restored PATH from snapshot {}",
                                                snap.id
                                            ),
                                            is_error: false,
                                        }),
                                        rescan_path: true,
                                    },
                                    Err(e) => OpOutcome {
                                        toast: Some(Toast {
                                            message: format!("Restore failed: {e}"),
                                            is_error: true,
                                        }),
                                        rescan_path: false,
                                    },
                                }
                            },
                            Message::OpFinished,
                        );
                    }
                    ConfirmAction::UnmergeAll { .. } => {
                        self.in_flight_ops += 1;
                        let paths = self.paths.clone();
                        return Task::perform(
                            async move {
                                match unmerge_all_sources(&paths) {
                                    Ok(_) => OpOutcome {
                                        toast: Some(Toast {
                                            message:
                                                "Unmerged all sources back to native Windows PATH"
                                                    .into(),
                                            is_error: false,
                                        }),
                                        rescan_path: true,
                                    },
                                    Err(e) => OpOutcome {
                                        toast: Some(Toast {
                                            message: format!("Unmerge failed: {e}"),
                                            is_error: true,
                                        }),
                                        rescan_path: false,
                                    },
                                }
                            },
                            Message::OpFinished,
                        );
                    }
                }
            }
            Message::CancelPending => {
                self.pending_confirm = None;
            }
            Message::OpFinished(outcome) => {
                self.in_flight_ops = self.in_flight_ops.saturating_sub(1);
                self.pending_confirm = None;
                self.refresh_all(outcome.rescan_path);
                if let Some(t) = outcome.toast {
                    self.toast = Some(t);
                }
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

        if let Some(confirm) = &self.pending_confirm {
            let prompt = match confirm {
                ConfirmAction::MergeAllSafe { count, chars } => format!(
                    "Merge {count} safe entries into PathShim (-{} chars)? A backup snapshot will be created first.",
                    format_num(*chars)
                ),
                ConfirmAction::RestoreSnapshot { id } => format!(
                    "Restore System and User PATH from snapshot {id}? Current PATH will be backed up first."
                ),
                ConfirmAction::UnmergeAll { count } => format!(
                    "Restore all {count} managed sources back to native Windows PATH and remove shims?"
                ),
            };

            let confirm_bar = container(
                row![
                    text(prompt).size(12).color(theme::BADGE_WARN_TEXT),
                    space::horizontal(),
                    button(text("Cancel").size(11.5))
                        .padding([4, 10])
                        .style(theme::secondary_button)
                        .on_press(Message::CancelPending),
                    button(text("Confirm").size(11.5))
                        .padding([4, 12])
                        .style(theme::primary_button)
                        .on_press_maybe((!self.is_busy()).then_some(Message::ConfirmPending)),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            )
            .width(Length::Fill)
            .padding([7, 12])
            .style(theme::badge_pill(
                theme::BADGE_WARN_BG,
                theme::BADGE_WARN_BORDER,
                theme::BADGE_WARN_TEXT,
            ));

            content =
                content.push(container(confirm_bar).padding(theme::pad4(0.0, 18.0, 10.0, 18.0)));
        }

        if let Some(toast) = &self.toast {
            let bar = container(
                row![
                    text(&toast.message).size(12),
                    space::horizontal(),
                    button(text("Dismiss").size(11))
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

    fn spawn_merge(&mut self, entries: Vec<PathEntryInfo>) -> Task<Message> {
        if entries.is_empty() {
            self.set_toast("No mergeable entries selected", true);
            return Task::none();
        }
        self.in_flight_ops += 1;
        let paths = self.paths.clone();
        Task::perform(
            async move {
                match merge_selected_entries(&paths, &entries) {
                    Ok(outcome) => {
                        let total_saved = outcome.system_chars_saved + outcome.user_chars_saved;
                        OpOutcome {
                            toast: Some(Toast {
                                message: format!(
                                    "Merged {} entries (-{} chars, {} active shims). Snapshot {} saved.",
                                    outcome.merged_count,
                                    format_num(total_saved),
                                    outcome.sync.active_shims.len(),
                                    outcome.snapshot.id
                                ),
                                is_error: false,
                            }),
                            rescan_path: true,
                        }
                    }
                    Err(e) => OpOutcome {
                        toast: Some(Toast {
                            message: e.to_string(),
                            is_error: true,
                        }),
                        rescan_path: false,
                    },
                }
            },
            Message::OpFinished,
        )
    }

    fn refresh_all(&mut self, rescan_path: bool) {
        if rescan_path && let Ok(scan) = scan_live_path(&self.paths) {
            self.selected_ids = default_selection(&scan);
            self.scan = scan;
        }
        match Manifest::load(&self.paths) {
            Ok(m) => {
                self.manifest = m;
                self.resolved_shims = resolve_shims(&self.manifest);
            }
            Err(e) => {
                self.set_toast(format!("Failed to reload manifest.json: {e}"), true);
            }
        }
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

        // Surface actionable entries (safe to merge, duplicates, dead) first,
        // followed by shared-DLL cautions and locked OS/DLL-only entries.
        items.sort_by_key(|e| (category_sort_rank(e.category), e.id));
        items
    }
}

fn category_sort_rank(cat: EntryCategory) -> u8 {
    match cat {
        EntryCategory::AlreadyManaged => 0,
        EntryCategory::SafeToMerge => 1,
        EntryCategory::Duplicate => 2,
        EntryCategory::Empty | EntryCategory::Missing => 3,
        EntryCategory::SharedDlls => 4,
        EntryCategory::DllOnly => 5,
        EntryCategory::OsProtected => 6,
        EntryCategory::ManagedShims => 7,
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
    container(space::horizontal())
        .width(Length::Fill)
        .height(Length::Fixed(1.0))
        .style(theme::divider_line)
        .into()
}

pub fn format_num(n: usize) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (idx, ch) in s.chars().rev().enumerate() {
        if idx > 0 && idx.is_multiple_of(3) {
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
