#![windows_subsystem = "windows"]

use std::fs;
use std::mem::{size_of, zeroed};
use std::path::PathBuf;
use std::process::Command;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicIsize, AtomicU32, Ordering};
use std::thread;

use pathshim_core::manifest::{DEFAULT_DRIFT_CHECK_SECS, Manifest};
use pathshim_core::ops::{reconcile_path_drift, toggle_auto_clean_drift_locked};
use pathshim_core::paths::{AppPaths, sibling_exe};
use pathshim_core::registry::{TRAY_MUTEX_NAME, is_autostart_enabled, set_autostart, to_wide_null};
use pathshim_core::shim_mgr::sync_shims_locked;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HWND, INVALID_HANDLE_VALUE, LPARAM,
    LRESULT, POINT, WAIT_FAILED, WAIT_OBJECT_0, WPARAM,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE, FindCloseChangeNotification,
    FindFirstChangeNotificationW, FindNextChangeNotification,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateMutexW, INFINITE, SetEvent, WaitForMultipleObjects, WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NIN_BALLOONUSERCLICK, NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIcon, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon,
    DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW, HICON, MF_CHECKED,
    MF_SEPARATOR, MF_STRING, MF_UNCHECKED, MSG, PostMessageW, PostQuitMessage, RegisterClassW,
    RegisterWindowMessageW, SetForegroundWindow, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RIGHTBUTTON,
    TrackPopupMenu, TranslateMessage, WM_APP, WM_COMMAND, WM_DESTROY, WM_LBUTTONUP, WM_NULL,
    WM_RBUTTONUP, WNDCLASSW,
};

const WM_TRAY_ICON: u32 = WM_APP + 1;
const TRAY_ICON_ID: u32 = 1;

const IDM_OPEN: usize = 1001;
const IDM_SYNC: usize = 1002;
const IDM_CHECK_DRIFT: usize = 1005;
const IDM_AUTOCLEAN: usize = 1006;
const IDM_AUTOSTART: usize = 1003;
const IDM_EXIT: usize = 1004;

const MAX_WATCHED_DIRS: usize = 62;

static WM_TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);
static TRAY_HICON: AtomicIsize = AtomicIsize::new(0);
static TRAY_HWND: AtomicIsize = AtomicIsize::new(0);

fn main() {
    let Ok(paths) = AppPaths::discover() else {
        return;
    };
    let _ = paths.ensure_dirs();

    let mutex_name = to_wide_null(TRAY_MUTEX_NAME);
    let mutex = unsafe { CreateMutexW(null(), 1, mutex_name.as_ptr()) };
    if mutex.is_null() {
        return;
    }
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        unsafe {
            CloseHandle(mutex);
        }
        return;
    }

    let _ = fs::write(&paths.tray_pid_path, std::process::id().to_string());

    let stop_event = unsafe { CreateEventW(null(), 1, 0, null()) };
    let stop_event_raw = stop_event as isize;

    let watcher_paths = paths.clone();
    let watcher_handle = thread::spawn(move || {
        run_folder_watcher(watcher_paths, stop_event_raw);
    });

    let drift_paths = paths.clone();
    let drift_handle = thread::spawn(move || {
        run_drift_watcher(drift_paths, stop_event_raw);
    });

    run_tray_message_loop();

    if !stop_event.is_null() {
        unsafe {
            SetEvent(stop_event);
        }
    }
    let _ = watcher_handle.join();
    let _ = drift_handle.join();
    if !stop_event.is_null() {
        unsafe {
            CloseHandle(stop_event);
        }
    }

    let _ = fs::remove_file(&paths.tray_pid_path);
    unsafe {
        CloseHandle(mutex);
    }
}

fn run_tray_message_loop() {
    let class_name = to_wide_null("PathShimTrayWindowClass");
    let taskbar_msg_name = to_wide_null("TaskbarCreated");
    let hinstance = unsafe { GetModuleHandleW(null()) };

    let tb_msg = unsafe { RegisterWindowMessageW(taskbar_msg_name.as_ptr()) };
    WM_TASKBAR_CREATED.store(tb_msg, Ordering::SeqCst);

    let wc = WNDCLASSW {
        lpfnWndProc: Some(window_proc),
        hInstance: hinstance,
        lpszClassName: class_name.as_ptr(),
        ..unsafe { zeroed() }
    };
    unsafe {
        RegisterClassW(&wc);
    }

    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class_name.as_ptr(),
            class_name.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            null_mut(),
            null_mut(),
            hinstance,
            null(),
        )
    };
    if hwnd.is_null() {
        return;
    }

    let hicon = create_cube_tray_icon();
    TRAY_HICON.store(hicon as isize, Ordering::SeqCst);
    TRAY_HWND.store(hwnd as isize, Ordering::SeqCst);

    add_tray_icon(hwnd, hicon);

    unsafe {
        let mut msg: MSG = zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        let mut nid: NOTIFYICONDATAW = zeroed();
        nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = TRAY_ICON_ID;
        Shell_NotifyIconW(NIM_DELETE, &nid);

        TRAY_HWND.store(0, Ordering::SeqCst);
        TRAY_HICON.store(0, Ordering::SeqCst);
        if !hicon.is_null() {
            DestroyIcon(hicon);
        }
    }
}

fn add_tray_icon(hwnd: HWND, hicon: HICON) {
    let mut nid: NOTIFYICONDATAW = unsafe { zeroed() };
    nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = TRAY_ICON_ID;
    nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    nid.uCallbackMessage = WM_TRAY_ICON;
    nid.hIcon = hicon;

    let tip = to_wide_null("PathShim — Active");
    let len = tip.len().min(nid.szTip.len());
    nid.szTip[..len].copy_from_slice(&tip[..len]);

    unsafe {
        Shell_NotifyIconW(NIM_ADD, &nid);
    }
}

fn show_tray_balloon(title: &str, body: &str) {
    let hwnd = TRAY_HWND.load(Ordering::Relaxed) as HWND;
    if hwnd.is_null() {
        return;
    }
    let mut nid: NOTIFYICONDATAW = unsafe { zeroed() };
    nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = TRAY_ICON_ID;
    nid.uFlags = NIF_INFO;
    nid.dwInfoFlags = NIIF_INFO;

    let title_w = to_wide_null(title);
    let tlen = title_w.len().min(nid.szInfoTitle.len());
    nid.szInfoTitle[..tlen].copy_from_slice(&title_w[..tlen]);

    let body_w = to_wide_null(body);
    let blen = body_w.len().min(nid.szInfo.len());
    nid.szInfo[..blen].copy_from_slice(&body_w[..blen]);

    unsafe {
        Shell_NotifyIconW(NIM_MODIFY, &nid);
    }
}

unsafe extern "system" fn window_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let taskbar_created = WM_TASKBAR_CREATED.load(Ordering::Relaxed);
    if taskbar_created != 0 && msg == taskbar_created {
        let hicon = TRAY_HICON.load(Ordering::Relaxed) as HICON;
        if !hicon.is_null() {
            add_tray_icon(hwnd, hicon);
        }
        return 0;
    }

    match msg {
        WM_TRAY_ICON => {
            let event = (lparam & 0xFFFF) as u32;
            if event == WM_LBUTTONUP || event == NIN_BALLOONUSERCLICK {
                launch_ui();
            } else if event == WM_RBUTTONUP {
                show_context_menu(hwnd);
            }
            0
        }
        WM_COMMAND => {
            let cmd = wparam & 0xFFFF;
            match cmd {
                IDM_OPEN => launch_ui(),
                IDM_SYNC => trigger_sync(),
                IDM_CHECK_DRIFT => trigger_drift_check(),
                IDM_AUTOCLEAN => toggle_autoclean(),
                IDM_AUTOSTART => toggle_autostart(),
                IDM_EXIT => unsafe {
                    DestroyWindow(hwnd);
                },
                _ => {}
            }
            0
        }
        WM_DESTROY => unsafe {
            PostQuitMessage(0);
            0
        },
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

fn show_context_menu(hwnd: HWND) {
    let (autoclean_on, interval_secs) = AppPaths::discover()
        .ok()
        .and_then(|p| Manifest::load(&p).ok())
        .map(|m| (m.auto_clean_drift, m.effective_drift_interval_secs()))
        .unwrap_or((true, DEFAULT_DRIFT_CHECK_SECS));

    unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return;
        }
        let open_txt = to_wide_null("Open PathShim");
        let sync_txt = to_wide_null("Sync Shims Now");
        let drift_txt = to_wide_null("Check PATH Drift Now");
        let autoclean_txt = to_wide_null(&format!("Auto-clean PATH drift ({interval_secs}s)"));
        let auto_txt = to_wide_null("Start with Windows");
        let exit_txt = to_wide_null("Exit");

        let autoclean_flag = if autoclean_on {
            MF_STRING | MF_CHECKED
        } else {
            MF_STRING | MF_UNCHECKED
        };
        let auto_flag = if is_autostart_enabled() {
            MF_STRING | MF_CHECKED
        } else {
            MF_STRING | MF_UNCHECKED
        };

        AppendMenuW(menu, MF_STRING, IDM_OPEN, open_txt.as_ptr());
        AppendMenuW(menu, MF_STRING, IDM_SYNC, sync_txt.as_ptr());
        AppendMenuW(menu, MF_STRING, IDM_CHECK_DRIFT, drift_txt.as_ptr());
        AppendMenuW(menu, MF_SEPARATOR, 0, null());
        AppendMenuW(menu, autoclean_flag, IDM_AUTOCLEAN, autoclean_txt.as_ptr());
        AppendMenuW(menu, auto_flag, IDM_AUTOSTART, auto_txt.as_ptr());
        AppendMenuW(menu, MF_SEPARATOR, 0, null());
        AppendMenuW(menu, MF_STRING, IDM_EXIT, exit_txt.as_ptr());

        let mut pt: POINT = zeroed();
        GetCursorPos(&mut pt);
        SetForegroundWindow(hwnd);
        TrackPopupMenu(
            menu,
            TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON,
            pt.x,
            pt.y,
            0,
            hwnd,
            null(),
        );
        // Required per KB135788 so subsequent clicks dismiss the tray menu cleanly.
        PostMessageW(hwnd, WM_NULL, 0, 0);
        DestroyMenu(menu);
    }
}

fn launch_ui() {
    if let Some(ui_exe) = sibling_exe("pathshim-ui.exe") {
        let _ = Command::new(ui_exe).spawn();
    }
}

fn trigger_sync() {
    thread::spawn(|| {
        if let Ok(paths) = AppPaths::discover() {
            let _ = sync_shims_locked(&paths);
        }
    });
}

fn trigger_drift_check() {
    thread::spawn(|| {
        if let Ok(paths) = AppPaths::discover()
            && let Ok(report) = reconcile_path_drift(&paths)
        {
            if !report.user_removed.is_empty() {
                show_tray_balloon(
                    "PathShim cleaned User PATH",
                    &format!(
                        "Removed {} duplicate managed folder(s) re-added to User PATH.",
                        report.user_removed.len()
                    ),
                );
            } else if !report.system_drift.is_empty() {
                show_tray_balloon(
                    "System PATH drift detected",
                    &format!(
                        "{} managed folder(s) reappeared in System PATH. Click to review and clean.",
                        report.system_drift.len()
                    ),
                );
            }
        }
    });
}

fn toggle_autoclean() {
    thread::spawn(|| {
        if let Ok(paths) = AppPaths::discover() {
            let _ = toggle_auto_clean_drift_locked(&paths);
        }
    });
}

fn toggle_autostart() {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let next = !is_autostart_enabled();
    let _ = set_autostart(&exe, next);
}

/// Periodically checks User and System PATH against managed folders in
/// `manifest.json`. Removes duplicates from User PATH automatically and sends
/// a deduplicated notification when System PATH drifts.
fn run_drift_watcher(paths: AppPaths, stop_event_raw: isize) {
    let stop_event = stop_event_raw as HANDLE;
    if stop_event.is_null() {
        return;
    }

    let mut last_notified_sys_drift: Vec<String> = Vec::new();

    loop {
        let interval_ms = Manifest::load(&paths)
            .map(|m| m.effective_drift_interval_secs())
            .unwrap_or(DEFAULT_DRIFT_CHECK_SECS)
            .saturating_mul(1_000)
            .min(u32::MAX as u64) as u32;

        if wait_stop_or_timeout(stop_event, interval_ms) {
            return;
        }

        if let Ok(report) = reconcile_path_drift(&paths) {
            if !report.user_removed.is_empty() {
                show_tray_balloon(
                    "PathShim cleaned User PATH",
                    &format!(
                        "Automatically removed {} re-added managed folder(s) from User PATH.",
                        report.user_removed.len()
                    ),
                );
            }

            if report.system_drift.is_empty() {
                last_notified_sys_drift.clear();
            } else if report.system_drift != last_notified_sys_drift {
                show_tray_balloon(
                    "System PATH drift detected",
                    &format!(
                        "{} managed folder(s) reappeared in System PATH. Click to open PathShim.",
                        report.system_drift.len()
                    ),
                );
                last_notified_sys_drift = report.system_drift;
            }
        }
    }
}

/// Blocks on OS directory change notifications (zero polling, ~0% CPU at idle).
/// Keeps watch handles alive across events and only rebuilds them when
/// `manifest.json` changes in `data_dir` or an OS wait error occurs.
fn run_folder_watcher(paths: AppPaths, stop_event_raw: isize) {
    let stop_event = stop_event_raw as HANDLE;
    if stop_event.is_null() {
        return;
    }

    'rebuild: loop {
        let mut watch_dirs: Vec<PathBuf> = vec![paths.data_dir.clone()];
        if let Ok(manifest) = Manifest::load(&paths) {
            for dir in manifest
                .watched_folders()
                .into_iter()
                .take(MAX_WATCHED_DIRS)
            {
                watch_dirs.push(dir);
            }
        }

        let mut handles: Vec<HANDLE> = Vec::with_capacity(watch_dirs.len() + 1);
        handles.push(stop_event);
        let mut data_dir_idx: Option<usize> = None;

        for (idx, dir) in watch_dirs.iter().enumerate() {
            let flags = if idx == 0 {
                FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE
            } else {
                FILE_NOTIFY_CHANGE_FILE_NAME
            };
            let wide = to_wide_null(&dir.to_string_lossy());
            let h = unsafe { FindFirstChangeNotificationW(wide.as_ptr(), 0, flags) };
            if !h.is_null() && h != INVALID_HANDLE_VALUE {
                if idx == 0 {
                    data_dir_idx = Some(handles.len());
                }
                handles.push(h);
            }
        }

        loop {
            let wait_result = unsafe {
                WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, INFINITE)
            };

            if wait_result == WAIT_FAILED {
                close_watch_handles(&handles[1..]);
                if wait_stop_or_timeout(stop_event, 2_000) {
                    return;
                }
                continue 'rebuild;
            }

            let signaled_idx = wait_result.wrapping_sub(WAIT_OBJECT_0) as usize;
            if signaled_idx == 0 {
                close_watch_handles(&handles[1..]);
                return;
            }

            if signaled_idx >= handles.len() {
                close_watch_handles(&handles[1..]);
                if wait_stop_or_timeout(stop_event, 1_000) {
                    return;
                }
                continue 'rebuild;
            }

            // Debounce bursts while remaining immediately interruptible on shutdown.
            if wait_stop_or_timeout(stop_event, 450) {
                close_watch_handles(&handles[1..]);
                return;
            }

            if Some(signaled_idx) == data_dir_idx {
                close_watch_handles(&handles[1..]);
                continue 'rebuild;
            }

            // Re-arm notification before syncing so changes arriving during sync are not missed.
            let rearmed = unsafe { FindNextChangeNotification(handles[signaled_idx]) != 0 };
            let _ = sync_shims_locked(&paths);

            if !rearmed {
                close_watch_handles(&handles[1..]);
                continue 'rebuild;
            }
        }
    }
}

fn wait_stop_or_timeout(stop_event: HANDLE, ms: u32) -> bool {
    unsafe { WaitForSingleObject(stop_event, ms) == WAIT_OBJECT_0 }
}

fn close_watch_handles(handles: &[HANDLE]) {
    for &h in handles {
        unsafe {
            FindCloseChangeNotification(h);
        }
    }
}

/// Builds a 16x16 isometric blue cube tray icon in memory with no external asset files.
fn create_cube_tray_icon() -> HICON {
    const W: usize = 16;
    const H: usize = 16;
    let mut bgra = [0u8; W * H * 4];
    let mut mask = [0xFFu8; (W / 8) * H];

    for y in 0..H {
        for x in 0..W {
            let dx = x as f32 - 7.5;
            let dy = y as f32 - 7.5;
            // Hexagonal silhouette of an isometric cube.
            let in_hex = dx.abs() <= 6.2 && dy.abs() <= 6.8 && (dx.abs() * 0.58 + dy.abs()) <= 8.6;
            if !in_hex {
                continue;
            }

            let (r, g, b) = if dy < -0.25 * dx.abs() {
                (96u8, 165u8, 250u8) // top face
            } else if dx < 0.0 {
                (59u8, 130u8, 246u8) // left face
            } else {
                (29u8, 78u8, 216u8) // right face
            };

            let off = (y * W + x) * 4;
            bgra[off] = b;
            bgra[off + 1] = g;
            bgra[off + 2] = r;
            bgra[off + 3] = 255;

            let byte_idx = y * 2 + (x / 8);
            let bit = 7 - (x % 8);
            mask[byte_idx] &= !(1 << bit);
        }
    }

    unsafe {
        let hinst = GetModuleHandleW(null());
        CreateIcon(
            hinst,
            W as i32,
            H as i32,
            1,
            32,
            mask.as_ptr(),
            bgra.as_ptr(),
        )
    }
}
