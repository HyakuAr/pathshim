#![windows_subsystem = "windows"]

mod app;
mod icons;
mod theme;
mod views;

use std::ptr::null;

use iced::window;
use iced::{Font, Size};
use pathshim_core::registry::to_wide_null;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE};
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    FindWindowW, SW_RESTORE, SetForegroundWindow, ShowWindow,
};

const UI_MUTEX_NAME: &str = r"Local\PathShimUiMutex";

struct SingleInstanceGuard(HANDLE);

impl SingleInstanceGuard {
    fn acquire() -> Option<Self> {
        let name = to_wide_null(UI_MUTEX_NAME);
        let handle = unsafe { CreateMutexW(null(), 1, name.as_ptr()) };
        if handle.is_null() {
            return None;
        }
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            unsafe {
                CloseHandle(handle);
                let title = to_wide_null("PathShim");
                let hwnd = FindWindowW(null(), title.as_ptr());
                if !hwnd.is_null() {
                    ShowWindow(hwnd, SW_RESTORE);
                    SetForegroundWindow(hwnd);
                }
            }
            return None;
        }
        Some(Self(handle))
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

fn main() -> iced::Result {
    let Some(_instance) = SingleInstanceGuard::acquire() else {
        return Ok(());
    };

    iced::application(app::App::boot, app::App::update, app::App::view)
        .title("PathShim")
        .theme(|_: &app::App| theme::app_theme())
        .default_font(Font::with_name("Segoe UI"))
        .window(window::Settings {
            size: Size::new(920.0, 590.0),
            min_size: Some(Size::new(800.0, 500.0)),
            decorations: false,
            resizable: true,
            position: window::Position::Centered,
            ..Default::default()
        })
        .run()
}
