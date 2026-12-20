#![windows_subsystem = "windows"]

mod app;
mod icons;
mod theme;
mod views;

use iced::window;
use iced::{Font, Size};

fn main() -> iced::Result {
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
