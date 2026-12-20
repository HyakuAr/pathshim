use iced::border::Radius;
use iced::widget::{button, container, mouse_area, row, space, text};
use iced::{Alignment, Background, Element, Font, Length, font::Weight};

use crate::app::{App, Message};
use crate::icons;
use crate::theme;

pub fn view(app: &App) -> Element<'_, Message> {
    let dot_color = if app.tray_status.active {
        theme::GREEN_DOT
    } else {
        theme::TEXT_DIM
    };

    let tray_label = if app.tray_status.active {
        if let Some(bytes) = app.tray_status.working_set_bytes {
            let mb = bytes as f64 / (1024.0 * 1024.0);
            format!("Tray Active · {mb:.1} MB")
        } else {
            "Tray Active".to_owned()
        }
    } else {
        "Tray Offline · Start".to_owned()
    };

    let dot = container(space::horizontal())
        .width(Length::Fixed(7.0))
        .height(Length::Fixed(7.0))
        .style(move |_| container::Style {
            background: Some(Background::Color(dot_color)),
            border: iced::Border {
                radius: Radius::from(4.0),
                ..Default::default()
            },
            ..Default::default()
        });

    let tray_pill = button(
        row![dot, text(tray_label).size(11.5).color(theme::TEXT_MUTED)]
            .spacing(7)
            .align_y(Alignment::Center),
    )
    .padding([4, 10])
    .style(theme::tray_pill_style)
    .on_press_maybe((!app.is_busy()).then_some(Message::ToggleTray));

    let title_font = Font {
        weight: Weight::Semibold,
        ..Font::with_name("Segoe UI")
    };

    let brand = mouse_area(
        row![
            icons::logo(21.0),
            text("PathShim")
                .size(16)
                .font(title_font)
                .color(theme::TEXT_PRIMARY),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    )
    .on_press(Message::DragWindow);

    let drag_region = mouse_area(
        container(space::horizontal())
            .width(Length::Fill)
            .height(Length::Fixed(44.0)),
    )
    .on_press(Message::DragWindow);

    let controls = row![
        button(icons::minimize(11.0, theme::TEXT_MUTED))
            .padding([7, 11])
            .style(theme::window_control_button(false))
            .on_press(Message::MinimizeWindow),
        button(icons::maximize(11.0, theme::TEXT_MUTED))
            .padding([7, 11])
            .style(theme::window_control_button(false))
            .on_press(Message::ToggleMaximizeWindow),
        button(icons::close(11.0, theme::TEXT_MUTED))
            .padding([7, 11])
            .style(theme::window_control_button(true))
            .on_press(Message::CloseWindow),
    ]
    .spacing(2)
    .align_y(Alignment::Center);

    container(
        row![brand, tray_pill, drag_region, controls]
            .spacing(10)
            .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .height(Length::Fixed(46.0))
    .padding([0, 14])
    .into()
}
