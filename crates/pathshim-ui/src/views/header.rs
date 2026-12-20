use iced::widget::{button, column, container, row, space, text};
use iced::{Alignment, Element, Length};
use pathshim_core::scanner::PATH_SOFT_LIMIT;

use crate::app::{ActiveTab, App, Message, format_num};
use crate::theme;

pub fn view(app: &App) -> Element<'_, Message> {
    let shims_label = format!("Managed Shims ({})", app.resolved_shims.len());

    let tabs = container(
        row![
            button(text("PATH Scanner").size(13))
                .padding([6, 13])
                .style(theme::tab_button(app.active_tab == ActiveTab::Scanner))
                .on_press(Message::SelectTab(ActiveTab::Scanner)),
            button(text(shims_label).size(13))
                .padding([6, 13])
                .style(theme::tab_button(app.active_tab == ActiveTab::Shims))
                .on_press(Message::SelectTab(ActiveTab::Shims)),
            button(text("Snapshots").size(13))
                .padding([6, 13])
                .style(theme::tab_button(app.active_tab == ActiveTab::Snapshots))
                .on_press(Message::SelectTab(ActiveTab::Snapshots)),
        ]
        .spacing(2),
    )
    .padding(3)
    .style(theme::segmented_track);

    let sys_meter = path_meter("System PATH", app.scan.system_chars);
    let usr_meter = path_meter("User PATH", app.scan.user_chars);

    let meters = row![sys_meter, usr_meter]
        .spacing(20)
        .align_y(Alignment::Center);

    container(row![tabs, space::horizontal(), meters].align_y(Alignment::Center))
        .width(Length::Fill)
        .padding([12, 18])
        .into()
}

fn path_meter<'a>(label: &'a str, chars: usize) -> Element<'a, Message> {
    let ratio = (chars as f32 / PATH_SOFT_LIMIT as f32).clamp(0.0, 1.0);
    let bar_width = 162.0;
    let fill_width = (bar_width * ratio).max(if chars > 0 { 4.0 } else { 0.0 });

    let fill_color = if chars > PATH_SOFT_LIMIT {
        theme::RED_BAR
    } else if chars > 1_300 {
        theme::AMBER_BAR
    } else {
        theme::GREEN_DOT
    };

    let track = container(
        container(space::horizontal())
            .width(Length::Fixed(fill_width))
            .height(Length::Fixed(5.0))
            .style(theme::progress_fill(fill_color)),
    )
    .width(Length::Fixed(bar_width))
    .height(Length::Fixed(5.0))
    .style(theme::progress_track);

    column![
        text(format!("{label}: {} chars", format_num(chars)))
            .size(12)
            .color(theme::TEXT_MUTED),
        track,
    ]
    .spacing(6)
    .into()
}
