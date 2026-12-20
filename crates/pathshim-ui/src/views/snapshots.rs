use iced::widget::{button, column, container, row, scrollable, space, text};
use iced::{Alignment, Element, Font, Length};

use crate::app::{App, Message, divider, format_num, middle_truncate};
use crate::icons;
use crate::theme;

pub fn view(app: &App) -> Element<'_, Message> {
    let rec_display = middle_truncate(&app.paths.recovery_dir.to_string_lossy(), 44);
    let toolbar = container(
        row![
            text(format!("Recovery directory: {rec_display}"))
                .size(12)
                .font(Font::MONOSPACE)
                .color(theme::TEXT_MUTED),
            space::horizontal(),
            button(
                row![
                    icons::save(13.0, theme::TEXT_PATH),
                    text("Snapshot Now").size(12.5),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
            )
            .padding([6, 12])
            .style(theme::secondary_button)
            .on_press_maybe((!app.is_busy()).then_some(Message::BackupNow)),
            button(text("Open Recovery Folder").size(12.5))
                .padding([6, 12])
                .style(theme::secondary_button)
                .on_press(Message::OpenRecoveryFolder),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding(theme::pad4(12.0, 18.0, 10.0, 18.0));

    let mut list_col = column![].width(Length::Fill);

    if app.snapshots.is_empty() {
        list_col = list_col.push(
            container(
                text(
                    "No snapshots yet. A snapshot and EMERGENCY_RESTORE.ps1 are created automatically before every PATH edit.",
                )
                .size(13)
                .color(theme::TEXT_MUTED),
            )
            .width(Length::Fill)
            .padding(28)
            .center_x(Length::Fill),
        );
    } else {
        for (idx, snap) in app.snapshots.iter().enumerate() {
            if idx > 0 {
                list_col = list_col.push(divider());
            }
            let valid = snap.verify();
            let (badge_txt, bg, border, fg) = if valid {
                (
                    "Verified",
                    theme::BADGE_SAFE_BG,
                    theme::BADGE_SAFE_BORDER,
                    theme::BADGE_SAFE_TEXT,
                )
            } else {
                (
                    "Corrupt",
                    theme::BADGE_WARN_BG,
                    theme::BADGE_WARN_BORDER,
                    theme::BADGE_WARN_TEXT,
                )
            };

            let restore_btn = button(text("Restore").size(12))
                .padding([5, 12])
                .style(theme::secondary_button)
                .on_press_maybe(
                    (valid && !app.is_busy())
                        .then(|| Message::RequestRestoreSnapshot(snap.id.clone())),
                );

            let line = row![
                column![
                    text(&snap.id)
                        .size(13)
                        .font(Font::MONOSPACE)
                        .color(theme::TEXT_PRIMARY),
                    text(&snap.reason).size(12).color(theme::TEXT_MUTED),
                ]
                .spacing(2)
                .width(Length::Fill),
                text(format!(
                    "Sys {}c · User {}c",
                    format_num(snap.system_path.len()),
                    format_num(snap.user_path.len())
                ))
                .size(12)
                .color(theme::TEXT_MUTED),
                container(text(badge_txt).size(11.5).color(fg))
                    .padding([3, 10])
                    .style(theme::badge_pill(bg, border, fg)),
                restore_btn,
            ]
            .spacing(12)
            .align_y(Alignment::Center);

            list_col = list_col.push(container(line).width(Length::Fill).padding([10, 14]));
        }
    }

    let card = container(
        scrollable(list_col)
            .height(Length::Fill)
            .style(theme::slim_scrollable),
    )
    .width(Length::Fill)
    .height(Length::Fill)
    .style(theme::surface_card);

    column![
        toolbar,
        container(card)
            .width(Length::Fill)
            .height(Length::Fill)
            .padding(theme::pad4(0.0, 18.0, 16.0, 18.0)),
    ]
    .height(Length::Fill)
    .into()
}
