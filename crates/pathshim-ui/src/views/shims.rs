use iced::widget::{button, column, container, row, scrollable, space, text};
use iced::{Alignment, Element, Font, Length};
use pathshim_core::manifest::SourceKind;
use pathshim_core::pe::PeSubsystem;
use pathshim_core::registry::PathScope;

use crate::app::{App, Message, ShimSubTab, divider, middle_truncate};
use crate::theme;

pub fn view(app: &App) -> Element<'_, Message> {
    let collision_count = app
        .resolved_shims
        .iter()
        .filter(|s| !s.alternatives.is_empty())
        .count();

    let sub_tabs = row![
        button(text(format!("Active Shims ({})", app.resolved_shims.len())).size(12.5))
            .padding([6, 12])
            .style(theme::filter_chip(app.shim_sub_tab == ShimSubTab::Active))
            .on_press(Message::SelectShimSubTab(ShimSubTab::Active)),
        button(text(format!("Sources ({})", app.manifest.sources.len())).size(12.5))
            .padding([6, 12])
            .style(theme::filter_chip(app.shim_sub_tab == ShimSubTab::Sources))
            .on_press(Message::SelectShimSubTab(ShimSubTab::Sources)),
        button(text(format!("Collisions ({collision_count})")).size(12.5))
            .padding([6, 12])
            .style(theme::filter_chip(
                app.shim_sub_tab == ShimSubTab::Collisions,
            ))
            .on_press(Message::SelectShimSubTab(ShimSubTab::Collisions)),
    ]
    .spacing(8);

    let actions = row![
        button(text("Sync Now").size(12.5))
            .padding([6, 12])
            .style(theme::secondary_button)
            .on_press_maybe((!app.is_busy()).then_some(Message::SyncShimsNow)),
        button(text("Unmerge All").size(12.5))
            .padding([6, 12])
            .style(theme::secondary_button)
            .on_press_maybe(
                (!app.is_busy() && !app.manifest.sources.is_empty())
                    .then_some(Message::RequestUnmergeAll)
            ),
        button(text("Open Shims Folder").size(12.5))
            .padding([6, 12])
            .style(theme::secondary_button)
            .on_press(Message::OpenShimsFolder),
    ]
    .spacing(8);

    let toolbar =
        container(row![sub_tabs, space::horizontal(), actions].align_y(Alignment::Center))
            .width(Length::Fill)
            .padding(theme::pad4(12.0, 18.0, 10.0, 18.0));

    let body: Element<'_, Message> = match app.shim_sub_tab {
        ShimSubTab::Active => active_shims_list(app, false),
        ShimSubTab::Collisions => active_shims_list(app, true),
        ShimSubTab::Sources => sources_list(app),
    };

    let card = container(
        scrollable(body)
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

fn active_shims_list(app: &App, collisions_only: bool) -> Element<'_, Message> {
    let items: Vec<_> = app
        .resolved_shims
        .iter()
        .filter(|s| !collisions_only || !s.alternatives.is_empty())
        .collect();

    if items.is_empty() {
        let msg = if collisions_only {
            "No command name collisions detected across managed sources."
        } else {
            "No shims registered yet. Merge folders from PATH Scanner or add a binary/folder."
        };
        return container(text(msg).size(13).color(theme::TEXT_MUTED))
            .width(Length::Fill)
            .padding(28)
            .center_x(Length::Fill)
            .into();
    }

    let mut col = column![].width(Length::Fill);
    for (idx, shim) in items.iter().enumerate() {
        if idx > 0 {
            col = col.push(divider());
        }
        let kind_tag = shim.kind.as_index_tag().to_uppercase();
        let sub_tag = match shim.subsystem {
            PeSubsystem::WindowsGui => "GUI",
            _ => "CLI",
        };
        let target_str = middle_truncate(&shim.target.to_string_lossy(), 54);

        let mut item_col = column![
            row![
                container(
                    text(&shim.name)
                        .size(13)
                        .font(Font::MONOSPACE)
                        .color(theme::TEXT_PRIMARY),
                )
                .width(Length::Fixed(140.0)),
                container(
                    text(target_str)
                        .size(12.5)
                        .font(Font::MONOSPACE)
                        .color(theme::TEXT_MUTED),
                )
                .width(Length::Fill),
                container(text(format!("{kind_tag} · {sub_tag}")).size(11))
                    .padding([3, 8])
                    .style(theme::badge_pill(
                        theme::BADGE_OS_BG,
                        theme::BADGE_OS_BORDER,
                        theme::BADGE_OS_TEXT,
                    )),
            ]
            .spacing(12)
            .align_y(Alignment::Center),
        ]
        .spacing(6);

        if !shim.alternatives.is_empty() {
            let mut alt_row = row![
                text("Switch target:")
                    .size(11.5)
                    .color(theme::BADGE_WARN_TEXT),
            ]
            .spacing(8)
            .align_y(Alignment::Center);

            for alt in &shim.alternatives {
                let label = middle_truncate(&alt.to_string_lossy(), 38);
                alt_row = alt_row.push(
                    button(text(label).size(11.5).font(Font::MONOSPACE))
                        .padding([3, 8])
                        .style(theme::secondary_button)
                        .on_press_maybe((!app.is_busy()).then(|| {
                            Message::SetShimOverride(shim.command_lower.clone(), alt.clone())
                        })),
                );
            }
            item_col = item_col.push(alt_row.wrap());
        }

        col = col.push(container(item_col).width(Length::Fill).padding([10, 14]));
    }
    col.into()
}

fn sources_list(app: &App) -> Element<'_, Message> {
    if app.manifest.sources.is_empty() {
        return container(
            text("No managed folders or binaries yet.")
                .size(13)
                .color(theme::TEXT_MUTED),
        )
        .width(Length::Fill)
        .padding(28)
        .center_x(Length::Fill)
        .into();
    }

    let mut col = column![].width(Length::Fill);
    for (idx, src) in app.manifest.sources.iter().enumerate() {
        if idx > 0 {
            col = col.push(divider());
        }
        let kind_label = match src.kind {
            SourceKind::Folder => "Folder",
            SourceKind::Binary => "Binary",
        };
        let scope_label = match src.original_scope {
            Some(PathScope::System) => "from System PATH",
            Some(PathScope::User) => "from User PATH",
            None => "manual",
        };

        let mut action_row = row![].spacing(8);
        if src.original_scope.is_some() {
            action_row = action_row.push(
                button(text("Unmerge to PATH").size(12))
                    .padding([5, 10])
                    .style(theme::secondary_button)
                    .on_press_maybe(
                        (!app.is_busy()).then(|| Message::UnmergeSource(src.path.clone())),
                    ),
            );
        }
        action_row = action_row.push(
            button(text("Remove").size(12))
                .padding([5, 10])
                .style(theme::secondary_button)
                .on_press_maybe((!app.is_busy()).then(|| Message::RemoveSource(src.path.clone()))),
        );

        let line = row![
            container(
                text(middle_truncate(&src.path.to_string_lossy(), 50))
                    .size(13)
                    .font(Font::MONOSPACE)
                    .color(theme::TEXT_PATH),
            )
            .width(Length::Fill),
            text(format!("{kind_label} · {scope_label}"))
                .size(12)
                .color(theme::TEXT_MUTED),
            action_row,
        ]
        .spacing(12)
        .align_y(Alignment::Center);

        col = col.push(container(line).width(Length::Fill).padding([10, 14]));
    }
    col.into()
}
