use iced::widget::{button, column, container, row, scrollable, space, text, text_input};
use iced::{Alignment, Color, Element, Font, Length, font::Weight};
use pathshim_core::scanner::{EntryCategory, PathEntryInfo};

use crate::app::{App, Message, ScanFilter, divider, format_num, middle_truncate};
use crate::icons;
use crate::theme;

pub fn view(app: &App) -> Element<'_, Message> {
    let search_bar = container(
        row![
            icons::search(14.0, theme::TEXT_DIM),
            text_input("Filter paths...", &app.search_query)
                .on_input(Message::SearchChanged)
                .size(13)
                .padding([6, 4])
                .width(Length::Fill)
                .style(|theme, status| {
                    let mut st = theme::search_input(theme, status);
                    st.background = iced::Background::Color(Color::TRANSPARENT);
                    st.border.width = 0.0;
                    st
                }),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    )
    .width(Length::Fixed(245.0))
    .padding([0, 10])
    .style(|_| container::Style {
        background: Some(iced::Background::Color(theme::BG_INPUT)),
        border: iced::Border {
            color: theme::BORDER_DEFAULT,
            width: 1.0,
            radius: iced::border::Radius::from(6.0),
        },
        ..Default::default()
    });

    let filters = row![
        filter_chip(
            format!("All ({})", app.scan.total_count()),
            app.filter == ScanFilter::All,
            ScanFilter::All,
        ),
        filter_chip(
            format!("Safe to Merge ({})", app.scan.safe_count()),
            app.filter == ScanFilter::SafeToMerge,
            ScanFilter::SafeToMerge,
        ),
        filter_chip(
            format!("Duplicates ({})", app.scan.duplicate_count()),
            app.filter == ScanFilter::Duplicates,
            ScanFilter::Duplicates,
        ),
        filter_chip(
            format!("Protected ({})", app.scan.protected_count()),
            app.filter == ScanFilter::Protected,
            ScanFilter::Protected,
        ),
        button(text("Rescan").size(12.5))
            .padding([6, 10])
            .style(theme::secondary_button)
            .on_press_maybe((!app.is_busy()).then_some(Message::Rescan)),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let toolbar =
        container(row![search_bar, space::horizontal(), filters].align_y(Alignment::Center))
            .width(Length::Fill)
            .padding(theme::pad4(12.0, 18.0, 10.0, 18.0));

    let visible = app.filtered_entries();
    let mut rows_col = column![].width(Length::Fill);

    if visible.is_empty() {
        rows_col = rows_col.push(
            container(
                text("No PATH entries match the current filter.")
                    .size(13)
                    .color(theme::TEXT_MUTED),
            )
            .width(Length::Fill)
            .padding(28)
            .center_x(Length::Fill),
        );
    } else {
        for (idx, entry) in visible.iter().enumerate() {
            if idx > 0 {
                rows_col = rows_col.push(divider());
            }
            let checked = app.selected_ids.contains(&entry.id);
            rows_col = rows_col.push(entry_row(entry, checked, app.is_busy()));
        }
    }

    let list_card = container(
        scrollable(rows_col)
            .height(Length::Fill)
            .style(theme::slim_scrollable),
    )
    .width(Length::Fill)
    .height(Length::Fill)
    .style(theme::surface_card);

    let list_wrap = container(list_card)
        .width(Length::Fill)
        .height(Length::Fill)
        .padding([0, 18]);

    let footer = footer_bar(app);

    column![toolbar, list_wrap, footer]
        .height(Length::Fill)
        .into()
}

fn filter_chip(label: String, active: bool, target: ScanFilter) -> Element<'static, Message> {
    button(text(label).size(12.5))
        .padding([6, 12])
        .style(theme::filter_chip(active))
        .on_press(Message::SelectFilter(target))
        .into()
}

fn entry_row(entry: &PathEntryInfo, checked: bool, busy: bool) -> Element<'_, Message> {
    let leading: Element<'_, Message> = if entry.category.is_locked() {
        container(icons::lock(14.0, theme::TEXT_DIM))
            .width(Length::Fixed(18.0))
            .height(Length::Fixed(18.0))
            .center_x(Length::Fixed(18.0))
            .center_y(Length::Fixed(18.0))
            .into()
    } else {
        let mark: Element<'_, Message> = if checked {
            icons::check(11.0, Color::WHITE).into()
        } else {
            space::horizontal().into()
        };
        container(mark)
            .width(Length::Fixed(16.0))
            .height(Length::Fixed(16.0))
            .center_x(Length::Fixed(16.0))
            .center_y(Length::Fixed(16.0))
            .style(theme::checkbox_box(checked))
            .into()
    };

    let display_path = middle_truncate(&entry.raw, 48);
    let path_txt = text(display_path)
        .size(13)
        .font(Font::MONOSPACE)
        .color(theme::TEXT_PATH);

    let meta_txt = text(format_entry_meta(entry))
        .size(12)
        .color(theme::TEXT_MUTED);

    let (badge_label, bg, border, fg) = category_badge(entry.category);
    let badge = container(text(badge_label).size(11.5).color(fg))
        .width(Length::Fixed(118.0))
        .padding([4, 0])
        .center_x(Length::Fixed(118.0))
        .style(theme::badge_pill(bg, border, fg));

    let line = row![
        leading,
        container(path_txt).width(Length::Fill),
        meta_txt,
        badge,
    ]
    .spacing(12)
    .align_y(Alignment::Center);

    if entry.category.is_locked() {
        container(line).width(Length::Fill).padding([10, 14]).into()
    } else {
        button(line)
            .width(Length::Fill)
            .padding([10, 14])
            .style(theme::row_button)
            .on_press_maybe((!busy).then_some(Message::ToggleEntry(entry.id)))
            .into()
    }
}

fn format_entry_meta(entry: &PathEntryInfo) -> String {
    match entry.category {
        EntryCategory::Duplicate => {
            format!(
                "×{} duplicates · -{} chars",
                entry.duplicate_count,
                format_num(entry.char_cost)
            )
        }
        EntryCategory::AlreadyManaged => {
            format!("in PathShim · -{} chars", format_num(entry.char_cost))
        }
        EntryCategory::Empty => format!("empty · -{} chars", format_num(entry.char_cost)),
        EntryCategory::Missing => format!("missing · -{} chars", format_num(entry.char_cost)),
        EntryCategory::OsProtected | EntryCategory::DllOnly | EntryCategory::SharedDlls => {
            format!(
                "{} exe · {} dll",
                format_num(entry.exe_count + entry.script_count),
                format_num(entry.dll_count)
            )
        }
        EntryCategory::ManagedShims => "managed shim root".to_owned(),
        EntryCategory::SafeToMerge => {
            let mut parts = Vec::new();
            if entry.exe_count > 0 {
                parts.push(format!("{} exe", entry.exe_count));
            }
            if entry.script_count > 0 {
                parts.push(format!("{} cmd", entry.script_count));
            }
            if entry.ps1_count > 0 && parts.is_empty() {
                parts.push(format!("{} ps1", entry.ps1_count));
            }
            let counts = parts.join(", ");
            format!("{counts} · -{} chars", format_num(entry.char_cost))
        }
    }
}

fn category_badge(cat: EntryCategory) -> (&'static str, Color, Color, Color) {
    match cat {
        EntryCategory::OsProtected => (
            "OS Protected",
            theme::BADGE_OS_BG,
            theme::BADGE_OS_BORDER,
            theme::BADGE_OS_TEXT,
        ),
        EntryCategory::DllOnly => (
            "DLL-Only (Keep)",
            theme::BADGE_DLL_BG,
            theme::BADGE_DLL_BORDER,
            theme::BADGE_DLL_TEXT,
        ),
        EntryCategory::SafeToMerge => (
            "Safe to Merge",
            theme::BADGE_SAFE_BG,
            theme::BADGE_SAFE_BORDER,
            theme::BADGE_SAFE_TEXT,
        ),
        EntryCategory::Duplicate => (
            "Duplicate",
            theme::BADGE_WARN_BG,
            theme::BADGE_WARN_BORDER,
            theme::BADGE_WARN_TEXT,
        ),
        EntryCategory::AlreadyManaged => (
            "In PathShim",
            theme::BADGE_BLUE_BG,
            theme::BADGE_BLUE_BORDER,
            theme::BADGE_BLUE_TEXT,
        ),
        EntryCategory::Empty => (
            "Empty Dir",
            theme::BADGE_WARN_BG,
            theme::BADGE_WARN_BORDER,
            theme::BADGE_WARN_TEXT,
        ),
        EntryCategory::Missing => (
            "Missing Dir",
            theme::BADGE_WARN_BG,
            theme::BADGE_WARN_BORDER,
            theme::BADGE_WARN_TEXT,
        ),
        EntryCategory::SharedDlls => (
            "Has Shared DLLs",
            theme::BADGE_WARN_BG,
            theme::BADGE_WARN_BORDER,
            theme::BADGE_WARN_TEXT,
        ),
        EntryCategory::ManagedShims => (
            "Active Shims",
            theme::BADGE_BLUE_BG,
            theme::BADGE_BLUE_BORDER,
            theme::BADGE_BLUE_TEXT,
        ),
    }
}

fn footer_bar(app: &App) -> Element<'_, Message> {
    let selected_count = app
        .scan
        .entries
        .iter()
        .filter(|e| app.selected_ids.contains(&e.id) && !e.category.is_locked())
        .count();

    let safe_savable = app.scan.safe_chars_savable();

    let busy = app.is_busy();
    let left_controls: Element<'_, Message> = if app.show_add_chooser {
        row![
            button(text("Pick Folder").size(12.5))
                .padding([8, 12])
                .style(theme::primary_button)
                .on_press_maybe((!busy).then_some(Message::PickFolder)),
            button(text("Pick Executable").size(12.5))
                .padding([8, 12])
                .style(theme::secondary_button)
                .on_press_maybe((!busy).then_some(Message::PickBinary)),
            button(text("Cancel").size(12.5))
                .padding([8, 10])
                .style(theme::secondary_button)
                .on_press_maybe((!busy).then_some(Message::ToggleAddChooser)),
        ]
        .spacing(8)
        .align_y(Alignment::Center)
        .into()
    } else {
        row![
            button(
                row![
                    icons::plus(13.0, theme::TEXT_PATH),
                    text("Add Binary / Folder").size(12.5),
                ]
                .spacing(7)
                .align_y(Alignment::Center),
            )
            .padding([8, 13])
            .style(theme::secondary_button)
            .on_press_maybe((!busy).then_some(Message::ToggleAddChooser)),
            button(
                row![
                    icons::save(13.0, theme::TEXT_PATH),
                    text("Backup Now").size(12.5),
                ]
                .spacing(7)
                .align_y(Alignment::Center),
            )
            .padding([8, 13])
            .style(theme::secondary_button)
            .on_press_maybe((!busy).then_some(Message::BackupNow)),
        ]
        .spacing(10)
        .align_y(Alignment::Center)
        .into()
    };

    let merge_selected_btn = button(text(format!("Merge Selected ({selected_count})")).size(12.5))
        .padding([8, 14])
        .style(theme::secondary_button)
        .on_press_maybe((selected_count > 0 && !busy).then_some(Message::MergeSelected));

    let bold_font = Font {
        weight: Weight::Medium,
        ..Font::with_name("Segoe UI")
    };
    let merge_all_label = if busy {
        "Working...".to_owned()
    } else if safe_savable > 0 {
        format!("Merge All Safe (-{} chars)", format_num(safe_savable))
    } else {
        "Merge All Safe".to_owned()
    };
    let merge_all_btn = button(text(merge_all_label).size(12.5).font(bold_font))
        .padding([8, 16])
        .style(theme::primary_button)
        .on_press_maybe((safe_savable > 0 && !busy).then_some(Message::RequestMergeAllSafe));

    container(
        row![
            left_controls,
            space::horizontal(),
            row![merge_selected_btn, merge_all_btn]
                .spacing(10)
                .align_y(Alignment::Center),
        ]
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding(theme::pad4(12.0, 18.0, 16.0, 18.0))
    .into()
}
