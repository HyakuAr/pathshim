use iced::border::Radius;
use iced::widget::{button, container, scrollable, text_input};
use iced::{Background, Border, Color, Padding, Theme};

pub const fn pad4(top: f32, right: f32, bottom: f32, left: f32) -> Padding {
    Padding {
        top,
        right,
        bottom,
        left,
    }
}

pub const BG_WINDOW: Color = Color::from_rgb(0.094, 0.102, 0.122); // #181A1F
pub const BG_SURFACE: Color = Color::from_rgb(0.114, 0.125, 0.153); // #1D2027
pub const BG_INPUT: Color = Color::from_rgb(0.075, 0.082, 0.102); // #13151A
pub const BG_TAB_TRACK: Color = Color::from_rgb(0.078, 0.086, 0.106); // #14161B
pub const BG_TAB_ACTIVE: Color = Color::from_rgb(0.149, 0.169, 0.208); // #262B35
pub const BG_BTN: Color = Color::from_rgb(0.129, 0.145, 0.180); // #21252E
pub const BG_BTN_HOVER: Color = Color::from_rgb(0.165, 0.184, 0.227); // #2A2F3A

pub const BORDER_SUBTLE: Color = Color::from_rgb(0.145, 0.161, 0.196); // #252932
pub const BORDER_DEFAULT: Color = Color::from_rgb(0.173, 0.192, 0.235); // #2C313C
pub const BORDER_STRONG: Color = Color::from_rgb(0.220, 0.247, 0.298); // #383F4C

pub const TEXT_PRIMARY: Color = Color::from_rgb(0.925, 0.941, 0.961); // #ECF0F5
pub const TEXT_PATH: Color = Color::from_rgb(0.855, 0.878, 0.914); // #DAE0E9
pub const TEXT_MUTED: Color = Color::from_rgb(0.545, 0.576, 0.643); // #8B93A4
pub const TEXT_DIM: Color = Color::from_rgb(0.420, 0.451, 0.522); // #6B7385

pub const ACCENT_BLUE: Color = Color::from_rgb(0.184, 0.463, 0.965); // #2F76F6
pub const ACCENT_BLUE_HOVER: Color = Color::from_rgb(0.231, 0.510, 0.965); // #3B82F6
pub const ACCENT_BLUE_BG: Color = Color::from_rgb(0.114, 0.173, 0.271); // #1D2C45
pub const ACCENT_BLUE_TEXT: Color = Color::from_rgb(0.886, 0.925, 1.0); // #E2ECFF

pub const GREEN_DOT: Color = Color::from_rgb(0.133, 0.773, 0.369); // #22C55E
pub const RED_BAR: Color = Color::from_rgb(0.863, 0.298, 0.298); // #DC4C4C
pub const AMBER_BAR: Color = Color::from_rgb(0.898, 0.663, 0.231); // #E5A93B
pub const TRACK_BAR: Color = Color::from_rgb(0.165, 0.184, 0.227); // #2A2F3A

pub const BADGE_OS_BG: Color = Color::from_rgb(0.149, 0.169, 0.208);
pub const BADGE_OS_BORDER: Color = Color::from_rgb(0.220, 0.251, 0.310);
pub const BADGE_OS_TEXT: Color = Color::from_rgb(0.604, 0.643, 0.714);

pub const BADGE_DLL_BG: Color = Color::from_rgb(0.149, 0.133, 0.220);
pub const BADGE_DLL_BORDER: Color = Color::from_rgb(0.282, 0.243, 0.420);
pub const BADGE_DLL_TEXT: Color = Color::from_rgb(0.655, 0.600, 0.875);

pub const BADGE_SAFE_BG: Color = Color::from_rgb(0.090, 0.176, 0.153);
pub const BADGE_SAFE_BORDER: Color = Color::from_rgb(0.118, 0.361, 0.282);
pub const BADGE_SAFE_TEXT: Color = Color::from_rgb(0.204, 0.827, 0.600);

pub const BADGE_WARN_BG: Color = Color::from_rgb(0.188, 0.145, 0.094);
pub const BADGE_WARN_BORDER: Color = Color::from_rgb(0.420, 0.302, 0.118);
pub const BADGE_WARN_TEXT: Color = Color::from_rgb(0.941, 0.659, 0.235);

pub const BADGE_BLUE_BG: Color = Color::from_rgb(0.098, 0.165, 0.259);
pub const BADGE_BLUE_BORDER: Color = Color::from_rgb(0.176, 0.337, 0.557);
pub const BADGE_BLUE_TEXT: Color = Color::from_rgb(0.376, 0.647, 0.980);

pub fn app_theme() -> Theme {
    Theme::Dark
}

pub fn window_frame(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(BG_WINDOW)),
        border: Border {
            color: BORDER_DEFAULT,
            width: 1.0,
            radius: Radius::from(0.0),
        },
        text_color: Some(TEXT_PRIMARY),
        ..Default::default()
    }
}

pub fn surface_card(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(BG_SURFACE)),
        border: Border {
            color: BORDER_DEFAULT,
            width: 1.0,
            radius: Radius::from(8.0),
        },
        ..Default::default()
    }
}

pub fn segmented_track(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(BG_TAB_TRACK)),
        border: Border {
            color: BORDER_DEFAULT,
            width: 1.0,
            radius: Radius::from(8.0),
        },
        ..Default::default()
    }
}

pub fn tray_pill_style(_theme: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered => BG_BTN_HOVER,
        _ => Color::from_rgb(0.125, 0.141, 0.173),
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: TEXT_MUTED,
        border: Border {
            color: BORDER_DEFAULT,
            width: 1.0,
            radius: Radius::from(12.0),
        },
        ..Default::default()
    }
}

pub fn tab_button(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme, status| {
        let (bg, text) = if active {
            (Some(Background::Color(BG_TAB_ACTIVE)), TEXT_PRIMARY)
        } else {
            let hover_bg = matches!(status, button::Status::Hovered)
                .then_some(Background::Color(Color::from_rgba(1.0, 1.0, 1.0, 0.04)));
            (hover_bg, TEXT_MUTED)
        };
        button::Style {
            background: bg,
            text_color: text,
            border: Border {
                color: if active {
                    BORDER_STRONG
                } else {
                    Color::TRANSPARENT
                },
                width: if active { 1.0 } else { 0.0 },
                radius: Radius::from(6.0),
            },
            ..Default::default()
        }
    }
}

pub fn filter_chip(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme, status| {
        let (bg, border, text) = if active {
            (ACCENT_BLUE_BG, ACCENT_BLUE_HOVER, ACCENT_BLUE_TEXT)
        } else {
            let bg = match status {
                button::Status::Hovered => BG_BTN_HOVER,
                _ => BG_BTN,
            };
            (bg, BORDER_DEFAULT, TEXT_MUTED)
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: text,
            border: Border {
                color: border,
                width: 1.0,
                radius: Radius::from(6.0),
            },
            ..Default::default()
        }
    }
}

pub fn secondary_button(_theme: &Theme, status: button::Status) -> button::Style {
    let (bg, text) = match status {
        button::Status::Disabled => (Color::from_rgb(0.110, 0.122, 0.149), TEXT_DIM),
        button::Status::Hovered => (BG_BTN_HOVER, TEXT_PRIMARY),
        button::Status::Pressed => (BG_TAB_TRACK, TEXT_PRIMARY),
        button::Status::Active => (BG_BTN, TEXT_PATH),
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: text,
        border: Border {
            color: BORDER_DEFAULT,
            width: 1.0,
            radius: Radius::from(6.0),
        },
        ..Default::default()
    }
}

pub fn primary_button(_theme: &Theme, status: button::Status) -> button::Style {
    let (bg, text) = match status {
        button::Status::Disabled => (
            Color::from_rgb(0.145, 0.220, 0.365),
            Color::from_rgb(0.55, 0.65, 0.80),
        ),
        button::Status::Hovered => (ACCENT_BLUE_HOVER, Color::WHITE),
        button::Status::Pressed => (Color::from_rgb(0.145, 0.388, 0.855), Color::WHITE),
        button::Status::Active => (ACCENT_BLUE, Color::WHITE),
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: text,
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: Radius::from(6.0),
        },
        ..Default::default()
    }
}

pub fn window_control_button(is_close: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme, status| {
        let (bg, text) = match status {
            button::Status::Hovered if is_close => (
                Some(Background::Color(Color::from_rgb(0.769, 0.169, 0.110))),
                Color::WHITE,
            ),
            button::Status::Hovered => (Some(Background::Color(BG_BTN_HOVER)), TEXT_PRIMARY),
            _ => (None, TEXT_MUTED),
        };
        button::Style {
            background: bg,
            text_color: text,
            border: Border {
                color: Color::TRANSPARENT,
                width: 0.0,
                radius: Radius::from(4.0),
            },
            ..Default::default()
        }
    }
}

pub fn row_button(_theme: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered => Some(Background::Color(Color::from_rgba(1.0, 1.0, 1.0, 0.025))),
        _ => None,
    };
    button::Style {
        background: bg,
        text_color: TEXT_PATH,
        border: Border::default(),
        ..Default::default()
    }
}

pub fn checkbox_box(checked: bool) -> impl Fn(&Theme) -> container::Style {
    move |_theme| container::Style {
        background: Some(Background::Color(if checked {
            ACCENT_BLUE_HOVER
        } else {
            BG_WINDOW
        })),
        border: Border {
            color: if checked {
                ACCENT_BLUE_HOVER
            } else {
                BORDER_STRONG
            },
            width: 1.5,
            radius: Radius::from(4.0),
        },
        ..Default::default()
    }
}

pub fn badge_pill(bg: Color, border: Color, text: Color) -> impl Fn(&Theme) -> container::Style {
    move |_theme| container::Style {
        background: Some(Background::Color(bg)),
        text_color: Some(text),
        border: Border {
            color: border,
            width: 1.0,
            radius: Radius::from(11.0),
        },
        ..Default::default()
    }
}

pub fn search_input(_theme: &Theme, status: text_input::Status) -> text_input::Style {
    let border_color = match status {
        text_input::Status::Focused { .. } => ACCENT_BLUE_HOVER,
        text_input::Status::Hovered => BORDER_STRONG,
        _ => BORDER_DEFAULT,
    };
    text_input::Style {
        background: Background::Color(BG_INPUT),
        border: Border {
            color: border_color,
            width: 1.0,
            radius: Radius::from(6.0),
        },
        icon: TEXT_DIM,
        placeholder: TEXT_DIM,
        value: TEXT_PRIMARY,
        selection: ACCENT_BLUE_BG,
    }
}

pub fn divider_line(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(BORDER_SUBTLE)),
        ..Default::default()
    }
}

pub fn progress_track(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(TRACK_BAR)),
        border: Border {
            radius: Radius::from(3.0),
            ..Default::default()
        },
        ..Default::default()
    }
}

pub fn progress_fill(color: Color) -> impl Fn(&Theme) -> container::Style {
    move |_theme| container::Style {
        background: Some(Background::Color(color)),
        border: Border {
            radius: Radius::from(3.0),
            ..Default::default()
        },
        ..Default::default()
    }
}

pub fn toast_bar(is_error: bool) -> impl Fn(&Theme) -> container::Style {
    move |_theme| container::Style {
        background: Some(Background::Color(if is_error {
            Color::from_rgb(0.24, 0.11, 0.12)
        } else {
            Color::from_rgb(0.10, 0.19, 0.15)
        })),
        border: Border {
            color: if is_error {
                Color::from_rgb(0.55, 0.22, 0.22)
            } else {
                BADGE_SAFE_BORDER
            },
            width: 1.0,
            radius: Radius::from(6.0),
        },
        text_color: Some(if is_error {
            Color::from_rgb(0.98, 0.65, 0.65)
        } else {
            BADGE_SAFE_TEXT
        }),
        ..Default::default()
    }
}

pub fn slim_scrollable(theme: &Theme, status: scrollable::Status) -> scrollable::Style {
    let mut style = scrollable::default(theme, status);
    style.vertical_rail.background = Some(Background::Color(Color::TRANSPARENT));
    style.vertical_rail.scroller.background = Background::Color(BORDER_STRONG);
    style.vertical_rail.scroller.border = Border {
        radius: Radius::from(3.0),
        ..Default::default()
    };
    style
}
