use iced::widget::svg;
use iced::{Color, Length};

const LOGO_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
  <polygon points="12,2 21,7 12,12 3,7" fill="#60A5FA"/>
  <polygon points="3,7 12,12 12,22 3,17" fill="#3B82F6"/>
  <polygon points="21,7 12,12 12,22 21,17" fill="#1D4ED8"/>
</svg>"##;

const LOCK_SVG: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  <rect x="4" y="11" width="16" height="10" rx="2"/>
  <path d="M8 11V7a4 4 0 0 1 8 0v4"/>
</svg>"#;

const CHECK_SVG: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round">
  <polyline points="20 6 9 17 4 12"/>
</svg>"#;

const SEARCH_SVG: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
  <circle cx="11" cy="11" r="7"/>
  <line x1="20" y1="20" x2="16.2" y2="16.2"/>
</svg>"#;

const PLUS_SVG: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round">
  <line x1="12" y1="5" x2="12" y2="19"/>
  <line x1="5" y1="12" x2="19" y2="12"/>
</svg>"#;

const SAVE_SVG: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">
  <path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"/>
  <polyline points="17 21 17 13 7 13 7 21"/>
  <polyline points="7 3 7 8 15 8"/>
</svg>"#;

const MINIMIZE_SVG: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 12 12" stroke="currentColor" stroke-width="1.4">
  <line x1="2" y1="6" x2="10" y2="6"/>
</svg>"#;

const MAXIMIZE_SVG: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.3">
  <rect x="2" y="2" width="8" height="8" rx="1"/>
</svg>"#;

const CLOSE_SVG: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 12 12" stroke="currentColor" stroke-width="1.4" stroke-linecap="round">
  <line x1="2.5" y1="2.5" x2="9.5" y2="9.5"/>
  <line x1="9.5" y1="2.5" x2="2.5" y2="9.5"/>
</svg>"#;

pub fn logo(size: f32) -> svg::Svg<'static> {
    svg(svg::Handle::from_memory(LOGO_SVG))
        .width(Length::Fixed(size))
        .height(Length::Fixed(size))
}

pub fn lock(size: f32, color: Color) -> svg::Svg<'static> {
    tinted(LOCK_SVG, size, color)
}

pub fn check(size: f32, color: Color) -> svg::Svg<'static> {
    tinted(CHECK_SVG, size, color)
}

pub fn search(size: f32, color: Color) -> svg::Svg<'static> {
    tinted(SEARCH_SVG, size, color)
}

pub fn plus(size: f32, color: Color) -> svg::Svg<'static> {
    tinted(PLUS_SVG, size, color)
}

pub fn save(size: f32, color: Color) -> svg::Svg<'static> {
    tinted(SAVE_SVG, size, color)
}

pub fn minimize(size: f32, color: Color) -> svg::Svg<'static> {
    tinted(MINIMIZE_SVG, size, color)
}

pub fn maximize(size: f32, color: Color) -> svg::Svg<'static> {
    tinted(MAXIMIZE_SVG, size, color)
}

pub fn close(size: f32, color: Color) -> svg::Svg<'static> {
    tinted(CLOSE_SVG, size, color)
}

fn tinted(bytes: &'static [u8], size: f32, color: Color) -> svg::Svg<'static> {
    svg(svg::Handle::from_memory(bytes))
        .width(Length::Fixed(size))
        .height(Length::Fixed(size))
        .style(move |_theme, _status| svg::Style { color: Some(color) })
}
