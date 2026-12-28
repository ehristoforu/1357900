use std::io::{self, Write};

use crossterm::cursor::MoveTo;
use crossterm::queue;
use crossterm::style::{
    Attribute, Color, Print, ResetColor, SetAttribute, SetBackgroundColor, SetForegroundColor,
};
use crossterm::terminal::{self, Clear, ClearType};

use super::super::{Item, Model};

pub(super) fn draw(
    model: &Model,
    title: &str,
    items: &[Item],
    selected: usize,
    offset: usize,
) -> Result<(), String> {
    let (term_w, term_h) = terminal::size().unwrap_or((100, 30));
    let width = (term_w as usize).saturating_sub(2).clamp(24, 86);
    let height = term_h as usize;
    let x = ((term_w as usize).saturating_sub(width) / 2) as u16;
    let mut out = io::stdout().lock();
    queue!(out, MoveTo(0, 0), Clear(ClearType::All)).map_err(|e| e.to_string())?;

    let version = env!("CARGO_PKG_VERSION");
    let platform = platform_label();
    let strategy = model.settings.strategy.as_deref().unwrap_or("авто");
    let rights = if setup_admin() {
        "admin/root"
    } else {
        "пользователь"
    };
    let status = format!(
        "{platform} · {rights} · стратегия: {strategy} · game filter: {} · GSO: {}",
        on_off(model.settings.game_filter),
        on_off(model.settings.gso)
    );
    let brand_right = format!("v{version}");
    let brand = join_columns("◆ MIMIFY", &brand_right, width.saturating_sub(3));

    top(&mut out, x, 1, width)?;
    text_row(
        &mut out,
        x,
        2,
        width,
        Color::Cyan,
        true,
        &format!(" {brand}"),
    )?;
    text_row(
        &mut out,
        x,
        3,
        width,
        Color::DarkGrey,
        false,
        &format!(" {status}"),
    )?;
    mid(&mut out, x, 4, width)?;
    text_row(
        &mut out,
        x,
        5,
        width,
        Color::White,
        true,
        &format!(" {title}"),
    )?;
    let message = if model.message.is_empty() {
        String::new()
    } else {
        format!(" {}", model.message)
    };
    text_row(&mut out, x, 6, width, Color::Green, false, &message)?;
    mid(&mut out, x, 7, width)?;

    let visible = height.saturating_sub(11).max(3);
    let start = offset.min(items.len().saturating_sub(1));
    let end = (start + visible).min(items.len());
    let mut row = 8u16;
    for (index, item) in items.iter().enumerate().take(end).skip(start) {
        item_row(&mut out, x, row, width, index, item, index == selected)?;
        row += 1;
    }
    if items.is_empty() {
        text_row(
            &mut out,
            x,
            row,
            width,
            Color::DarkGrey,
            false,
            " Нет пунктов",
        )?;
        row += 1;
    }
    mid(&mut out, x, row, width)?;
    let mut hint = " ↑↓ выбор · Enter открыть · 1-9 переход · Esc/q назад".to_owned();
    if items.len() > visible {
        hint.push_str(&format!(" · {}/{}", selected + 1, items.len()));
    }
    text_row(&mut out, x, row + 1, width, Color::DarkGrey, false, &hint)?;
    bottom(&mut out, x, row + 2, width)?;
    out.flush().map_err(|e| e.to_string())
}

fn platform_label() -> &'static str {
    if cfg!(target_os = "windows") {
        "Windows"
    } else if cfg!(target_os = "macos") {
        "macOS"
    } else if cfg!(target_os = "linux") {
        "Linux"
    } else {
        "Unknown"
    }
}

fn setup_admin() -> bool {
    crate::setup::is_admin()
}

fn on_off(value: bool) -> &'static str {
    if value {
        "вкл"
    } else {
        "выкл"
    }
}

fn clip(text: &str, width: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= width {
        return text.to_owned();
    }
    if width == 0 {
        return String::new();
    }
    let mut out: String = chars[..width.saturating_sub(1)].iter().collect();
    out.push('…');
    out
}

fn pad(text: &str, width: usize) -> String {
    let mut out = clip(text, width);
    let length = out.chars().count();
    out.push_str(&" ".repeat(width.saturating_sub(length)));
    out
}

fn join_columns(left: &str, right: &str, width: usize) -> String {
    let left_len = left.chars().count();
    let right_len = right.chars().count();
    if left_len + right_len + 3 <= width {
        let gap = width - left_len - right_len - 2;
        format!("{left}{}{right}", " ".repeat(gap))
    } else {
        clip(&format!("{left}  {right}"), width)
    }
}

fn top(out: &mut impl Write, x: u16, y: u16, width: usize) -> Result<(), String> {
    let line = format!("╭{}╮", "─".repeat(width.saturating_sub(2)));
    queue!(
        out,
        MoveTo(x, y),
        SetForegroundColor(Color::Cyan),
        Print(line),
        ResetColor
    )
    .map_err(|e| e.to_string())
}

fn mid(out: &mut impl Write, x: u16, y: u16, width: usize) -> Result<(), String> {
    let line = format!("├{}┤", "─".repeat(width.saturating_sub(2)));
    queue!(
        out,
        MoveTo(x, y),
        SetForegroundColor(Color::Cyan),
        Print(line),
        ResetColor
    )
    .map_err(|e| e.to_string())
}

fn bottom(out: &mut impl Write, x: u16, y: u16, width: usize) -> Result<(), String> {
    let line = format!("╰{}╯", "─".repeat(width.saturating_sub(2)));
    queue!(
        out,
        MoveTo(x, y),
        SetForegroundColor(Color::Cyan),
        Print(line),
        ResetColor
    )
    .map_err(|e| e.to_string())
}

fn text_row(
    out: &mut impl Write,
    x: u16,
    y: u16,
    width: usize,
    color: Color,
    bold: bool,
    text: &str,
) -> Result<(), String> {
    let content = pad(text, width.saturating_sub(2));
    queue!(
        out,
        MoveTo(x, y),
        SetForegroundColor(Color::Cyan),
        Print("│"),
        ResetColor
    )
    .map_err(|e| e.to_string())?;
    queue!(out, SetForegroundColor(color)).map_err(|e| e.to_string())?;
    if bold {
        queue!(out, SetAttribute(Attribute::Bold)).map_err(|e| e.to_string())?;
    }
    queue!(
        out,
        Print(content),
        SetAttribute(Attribute::Reset),
        ResetColor,
        SetForegroundColor(Color::Cyan),
        Print("│"),
        ResetColor
    )
    .map_err(|e| e.to_string())
}

fn item_row(
    out: &mut impl Write,
    x: u16,
    y: u16,
    width: usize,
    index: usize,
    item: &Item,
    selected: bool,
) -> Result<(), String> {
    let inner = width.saturating_sub(2);
    let label = format!(" {:>2}. {}", index + 1, item.label);
    if selected {
        let mut text = label;
        if !item.hint.is_empty() {
            text.push_str("  · ");
            text.push_str(&item.hint);
        }
        let content = pad(&clip(&text, inner), inner);
        queue!(
            out,
            MoveTo(x, y),
            SetForegroundColor(Color::Cyan),
            Print("│"),
            SetBackgroundColor(Color::Cyan),
            SetForegroundColor(Color::Black),
            SetAttribute(Attribute::Bold),
            Print(content),
            SetAttribute(Attribute::Reset),
            ResetColor,
            SetForegroundColor(Color::Cyan),
            Print("│"),
            ResetColor
        )
        .map_err(|e| e.to_string())?;
        return Ok(());
    }
    let clipped_label = clip(&label, inner.saturating_sub(1));
    let label_len = clipped_label.chars().count();
    let remaining = inner.saturating_sub(label_len);
    queue!(
        out,
        MoveTo(x, y),
        SetForegroundColor(Color::Cyan),
        Print("│"),
        ResetColor
    )
    .map_err(|e| e.to_string())?;
    queue!(out, SetForegroundColor(Color::White), Print(&clipped_label))
        .map_err(|e| e.to_string())?;
    if remaining > 4 && !item.hint.is_empty() {
        let hint_text = clip(&format!("  · {}", item.hint), remaining);
        let hint_len = hint_text.chars().count();
        queue!(
            out,
            SetForegroundColor(Color::DarkGrey),
            Print(&hint_text),
            Print(" ".repeat(remaining.saturating_sub(hint_len))),
            ResetColor
        )
        .map_err(|e| e.to_string())?;
    } else {
        queue!(out, Print(" ".repeat(remaining)), ResetColor).map_err(|e| e.to_string())?;
    }
    queue!(out, SetForegroundColor(Color::Cyan), Print("│"), ResetColor).map_err(|e| e.to_string())
}
