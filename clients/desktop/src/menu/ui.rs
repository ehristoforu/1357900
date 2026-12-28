use std::io::{self, IsTerminal, Write};
use std::time::Duration;

use crossterm::cursor::{Hide, MoveTo, Show};
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::style::{Attribute, ResetColor, SetAttribute};
use crossterm::terminal::{self, EnterAlternateScreen, LeaveAlternateScreen};

mod draw;

use super::{Item, Model};

pub(crate) struct Session {
    tty: bool,
    active: bool,
}

impl Session {
    pub fn enter() -> Result<Self, String> {
        let tty = io::stdin().is_terminal() && io::stdout().is_terminal();
        let mut session = Self { tty, active: false };
        if tty {
            session.resume()?;
        }
        Ok(session)
    }

    pub fn suspend(&mut self) {
        if self.active {
            let _ = terminal::disable_raw_mode();
            let _ = execute!(
                io::stdout(),
                SetAttribute(Attribute::Reset),
                ResetColor,
                Show,
                LeaveAlternateScreen
            );
            self.active = false;
        }
    }

    pub fn resume(&mut self) -> Result<(), String> {
        if !self.tty || self.active {
            return Ok(());
        }
        terminal::enable_raw_mode().map_err(|e| e.to_string())?;
        if let Err(error) = execute!(io::stdout(), EnterAlternateScreen, Hide, MoveTo(0, 0)) {
            let _ = terminal::disable_raw_mode();
            return Err(error.to_string());
        }
        self.active = true;
        Ok(())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.suspend();
    }
}

pub(super) fn pick(
    session: &mut Session,
    model: &Model,
    title: &str,
    items: &[Item],
) -> Result<Option<usize>, String> {
    if items.is_empty() {
        return Ok(None);
    }
    if !session.tty {
        return pick_plain(title, items);
    }
    let mut selected = 0usize;
    let mut offset = 0usize;
    draw::draw(model, title, items, selected, offset)?;
    loop {
        if !event::poll(Duration::from_millis(250)).map_err(|e| e.to_string())? {
            continue;
        }
        let event = event::read().map_err(|e| e.to_string())?;
        match event {
            Event::Resize(_, _) => {
                draw::draw(model, title, items, selected, offset)?;
            }
            Event::Key(key) => {
                if key.kind == KeyEventKind::Release {
                    continue;
                }
                let visible = visible_rows();
                match key.code {
                    KeyCode::Up | KeyCode::Char('k') => {
                        selected = selected.saturating_sub(1);
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        if selected + 1 < items.len() {
                            selected += 1;
                        }
                    }
                    KeyCode::Home => selected = 0,
                    KeyCode::End => selected = items.len() - 1,
                    KeyCode::Enter => return Ok(Some(selected)),
                    KeyCode::Esc | KeyCode::Left | KeyCode::Char('q') | KeyCode::Char('Q') => {
                        return Ok(None);
                    }
                    KeyCode::Char(c) if c.is_ascii_digit() => {
                        let digit = c.to_digit(10).unwrap_or(0) as usize;
                        if (1..=items.len().min(9)).contains(&digit) {
                            return Ok(Some(digit - 1));
                        }
                    }
                    _ => {}
                }
                if selected < offset {
                    offset = selected;
                } else if selected >= offset + visible {
                    offset = selected + 1 - visible;
                }
                draw::draw(model, title, items, selected, offset)?;
            }
            _ => {}
        }
    }
}

fn pick_plain(title: &str, items: &[Item]) -> Result<Option<usize>, String> {
    loop {
        println!("\n=== {title} ===");
        for (index, item) in items.iter().enumerate() {
            if item.hint.is_empty() {
                println!("  {}. {}", index + 1, item.label);
            } else {
                println!("  {}. {} — {}", index + 1, item.label, item.hint);
            }
        }
        print!("Выбор [1-{}, q]: ", items.len());
        io::stdout().flush().map_err(|e| e.to_string())?;
        let mut line = String::new();
        let read = io::stdin()
            .read_line(&mut line)
            .map_err(|e| e.to_string())?;
        if read == 0 {
            return Ok(None);
        }
        let value = line.trim();
        if value.is_empty() || value.eq_ignore_ascii_case("q") {
            return Ok(None);
        }
        if let Ok(number) = value.parse::<usize>() {
            if (1..=items.len()).contains(&number) {
                return Ok(Some(number - 1));
            }
        }
        println!("Введите номер 1..{} или q", items.len());
    }
}

fn visible_rows() -> usize {
    let (_, height) = terminal::size().unwrap_or((100, 30));
    (height as usize).saturating_sub(11).max(3)
}
