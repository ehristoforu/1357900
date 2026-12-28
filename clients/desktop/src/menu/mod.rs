mod pages;
mod pages_assets;
mod pages_config;
mod pages_plugins;
mod ui;

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::setup;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct MenuSettings {
    pub strategy: Option<String>,
    pub game_filter: bool,
    pub gso: bool,
    pub interface: Option<String>,
    pub network_profile: Option<String>,
}

impl MenuSettings {
    fn load(path: &Path) -> Result<Self, String> {
        match std::fs::read_to_string(path) {
            Ok(text) => toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display())),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(format!("{}: {error}", path.display())),
        }
    }

    fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        let text = toml::to_string_pretty(self).map_err(|e| e.to_string())?;
        std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))
    }
}

pub(super) struct Model {
    pub config_dir: Option<PathBuf>,
    pub config_root: PathBuf,
    pub settings: MenuSettings,
    pub message: String,
}

impl Model {
    pub fn settings_path(&self) -> PathBuf {
        self.config_root.join("menu.toml")
    }

    pub fn save(&self) -> Result<(), String> {
        self.settings.save(&self.settings_path())
    }
}

pub(super) struct Item {
    pub label: String,
    pub hint: String,
}

impl Item {
    pub fn new(label: impl Into<String>, hint: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            hint: hint.into(),
        }
    }
}

pub fn run(config_dir: Option<PathBuf>) -> Result<(), String> {
    let config_root =
        setup::effective_config_dir(config_dir.as_deref()).unwrap_or_else(|| PathBuf::from("."));
    let settings_path = config_root.join("menu.toml");
    let settings = MenuSettings::load(&settings_path)?;
    let mut session = ui::Session::enter()?;
    let mut model = Model {
        config_dir,
        config_root,
        settings,
        message: "Выберите действие и нажмите Enter".to_owned(),
    };
    pages::main(&mut session, &mut model)
}

pub(super) fn execute<F>(
    session: &mut ui::Session,
    model: &mut Model,
    title: &str,
    action: F,
) -> Result<(), String>
where
    F: FnOnce(&mut Model) -> Result<(), String>,
{
    session.suspend();
    println!("\n── {title} ──\n");
    let result = action(model);
    match &result {
        Ok(()) => println!("\n✔ Готово"),
        Err(error) => println!("\n✖ Ошибка: {error}"),
    }
    print!("\nНажмите Enter, чтобы вернуться в меню...");
    let _ = io::stdout().flush();
    let mut line = String::new();
    let _ = io::stdin().read_line(&mut line);
    model.message = match result {
        Ok(()) => format!("{title}: готово"),
        Err(error) => format!("{title}: {error}"),
    };
    session.resume()
}

pub(super) fn prompt_line(
    session: &mut ui::Session,
    label: &str,
    default: &str,
) -> Result<Option<String>, String> {
    session.suspend();
    if default.is_empty() {
        print!("\n{label}: ");
    } else {
        print!("\n{label} [{default}]: ");
    }
    io::stdout().flush().map_err(|e| e.to_string())?;
    let mut line = String::new();
    let read = io::stdin()
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    session.resume()?;
    if read == 0 {
        return Ok(None);
    }
    let value = line.trim();
    Ok(Some(if value.is_empty() {
        default.to_owned()
    } else {
        value.to_owned()
    }))
}

pub(super) fn text_value(value: &Option<String>, fallback: &str) -> String {
    value.clone().unwrap_or_else(|| fallback.to_owned())
}
