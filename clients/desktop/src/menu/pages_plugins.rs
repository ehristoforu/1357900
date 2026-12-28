use std::path::PathBuf;

use crate::commands::manage;
use crate::{PayloadsArgs, PayloadsCmd, PluginsArgs, PluginsCmd, PluginsCmdNew};

use super::ui::{self, Session};
use super::{execute, prompt_line, Item, Model};

pub(super) fn plugins_page(session: &mut Session, model: &mut Model) -> Result<(), String> {
    loop {
        let items = vec![
            Item::new("Список плагинов", ""),
            Item::new("Проверить плагин", "Путь к .wasm или .wat"),
            Item::new("Тест плагина", "Имя из plugins/ или путь"),
            Item::new("Создать шаблон", "payload/action/matcher · wat/rust"),
            Item::new("Назад", ""),
        ];
        match ui::pick(session, model, "Плагины", &items)? {
            Some(0) => {
                let config_dir = model.config_dir.clone();
                execute(session, model, "Плагины", move |_| {
                    manage::cmd_plugins(
                        config_dir,
                        PluginsArgs {
                            command: PluginsCmd::List,
                        },
                    )
                })?;
            }
            Some(1) => {
                let Some(path) = prompt_line(session, "Путь к плагину", "")? else {
                    continue;
                };
                let config_dir = model.config_dir.clone();
                execute(
                    session,
                    model,
                    "Проверка плагина",
                    move |_| {
                        manage::cmd_plugins(
                            config_dir,
                            PluginsArgs {
                                command: PluginsCmd::Check {
                                    path: PathBuf::from(path),
                                },
                            },
                        )
                    },
                )?;
            }
            Some(2) => {
                let Some(path) = prompt_line(session, "Имя или путь к плагину", "")?
                else {
                    continue;
                };
                let config_dir = model.config_dir.clone();
                execute(session, model, "Тест плагина", move |_| {
                    manage::cmd_plugins(
                        config_dir,
                        PluginsArgs {
                            command: PluginsCmd::Test {
                                path: PathBuf::from(path),
                            },
                        },
                    )
                })?;
            }
            Some(3) => {
                let Some(name) = prompt_line(session, "Имя плагина", "my-payload")?
                else {
                    continue;
                };
                if name.trim().is_empty() {
                    continue;
                }
                let kinds = vec![
                    Item::new("payload", "Генератор приманки"),
                    Item::new("action", "Пользовательское действие"),
                    Item::new("matcher", "Матчер трафика"),
                ];
                let Some(kind_index) = ui::pick(session, model, "Тип плагина", &kinds)?
                else {
                    continue;
                };
                let langs = vec![
                    Item::new("wat", "WASM Text, без toolchain"),
                    Item::new("rust", "no_std Rust + wasm32-unknown-unknown"),
                ];
                let Some(lang_index) = ui::pick(session, model, "Язык плагина", &langs)?
                else {
                    continue;
                };
                let kind = ["payload", "action", "matcher"][kind_index].to_owned();
                let lang = ["wat", "rust"][lang_index].to_owned();
                let config_dir = model.config_dir.clone();
                execute(
                    session,
                    model,
                    "Создание плагина",
                    move |_| {
                        manage::cmd_plugins(
                            config_dir,
                            PluginsArgs {
                                command: PluginsCmd::New(PluginsCmdNew { name, kind, lang }),
                            },
                        )
                    },
                )?;
            }
            _ => return Ok(()),
        }
    }
}

pub(super) fn payloads_page(session: &mut Session, model: &mut Model) -> Result<(), String> {
    loop {
        let items = vec![
            Item::new("Список приманок", ""),
            Item::new("Показать приманку", "Имя из каталога"),
            Item::new("Назад", ""),
        ];
        match ui::pick(session, model, "Приманки", &items)? {
            Some(0) => {
                let config_dir = model.config_dir.clone();
                execute(session, model, "Приманки", move |_| {
                    manage::cmd_payloads(
                        config_dir,
                        PayloadsArgs {
                            command: PayloadsCmd::List,
                        },
                    )
                })?;
            }
            Some(1) => {
                let Some(name) = prompt_line(session, "Имя приманки", "git_smart_http")?
                else {
                    continue;
                };
                let config_dir = model.config_dir.clone();
                execute(
                    session,
                    model,
                    &format!("Приманка {name}"),
                    move |_| {
                        manage::cmd_payloads(
                            config_dir,
                            PayloadsArgs {
                                command: PayloadsCmd::Show {
                                    name,
                                    host: None,
                                    sni: None,
                                    len: None,
                                },
                            },
                        )
                    },
                )?;
            }
            _ => return Ok(()),
        }
    }
}
