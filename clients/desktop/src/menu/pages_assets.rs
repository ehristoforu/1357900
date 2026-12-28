use std::fs;
use std::path::PathBuf;

use mimify_core::ResourceStore;

use crate::commands::{extras, manage};
use crate::{
    DoctorArgs, ExplainArgs, ListsArgs, ListsCmd, NetRulesArgs, NetRulesCmd, PacksArgs, PacksCmd,
};

use super::pages_plugins::{payloads_page, plugins_page};
use super::ui::{self, Session};
use super::{execute, prompt_line, Item, Model};

pub(super) fn assets(session: &mut Session, model: &mut Model) -> Result<(), String> {
    loop {
        let items = vec![
            Item::new("Доменные списки", "Показать список или его содержимое"),
            Item::new("Пакеты стратегий", "Список, установка, удаление, проверка"),
            Item::new("Плагины", "Список, проверка, тест, создание шаблона"),
            Item::new("Приманки", "Каталог payload-приманок"),
            Item::new(
                "Проверка окружения",
                "doctor: стратегии, права, nft/WinDivert",
            ),
            Item::new("Разбор хоста", "explain: выбранная стратегия и правило"),
            Item::new(
                "Сетевые правила",
                "Просмотр и очистка таблицы nftables mimify",
            ),
            Item::new(
                "Добавить домен",
                "В lists/list-general.txt пользовательского конфига",
            ),
            Item::new("Назад", ""),
        ];
        match ui::pick(session, model, "Материалы", &items)? {
            Some(0) => lists_page(session, model)?,
            Some(1) => packs_page(session, model)?,
            Some(2) => plugins_page(session, model)?,
            Some(3) => payloads_page(session, model)?,
            Some(4) => {
                let config_dir = model.config_dir.clone();
                execute(
                    session,
                    model,
                    "Проверка окружения",
                    move |_| extras::cmd_doctor(config_dir, DoctorArgs { json: false }),
                )?;
            }
            Some(5) => explain_host(session, model)?,
            Some(6) => net_rules_page(session, model)?,
            Some(7) => add_domain(session, model)?,
            _ => return Ok(()),
        }
    }
}

fn lists_page(session: &mut Session, model: &mut Model) -> Result<(), String> {
    loop {
        let items = vec![
            Item::new("Список списков", "Все встроенные и пользовательские списки"),
            Item::new("Показать содержимое", "Например lists/list-general.txt"),
            Item::new("Назад", ""),
        ];
        match ui::pick(session, model, "Доменные списки", &items)? {
            Some(0) => {
                let config_dir = model.config_dir.clone();
                execute(session, model, "Списки", move |_| {
                    manage::cmd_lists(
                        config_dir,
                        ListsArgs {
                            command: ListsCmd::List,
                        },
                    )
                })?;
            }
            Some(1) => {
                let Some(name) = prompt_line(session, "Имя списка", "lists/list-general.txt")?
                else {
                    continue;
                };
                let config_dir = model.config_dir.clone();
                execute(session, model, &format!("Список {name}"), move |_| {
                    manage::cmd_lists(
                        config_dir,
                        ListsArgs {
                            command: ListsCmd::Show { name },
                        },
                    )
                })?;
            }
            _ => return Ok(()),
        }
    }
}

fn packs_page(session: &mut Session, model: &mut Model) -> Result<(), String> {
    loop {
        let items = vec![
            Item::new("Список пакетов", ""),
            Item::new("Установить пакет", "Путь к каталогу с manifest.toml"),
            Item::new("Удалить пакет", ""),
            Item::new("Проверить пакет", "Манифест и содержимое"),
            Item::new("Назад", ""),
        ];
        match ui::pick(session, model, "Пакеты стратегий", &items)? {
            Some(0) => {
                let config_dir = model.config_dir.clone();
                execute(session, model, "Пакеты", move |_| {
                    extras::cmd_packs(
                        config_dir,
                        PacksArgs {
                            command: PacksCmd::List,
                        },
                    )
                })?;
            }
            Some(1) => {
                let Some(path) = prompt_line(session, "Путь к каталогу пакета", "")?
                else {
                    continue;
                };
                if path.trim().is_empty() {
                    continue;
                }
                let config_dir = model.config_dir.clone();
                execute(
                    session,
                    model,
                    "Установка пакета",
                    move |_| {
                        extras::cmd_packs(
                            config_dir,
                            PacksArgs {
                                command: PacksCmd::Install {
                                    path: PathBuf::from(path),
                                    name: None,
                                },
                            },
                        )
                    },
                )?;
            }
            Some(2) => {
                let Some(name) = prompt_line(session, "Имя пакета", "")? else {
                    continue;
                };
                let config_dir = model.config_dir.clone();
                execute(session, model, "Удаление пакета", move |_| {
                    extras::cmd_packs(
                        config_dir,
                        PacksArgs {
                            command: PacksCmd::Remove { name },
                        },
                    )
                })?;
            }
            Some(3) => {
                let Some(name) = prompt_line(session, "Имя пакета", "")? else {
                    continue;
                };
                let config_dir = model.config_dir.clone();
                execute(session, model, "Проверка пакета", move |_| {
                    extras::cmd_packs(
                        config_dir,
                        PacksArgs {
                            command: PacksCmd::Validate { name },
                        },
                    )
                })?;
            }
            _ => return Ok(()),
        }
    }
}

fn explain_host(session: &mut Session, model: &mut Model) -> Result<(), String> {
    let Some(host) = prompt_line(session, "Хост", "lab.example.com")? else {
        return Ok(());
    };
    let config_dir = model.config_dir.clone();
    execute(session, model, "Разбор хоста", move |_| {
        extras::cmd_explain(
            config_dir,
            ExplainArgs {
                host,
                proto: "tls".to_owned(),
                port: None,
                ip: None,
                strategy: None,
            },
        )
    })
}

fn net_rules_page(session: &mut Session, model: &mut Model) -> Result<(), String> {
    loop {
        let items = vec![
            Item::new("Статус nftables", "Таблица inet mimify"),
            Item::new("Очистить таблицу", "Удалить таблицу inet mimify"),
            Item::new("Назад", ""),
        ];
        match ui::pick(session, model, "Сетевые правила", &items)? {
            Some(0) => execute(session, model, "Сетевые правила", |_| {
                extras::cmd_net_rules(NetRulesArgs {
                    command: NetRulesCmd::Status,
                })
            })?,
            Some(1) => execute(
                session,
                model,
                "Очистка таблицы nftables",
                |_| {
                    extras::cmd_net_rules(NetRulesArgs {
                        command: NetRulesCmd::Clean,
                    })
                },
            )?,
            _ => return Ok(()),
        }
    }
}

fn add_domain(session: &mut Session, model: &mut Model) -> Result<(), String> {
    let Some(raw) = prompt_line(session, "Домен или URL", "")? else {
        return Ok(());
    };
    let host = normalize_host(&raw)?;
    let root = model.config_root.clone();
    execute(
        session,
        model,
        "Списки · добавить домен",
        move |_| {
            let lists = root.join("lists");
            fs::create_dir_all(&lists).map_err(|e| format!("{}: {e}", lists.display()))?;
            let path = lists.join("list-general.txt");
            let mut text = fs::read_to_string(&path).unwrap_or_else(|_| {
                ResourceStore::new(Some(root.clone()))
                    .read_list("lists/list-general.txt")
                    .unwrap_or_default()
            });
            if text
                .lines()
                .any(|line| line.trim().eq_ignore_ascii_case(&host))
            {
                println!("Уже есть: {host}");
                return Ok(());
            }
            if !text.is_empty() && !text.ends_with('\n') {
                text.push('\n');
            }
            text.push_str(&host);
            text.push('\n');
            fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))?;
            println!("Добавлено: {host} -> {}", path.display());
            Ok(())
        },
    )
}

fn normalize_host(value: &str) -> Result<String, String> {
    let raw = value.trim();
    let raw = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
        .unwrap_or(raw);
    let host = raw
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if host.is_empty() || !host.contains('.') || host.contains(char::is_whitespace) {
        return Err(format!("Некорректный домен: {value}"));
    }
    Ok(host)
}
