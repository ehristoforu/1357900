use super::ui::{self, Session};
use super::{execute, prompt_line, text_value, Item, Model};
use crate::commands::{extras, manage};
use crate::setup;
use crate::{ModeArg, ServiceArgs, ServiceCmd, StrategiesArgs, StrategiesCmd};

pub(super) fn strategies(session: &mut Session, model: &mut Model) -> Result<(), String> {
    loop {
        let current = text_value(&model.settings.strategy, "авто");
        let items = vec![
            Item::new("Выбрать активную стратегию", format!("сейчас: {current}")),
            Item::new("Показать все стратегии", "ID, режим и описание"),
            Item::new(
                "Проверить все TOML",
                "Валидация встроенных и пользовательских стратегий",
            ),
            Item::new("Показать выбранную", "Правила, протоколы и шаги"),
            Item::new("Создать шаблон", "Новый TOML в <config-dir>/strategies"),
            Item::new("Назад", ""),
        ];
        match ui::pick(session, model, "Стратегии", &items)? {
            Some(0) => choose_strategy(session, model)?,
            Some(1) => {
                let config_dir = model.config_dir.clone();
                execute(session, model, "Стратегии", move |_| {
                    manage::cmd_strategies(
                        config_dir,
                        StrategiesArgs {
                            command: StrategiesCmd::List,
                        },
                    )
                })?;
            }
            Some(2) => {
                let config_dir = model.config_dir.clone();
                execute(
                    session,
                    model,
                    "Проверка стратегий",
                    move |_| {
                        manage::cmd_strategies(
                            config_dir,
                            StrategiesArgs {
                                command: StrategiesCmd::Validate {
                                    path: None,
                                    all: true,
                                },
                            },
                        )
                    },
                )?;
            }
            Some(3) => {
                let Some(id) = model.settings.strategy.clone() else {
                    model.message = "Активна авто-стратегия".to_owned();
                    continue;
                };
                let config_dir = model.config_dir.clone();
                execute(session, model, "Стратегия", move |_| {
                    manage::cmd_strategies(
                        config_dir,
                        StrategiesArgs {
                            command: StrategiesCmd::Show { id },
                        },
                    )
                })?;
            }
            Some(4) => {
                let Some(name) = prompt_line(session, "Имя стратегии (без .toml)", "my-strategy")?
                else {
                    continue;
                };
                let name = name.trim().trim_end_matches(".toml").to_owned();
                if name.is_empty() || name.contains(char::is_whitespace) {
                    model.message = "Некорректное имя стратегии".to_owned();
                    continue;
                }
                let config_dir = model.config_dir.clone();
                execute(
                    session,
                    model,
                    "Новый шаблон стратегии",
                    move |_| {
                        manage::cmd_strategies(
                            config_dir,
                            StrategiesArgs {
                                command: StrategiesCmd::Init {
                                    name,
                                    mode: ModeArg::Packet,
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

fn choose_strategy(session: &mut Session, model: &mut Model) -> Result<(), String> {
    let engine = setup::build_engine(model.config_dir.clone(), None)?;
    let mut items = vec![Item::new(
        "авто",
        "Движок выбирает стратегию по правилам и режиму",
    )];
    let strategies = engine.strategies();
    for strategy in strategies {
        let meta = &strategy.compiled.meta;
        let active = model.settings.strategy.as_deref() == Some(meta.id.as_str());
        let marker = if active { "● " } else { "" };
        let mode = format!("{:?}", meta.mode).to_ascii_lowercase();
        items.push(Item::new(
            format!("{marker}{}", meta.id),
            format!("[{mode}] {}", meta.description),
        ));
    }
    let picked = ui::pick(session, model, "Активная стратегия", &items)?;
    match picked {
        Some(0) => {
            model.settings.strategy = None;
            model.message = "Стратегия: авто".to_owned();
        }
        Some(index) if index <= strategies.len() => {
            let id = strategies[index - 1].compiled.meta.id.clone();
            model.settings.strategy = Some(id.clone());
            model.message = format!("Стратегия: {id}");
        }
        _ => return Ok(()),
    }
    model.save()
}

pub(super) fn service(session: &mut Session, model: &mut Model) -> Result<(), String> {
    loop {
        let current = text_value(&model.settings.strategy, "авто");
        let items = vec![
            Item::new("Статус службы", "systemd / Windows SCM / launchd"),
            Item::new(
                "Установить службу",
                format!("стратегия: {current} · нужны права root/администратора"),
            ),
            Item::new("Запустить службу", ""),
            Item::new("Остановить службу", ""),
            Item::new("Перезапустить службу", ""),
            Item::new("Удалить службу", ""),
            Item::new("Назад", ""),
        ];
        match ui::pick(session, model, "Служба", &items)? {
            Some(0) => service_action(session, model, "Статус службы", ServiceCmd::Status)?,
            Some(1) => service_action(session, model, "Установка службы", ServiceCmd::Install)?,
            Some(2) => service_action(session, model, "Запуск службы", ServiceCmd::Start)?,
            Some(3) => service_action(session, model, "Остановка службы", ServiceCmd::Stop)?,
            Some(4) => service_action(session, model, "Перезапуск службы", ServiceCmd::Restart)?,
            Some(5) => service_action(session, model, "Удаление службы", ServiceCmd::Uninstall)?,
            _ => return Ok(()),
        }
    }
}

fn service_action(
    session: &mut Session,
    model: &mut Model,
    title: &str,
    command: ServiceCmd,
) -> Result<(), String> {
    let strategy = model.settings.strategy.clone();
    let config_dir = model.config_dir.clone();
    execute(session, model, title, move |_| {
        extras::cmd_service(config_dir, ServiceArgs { strategy, command })
    })
}

pub(super) fn settings(session: &mut Session, model: &mut Model) -> Result<(), String> {
    loop {
        let profile = text_value(&model.settings.network_profile, "авто");
        let interface = text_value(&model.settings.interface, "авто");
        let items = vec![
            Item::new(
                format!("Профиль сети: {profile}"),
                "profile-mobile-a, profile-home-a, profile-generic",
            ),
            Item::new(
                format!("Интерфейс: {interface}"),
                "eth0, wlan0, en0 или имя Wi-Fi",
            ),
            Item::new(
                format!("Game filter: {}", on_off(model.settings.game_filter)),
                "Порты игр и UDP 443 в packet-режиме",
            ),
            Item::new(
                format!("GSO/defrag: {}", on_off(model.settings.gso)),
                "Linux NFQUEUE GSO-пакеты",
            ),
            Item::new("Сбросить стратегию на авто", ""),
            Item::new("Показать настройки", "Путь к menu.toml и значения"),
            Item::new("Назад", ""),
        ];
        match ui::pick(session, model, "Настройки", &items)? {
            Some(0) => {
                let default = model.settings.network_profile.clone().unwrap_or_default();
                if let Some(value) = prompt_line(session, "Профиль сети (пусто = авто)", &default)?
                {
                    let value = value.trim().to_ascii_lowercase();
                    model.settings.network_profile =
                        if value.is_empty() { None } else { Some(value) };
                    model.save()?;
                    model.message = "Профиль сети сохранён".to_owned();
                }
            }
            Some(1) => {
                let default = model.settings.interface.clone().unwrap_or_default();
                if let Some(value) = prompt_line(session, "Интерфейс (пусто = авто)", &default)?
                {
                    let value = value.trim().to_owned();
                    model.settings.interface = if value.is_empty() { None } else { Some(value) };
                    model.save()?;
                    model.message = "Интерфейс сохранён".to_owned();
                }
            }
            Some(2) => {
                model.settings.game_filter = !model.settings.game_filter;
                model.save()?;
                model.message = format!("Game filter: {}", on_off(model.settings.game_filter));
            }
            Some(3) => {
                model.settings.gso = !model.settings.gso;
                model.save()?;
                model.message = format!("GSO/defrag: {}", on_off(model.settings.gso));
            }
            Some(4) => {
                model.settings.strategy = None;
                model.save()?;
                model.message = "Стратегия: авто".to_owned();
            }
            Some(5) => {
                execute(session, model, "Настройки", |model| {
                    println!("file: {}", model.settings_path().display());
                    println!("config_dir: {}", model.config_root.display());
                    let text =
                        toml::to_string_pretty(&model.settings).map_err(|e| e.to_string())?;
                    print!("{text}");
                    Ok(())
                })?;
            }
            _ => return Ok(()),
        }
    }
}

fn on_off(value: bool) -> &'static str {
    if value {
        "вкл"
    } else {
        "выкл"
    }
}
