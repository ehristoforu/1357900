use mimify_autopilot::AutopilotStore;

use crate::commands::{check, extras, run};
use crate::setup;
use crate::{DiagnoseArgs, ModeArg, RunArgs, TestArgs, TuneArgs};

use super::ui::{self, Session};
use super::{execute, prompt_line, Item, Model};

pub(super) fn main(session: &mut Session, model: &mut Model) -> Result<(), String> {
    loop {
        let strategy = model.settings.strategy.as_deref().unwrap_or("авто");
        let items = vec![
            Item::new(
                "Подключение",
                format!("Запуск обработки трафика · режим: {strategy}"),
            ),
            Item::new(
                "Автопилот",
                "Подбор стратегии, профили сети, синтез каскада",
            ),
            Item::new("Тесты", "Диагностика canary и проверка стратегий"),
            Item::new("Стратегии", "Выбрать активную, показать, проверить TOML"),
            Item::new("Сервис", "Установка, запуск, остановка, статус службы"),
            Item::new("Настройки", "Профиль сети, интерфейс, game filter, GSO"),
            Item::new("Материалы", "Списки, пакеты, плагины, приманки, doctor"),
            Item::new("Выход", "Закрыть меню"),
        ];
        match ui::pick(session, model, "Главное меню", &items)? {
            Some(0) => connect(session, model)?,
            Some(1) => autopilot(session, model)?,
            Some(2) => tests(session, model)?,
            Some(3) => super::pages_config::strategies(session, model)?,
            Some(4) => super::pages_config::service(session, model)?,
            Some(5) => super::pages_config::settings(session, model)?,
            Some(6) => super::pages_assets::assets(session, model)?,
            _ => return Ok(()),
        }
    }
}

fn connect(session: &mut Session, model: &mut Model) -> Result<(), String> {
    loop {
        let strategy = model
            .settings
            .strategy
            .clone()
            .unwrap_or_else(|| "авто".to_owned());
        let items = vec![
            Item::new(
                format!("Подключить · авто ({strategy})"),
                "Packet при правах, иначе userspace SOCKS5",
            ),
            Item::new(
                "Userspace SOCKS5",
                "Без root/администратора · 127.0.0.1:1080",
            ),
            Item::new("Packet-режим", "Linux NFQUEUE+nftables / Windows WinDivert"),
            Item::new("Назад", ""),
        ];
        match ui::pick(session, model, "Подключение", &items)? {
            Some(0) => launch_run(session, model, ModeArg::Auto, "Подключение · авто")?,
            Some(1) => launch_run(
                session,
                model,
                ModeArg::Userspace,
                "Подключение · userspace",
            )?,
            Some(2) => launch_run(session, model, ModeArg::Packet, "Подключение · packet")?,
            _ => return Ok(()),
        }
    }
}

fn launch_run(
    session: &mut Session,
    model: &mut Model,
    mode: ModeArg,
    title: &str,
) -> Result<(), String> {
    let listen = "127.0.0.1:1080"
        .parse()
        .map_err(|e: std::net::AddrParseError| e.to_string())?;
    let args = RunArgs {
        strategy: model.settings.strategy.clone(),
        mode,
        listen,
        interface: model.settings.interface.clone(),
        queue_num: 200,
        game_filter: model.settings.game_filter,
        gso: model.settings.gso,
        exclude_cidr: Vec::new(),
        dry_run: false,
    };
    let config_dir = model.config_dir.clone();
    execute(session, model, title, move |_| {
        run::cmd_run(config_dir, args)
    })
}

fn refresh_choice(model: &mut Model) -> Result<(), String> {
    let profile = setup::default_profile(
        model.settings.network_profile.clone(),
        model.settings.interface.clone(),
        None,
    );
    let store = AutopilotStore::load(setup::state_path(model.config_dir.as_deref()));
    if let Some(choice) = store.choose_for_network(&profile) {
        model.settings.strategy = Some(choice.strategy_id.clone());
        model.save()?;
    }
    Ok(())
}

fn autopilot(session: &mut Session, model: &mut Model) -> Result<(), String> {
    loop {
        let items = vec![
            Item::new(
                "Подобрать стратегию",
                "Canary-пробы, скоринг, сохранение выбора и синтез chain",
            ),
            Item::new(
                "Диагностика сети",
                "Условия сети, 16KB-shaper, DNS/HTTP/QUIC/SNI",
            ),
            Item::new(
                "Профили автопилота",
                "Сохранённые выборы по сетям, subnet и ASN",
            ),
            Item::new("Назад", ""),
        ];
        match ui::pick(session, model, "Автопилот", &items)? {
            Some(0) => {
                let args = TuneArgs {
                    strategy: None,
                    timeout_ms: 3000,
                    max_targets: 5,
                    network_profile: model.settings.network_profile.clone(),
                    interface: model.settings.interface.clone(),
                    ssid: None,
                    asn: None,
                    no_save: false,
                };
                execute(
                    session,
                    model,
                    "Автопилот · подбор стратегии",
                    move |model| {
                        let config_dir = model.config_dir.clone();
                        check::cmd_tune(config_dir, args)?;
                        refresh_choice(model)
                    },
                )?;
            }
            Some(1) => {
                let config_dir = model.config_dir.clone();
                execute(
                    session,
                    model,
                    "Диагностика сети",
                    move |_| {
                        extras::cmd_diagnose(
                            config_dir,
                            DiagnoseArgs {
                                json: false,
                                timeout_ms: 3000,
                            },
                        )
                    },
                )?;
            }
            Some(2) => {
                execute(
                    session,
                    model,
                    "Профили автопилота",
                    |model| {
                        let store =
                            AutopilotStore::load(setup::state_path(model.config_dir.as_deref()));
                        let entries = store.entries();
                        println!("Профилей: {}", entries.len());
                        for (key, choice) in entries {
                            println!(
                                "{key}\n  стратегия: {} · score: {} · updated: {}",
                                choice.strategy_id, choice.score, choice.updated_unix
                            );
                        }
                        Ok(())
                    },
                )?;
            }
            _ => return Ok(()),
        }
    }
}

fn tests(session: &mut Session, model: &mut Model) -> Result<(), String> {
    loop {
        let strategy = model.settings.strategy.clone();
        let strategy_label = strategy.as_deref().unwrap_or("авто").to_owned();
        let items = vec![
            Item::new(
                "Диагностика сети (canary)",
                "Матрица проверок транспорта и DNS/HTTP/QUIC",
            ),
            Item::new(
                format!("Проверить стратегию: {strategy_label}"),
                "Прогон целей по выбранной стратегии",
            ),
            Item::new("Проверить хост", "Например example.com или www.example.org"),
            Item::new("Проверить все стратегии", "Автопилот: tune по целям"),
            Item::new("Назад", ""),
        ];
        match ui::pick(session, model, "Тесты и диагностика", &items)? {
            Some(0) => {
                let config_dir = model.config_dir.clone();
                execute(
                    session,
                    model,
                    "Диагностика сети",
                    move |_| {
                        extras::cmd_diagnose(
                            config_dir,
                            DiagnoseArgs {
                                json: false,
                                timeout_ms: 3000,
                            },
                        )
                    },
                )?;
            }
            Some(1) => {
                let Some(strategy) = strategy else {
                    model.message = "Сначала выберите стратегию в разделе «Стратегии»".to_owned();
                    continue;
                };
                let config_dir = model.config_dir.clone();
                execute(
                    session,
                    model,
                    &format!("Проверка стратегии {strategy}"),
                    move |_| {
                        check::cmd_test(
                            config_dir,
                            TestArgs {
                                host: None,
                                strategy: Some(strategy),
                                timeout_ms: 3000,
                                diagnose: false,
                            },
                        )
                    },
                )?;
            }
            Some(2) => {
                let Some(host) = prompt_line(session, "Хост", "example.com")? else {
                    continue;
                };
                if host.trim().is_empty() {
                    model.message = "Хост не задан".to_owned();
                    continue;
                }
                let strategy = model.settings.strategy.clone();
                let config_dir = model.config_dir.clone();
                execute(
                    session,
                    model,
                    &format!("Проверка хоста {host}"),
                    move |_| {
                        check::cmd_test(
                            config_dir,
                            TestArgs {
                                host: Some(host),
                                strategy,
                                timeout_ms: 3000,
                                diagnose: false,
                            },
                        )
                    },
                )?;
            }
            Some(3) => {
                let args = TuneArgs {
                    strategy: None,
                    timeout_ms: 3000,
                    max_targets: 5,
                    network_profile: model.settings.network_profile.clone(),
                    interface: model.settings.interface.clone(),
                    ssid: None,
                    asn: None,
                    no_save: false,
                };
                execute(
                    session,
                    model,
                    "Автопилот · все стратегии",
                    move |model| {
                        let config_dir = model.config_dir.clone();
                        check::cmd_tune(config_dir, args)?;
                        refresh_choice(model)
                    },
                )?;
            }
            _ => return Ok(()),
        }
    }
}
