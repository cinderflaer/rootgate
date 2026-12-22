mod helper;
mod pam_sock;
mod polkit;
mod ui;

use std::cell::Cell;
use std::path::PathBuf;
use std::rc::Rc;

use gtk4::glib;
use gtk4::prelude::*;
use gtk4::Application;
use tokio::sync::oneshot;

use crate::pam_sock::run_pam_socket_server;
use crate::polkit::{run_polkit_service, UiCommand};
use crate::ui::{PromptController, UiConfig};

const MIN_PRODUCTION_GUARD_MS: u64 = 100;

#[derive(Debug)]
struct CliOptions {
    theme: Option<PathBuf>,
    guard_ms: u64,
    demo: bool,
    demo_password: bool,
    #[cfg(debug_assertions)]
    allow_dump: bool,
}

impl Default for CliOptions {
    fn default() -> Self {
        Self {
            theme: None,
            guard_ms: 300,
            demo: false,
            demo_password: false,
            #[cfg(debug_assertions)]
            allow_dump: false,
        }
    }
}

fn parse_args() -> Result<CliOptions, String> {
    let mut opts = CliOptions::default();
    let mut args = std::env::args().skip(1);

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--theme" => {
                let path = args
                    .next()
                    .ok_or_else(|| "--theme requires a file path".to_string())?;
                opts.theme = Some(PathBuf::from(path));
            }
            "--guard-ms" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--guard-ms requires a millisecond value".to_string())?;
                opts.guard_ms = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --guard-ms value: {raw}"))?;
            }
            "--demo" => {
                opts.demo = true;
            }
            "--demo-password" => {
                opts.demo = true;
                opts.demo_password = true;
            }
            #[cfg(debug_assertions)]
            "--allow-dump" => {
                opts.allow_dump = true;
            }
            "-h" | "--help" => {
                print_help();
                std::process::exit(0);
            }
            "-V" | "--version" => {
                println!("rootgate-agent {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            other => {
                return Err(format!("unknown argument: {other}"));
            }
        }
    }

    if !opts.demo {
        opts.guard_ms = opts.guard_ms.max(MIN_PRODUCTION_GUARD_MS);
    }

    Ok(opts)
}

fn print_help() {
    println!(
        "rootgate-agent {} — stylizable Windows-UAC-style Polkit authentication agent\n\
         \n\
         USAGE:\n\
         \trootgate-agent [OPTIONS]\n\
         \n\
         OPTIONS:\n\
         \t--theme <PATH>     Load custom GTK4 CSS theme (default: ~/.config/rootgate/theme.css)\n\
         \t--guard-ms <MS>    Anti-accidental-click delay on Allow button (default: 300, min: 100)\n\
         \t--demo             Show a preview UAC overlay immediately (no root required)\n\
         \t--demo-password    Show a preview UAC overlay in password-fallback mode\n\
         \t-V, --version      Print version\n\
         \t-h, --help         Print this help",
        env!("CARGO_PKG_VERSION")
    );
}

fn harden_process() {
    unsafe {
        let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
}

fn main() {
    let opts = match parse_args() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("rootgate-agent: {e}");
            std::process::exit(2);
        }
    };

    if !opts.demo {
        #[cfg(debug_assertions)]
        if !opts.allow_dump {
            harden_process();
        }
        #[cfg(not(debug_assertions))]
        harden_process();
    }

    let app_id = if opts.demo {
        "dev.xenoo.RootgateAgent.Demo"
    } else {
        "dev.xenoo.RootgateAgent"
    };

    let app = Application::builder()
        .application_id(app_id)
        .flags(gtk4::gio::ApplicationFlags::NON_UNIQUE)
        .build();

    let ui_config = UiConfig {
        theme_override: opts.theme,
        guard_ms: opts.guard_ms,
    };
    let exit_code = Rc::new(Cell::new(0i32));

    if opts.demo {
        let demo_password = opts.demo_password;
        let exit_code_c = exit_code.clone();
        app.connect_activate(move |app| {
            let controller = PromptController::new(app.clone(), ui_config.clone(), exit_code_c.clone());
            controller.show_demo(demo_password);
        });
        let exit = app.run_with_args::<&str>(&[]);
        std::process::exit(exit.into());
    }

    let (ui_tx, ui_rx) = async_channel::bounded::<UiCommand>(32);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let shutdown_slot = std::sync::Mutex::new(Some(shutdown_tx));

    let polkit_thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("failed to build Tokio runtime");

        rt.block_on(async move {
            let (polkit_shutdown_tx, polkit_shutdown_rx) = oneshot::channel::<()>();
            let (sock_shutdown_tx, sock_shutdown_rx) = oneshot::channel::<()>();

            let ui_tx_polkit = ui_tx.clone();
            let mut polkit_task = tokio::spawn(async move {
                run_polkit_service(ui_tx_polkit, polkit_shutdown_rx).await
            });

            let ui_tx_sock = ui_tx.clone();
            let mut sock_task = tokio::spawn(async move {
                run_pam_socket_server(ui_tx_sock, sock_shutdown_rx).await
            });

            let mut sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
            let wait_signal = async {
                let sigint = tokio::signal::ctrl_c();
                if let Some(ref mut term) = sigterm {
                    tokio::select! {
                        _ = sigint => {}
                        _ = term.recv() => {}
                    }
                } else {
                    let _ = sigint.await;
                }
            };

            let code = tokio::select! {
                res = &mut polkit_task => {
                    let _ = sock_shutdown_tx.send(());
                    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), &mut sock_task).await;
                    match res {
                        Ok(Ok(())) => 0,
                        Ok(Err(err)) => {
                            eprintln!("rootgate-agent: {err}");
                            1
                        }
                        Err(join_err) => {
                            eprintln!("rootgate-agent: polkit task failed: {join_err}");
                            1
                        }
                    }
                }
                res = &mut sock_task => {
                    let _ = polkit_shutdown_tx.send(());
                    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), &mut polkit_task).await;
                    match res {
                        Ok(Ok(())) => 0,
                        Ok(Err(err)) => {
                            eprintln!("rootgate-agent: {err}");
                            1
                        }
                        Err(join_err) => {
                            eprintln!("rootgate-agent: pam socket task failed: {join_err}");
                            1
                        }
                    }
                }
                _ = wait_signal => {
                    let _ = polkit_shutdown_tx.send(());
                    let _ = sock_shutdown_tx.send(());
                    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), &mut polkit_task).await;
                    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), &mut sock_task).await;
                    0
                }
                _ = shutdown_rx => {
                    let _ = polkit_shutdown_tx.send(());
                    let _ = sock_shutdown_tx.send(());
                    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), &mut polkit_task).await;
                    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), &mut sock_task).await;
                    0
                }
            };

            let _ = ui_tx.send(UiCommand::Quit { exit_code: code }).await;
        });
    });

    let exit_code_c = exit_code.clone();
    app.connect_activate(move |app| {
        // Keep the background daemon alive with zero open windows between prompts.
        let _hold = app.hold();
        let controller = PromptController::new(app.clone(), ui_config.clone(), exit_code_c.clone());
        let rx = ui_rx.clone();

        glib::MainContext::default().spawn_local(async move {
            let _keep_alive = _hold;
            while let Ok(cmd) = rx.recv().await {
                controller.handle_command(cmd);
            }
        });
    });

    let gtk_exit: i32 = app.run_with_args::<&str>(&[]).into();
    if let Ok(mut guard) = shutdown_slot.lock() {
        if let Some(tx) = guard.take() {
            let _ = tx.send(());
        }
    }
    let _ = polkit_thread.join();

    let final_code = if exit_code.get() != 0 {
        exit_code.get()
    } else {
        gtk_exit
    };
    std::process::exit(final_code);
}
