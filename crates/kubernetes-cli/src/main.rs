//! `kx`: agent-first CLI over kubernetes-core.
//!
//! stdout carries data only. Errors, progress and audit lines go to stderr.

mod cli;
mod confirm;
mod errout;
mod render;
mod req;
mod run;

use std::{
    io::{IsTerminal, Write},
    process::ExitCode,
};

use clap::Parser;
use kubernetes_core::{Code, Config, Core, CoreError};
use serde_json::{Value, json};
use tracing_subscriber::EnvFilter;

use cli::{Cli, Command};

fn emit(v: &Value, text: bool) {
    let s = if text {
        render::text(v)
    } else {
        render::json(v)
    };
    // A closed pipe is not an error worth a message.
    let _ = writeln!(std::io::stdout(), "{s}");
}

fn fail(e: &CoreError, text: bool) -> ExitCode {
    // The plan is data: it goes to stdout so the caller can show it before approving.
    if e.is(Code::NeedsConfirmation)
        && let Some(plan) = &e.details
    {
        emit(&json!({"needs_confirmation": true, "plan": plan}), text);
    }
    eprintln!("{}", errout::envelope(e));
    ExitCode::from(errout::exit_code(e.code))
}

async fn execute(cli: Cli) -> Result<Value, CoreError> {
    match &cli.command {
        Command::Version => {
            return Ok(json!({"name": "kx", "version": env!("CARGO_PKG_VERSION")}));
        }
        Command::Check => {
            let core = Core::new(Config::from_env()?)?;
            return Ok(run::check(&core));
        }
        _ => {}
    }
    let stdin_used = req::uses_stdin(&cli.global, &cli.command);
    let prompt = !cli.global.no_input
        && !stdin_used
        && std::io::stdin().is_terminal()
        && std::io::stderr().is_terminal();
    let request = req::build(cli.command, &cli.global)?;
    let core = Core::new(Config::from_env()?)?;
    run::run(&core, request, prompt).await
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("audit=info,kubernetes_core=warn")),
        )
        .init();

    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) if !e.use_stderr() => {
            let _ = e.print();
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            let rendered = e.render().to_string();
            let first = rendered.lines().next().unwrap_or("usage error");
            let err = CoreError::invalid(first.trim_start_matches("error: "))
                .hint("run kx --help or kx <command> --help");
            return fail(&err, false);
        }
    };
    let text = cli.global.text();
    let is_check = matches!(cli.command, Command::Check);
    match execute(cli).await {
        Ok(v) => {
            emit(&v, text);
            if is_check && v["ok"] == json!(false) {
                return ExitCode::from(errout::exit_code(Code::Config));
            }
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e, text),
    }
}
