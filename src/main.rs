#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use owo_colors::{OwoColorize, Stream, Style};

use pe_inspector::{InspectOptions, inspect};

#[cfg(windows)]
mod desktop;

#[derive(Debug, Parser)]
#[command(name = "StaticRust", version, about)]
struct Cli {
    file: Option<PathBuf>,

    #[arg(long)]
    cli: bool,

    #[arg(long)]
    json: bool,

    #[arg(long)]
    strings: bool,

    #[arg(long)]
    iocs: bool,
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let label = "error:"
                .if_supports_color(Stream::Stderr, |text| text.style(Style::new().red().bold()));
            eprintln!("{label} {err}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let cli = Cli::parse();
    if !cli.cli && !cli.json {
        return open_window(cli.file);
    }
    let Some(file) = cli.file else {
        return Err("a file is required with --cli or --json".into());
    };
    let bytes =
        std::fs::read(&file).map_err(|err| format!("failed to read {}: {err}", file.display()))?;
    let options = InspectOptions {
        display_name: file.display().to_string(),
        strings: cli.strings,
        iocs: cli.iocs,
        max_strings: None,
    };
    let report = inspect(&bytes, &options)?;
    if cli.json {
        println!("{}", pe_inspector::report::render_json(&report)?);
    } else {
        print!("{}", pe_inspector::report::render_text(&report));
    }
    Ok(())
}

fn open_window(file: Option<PathBuf>) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    #[cfg(windows)]
    {
        desktop::launch(file)
    }
    #[cfg(not(windows))]
    {
        let _ = file;
        Err("the desktop window is only available on Windows. Pass --cli or --json.".into())
    }
}
