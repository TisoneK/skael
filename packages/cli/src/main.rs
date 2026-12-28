//! The `skael` command-line binary.

use anyhow::Result;
use clap::{Parser, Subcommand};
use skael_adapters::default_backend;

#[derive(Parser)]
#[command(name = "skael", version, about = "Cross-platform wireless auditing")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Probe the current adapter's capabilities (always run this first).
    Probe,
    /// Scan for nearby access points.
    Scan,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Probe => probe(),
        Command::Scan => {
            println!("Scanning isn't available yet — it lands with the capture backends.");
            Ok(())
        }
    }
}

fn probe() -> Result<()> {
    match default_backend() {
        Ok(backend) => {
            println!("backend: {}", backend.name());
            match backend.probe() {
                Ok(report) => {
                    println!("adapter:   {}", report.adapter);
                    println!("monitor:   {}", report.monitor_mode);
                    println!("injection: {}", report.injection);
                    if report.capture_only() {
                        println!("mode:      capture-only (no active attacks)");
                    }
                }
                Err(e) => println!("probe: {e}"),
            }
        }
        Err(e) => println!("no backend for this platform: {e}"),
    }
    Ok(())
}
