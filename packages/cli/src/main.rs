//! The `skael` command-line interface.

use anyhow::Result;
use clap::{Args, Parser, Subcommand, ValueEnum};
use skael_adapters::{default_backend, Orchestrator};
use skael_core::{
    plan, strongest_first, Attack, Band, Blocked, CapabilityReport, Encryption, Pmf, Target,
};

#[derive(Parser)]
#[command(
    name = "skael",
    version,
    about = "Honest, capability-aware wireless auditing"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Probe the current adapter's capabilities (run this first).
    Probe,
    /// Report which external tools are installed and what the workflow can do.
    Syscheck,
    /// Put an interface into (or out of) monitor mode via airmon-ng.
    Monitor(MonitorArgs),
    /// Scan for nearby access points (needs an interface in monitor mode).
    Scan(ScanArgs),
    /// Capture PMKID + handshake from one AP (hcxdumptool → hc22000).
    Capture(CaptureArgs),
    /// Deauthenticate clients to force a handshake — gated on injection + PMF.
    Deauth(DeauthArgs),
    /// Crack a captured hc22000 file with a wordlist (hashcat / aircrack-ng).
    Crack(CrackArgs),
    /// Show what Skael could do against a described target — no adapter needed.
    Plan(PlanArgs),
}

#[derive(Args)]
struct PlanArgs {
    /// Target BSSID.
    #[arg(long, default_value = "AA:BB:CC:DD:EE:FF")]
    bssid: String,
    /// Target network name.
    #[arg(long)]
    ssid: Option<String>,
    /// Target encryption.
    #[arg(long, value_enum, default_value = "wpa2")]
    encryption: EncArg,
    /// Protected Management Frames (802.11w) advertised by the AP.
    #[arg(long, value_enum, default_value = "disabled")]
    pmf: PmfArg,
    /// The network is WPA-Enterprise (802.1X / RADIUS), not PSK.
    #[arg(long)]
    enterprise: bool,
    /// Number of connected clients.
    #[arg(long, default_value_t = 0)]
    clients: u32,
    /// The adapter cannot do monitor mode.
    #[arg(long)]
    no_monitor: bool,
    /// The adapter can inject packets.
    #[arg(long)]
    inject: bool,
}

#[derive(Args)]
struct MonitorArgs {
    /// The wireless interface to switch (e.g. wlan0).
    iface: String,
    /// Stop monitor mode on this (monitor) interface instead of starting it.
    #[arg(long)]
    stop: bool,
    /// First kill processes (NetworkManager, wpa_supplicant) that interfere.
    #[arg(long)]
    kill: bool,
}

#[derive(Args)]
struct ScanArgs {
    /// Interface already in monitor mode (see `skael monitor`).
    iface: String,
    /// Seconds to scan.
    #[arg(long, default_value_t = 15)]
    seconds: u64,
}

#[derive(Args)]
struct CaptureArgs {
    /// Interface in monitor mode.
    iface: String,
    /// Target BSSID.
    #[arg(long)]
    bssid: String,
    /// Target channel.
    #[arg(long)]
    channel: u16,
    /// Seconds to capture before giving up.
    #[arg(long, default_value_t = 60)]
    seconds: u64,
}

#[derive(Args)]
struct DeauthArgs {
    /// Interface in monitor mode.
    iface: String,
    /// Target BSSID.
    #[arg(long)]
    bssid: String,
    /// A specific client to deauth; omit to broadcast.
    #[arg(long)]
    client: Option<String>,
    /// Number of deauth frames to send.
    #[arg(long, default_value_t = 5)]
    count: u32,
    /// Assert the adapter can inject (the gate refuses deauth otherwise).
    #[arg(long)]
    inject: bool,
    /// The AP's Protected Management Frames (802.11w) status.
    #[arg(long, value_enum, default_value = "disabled")]
    pmf: PmfArg,
}

#[derive(Args)]
struct CrackArgs {
    /// Path to the hc22000 hash file.
    hashfile: String,
    /// Path to the wordlist.
    wordlist: String,
}

#[derive(Copy, Clone, ValueEnum)]
enum EncArg {
    Open,
    Wep,
    Wpa,
    Wpa2,
    Wpa3,
    Wpa2wpa3,
}

impl From<EncArg> for Encryption {
    fn from(e: EncArg) -> Self {
        match e {
            EncArg::Open => Encryption::Open,
            EncArg::Wep => Encryption::Wep,
            EncArg::Wpa => Encryption::Wpa,
            EncArg::Wpa2 => Encryption::Wpa2,
            EncArg::Wpa3 => Encryption::Wpa3,
            EncArg::Wpa2wpa3 => Encryption::Wpa2Wpa3,
        }
    }
}

#[derive(Copy, Clone, ValueEnum)]
enum PmfArg {
    Disabled,
    Capable,
    Required,
}

impl From<PmfArg> for Pmf {
    fn from(p: PmfArg) -> Self {
        match p {
            PmfArg::Disabled => Pmf::Disabled,
            PmfArg::Capable => Pmf::Capable,
            PmfArg::Required => Pmf::Required,
        }
    }
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Probe => probe(),
        Command::Syscheck => {
            syscheck();
            Ok(())
        }
        Command::Monitor(args) => monitor(args),
        Command::Scan(args) => scan(args),
        Command::Capture(args) => capture(args),
        Command::Deauth(args) => deauth(args),
        Command::Crack(args) => crack(args),
        Command::Plan(args) => {
            run_plan(args);
            Ok(())
        }
    }
}

/// Report the installed toolchain and what the orchestrated workflow can do.
fn syscheck() {
    let report = Orchestrator::new().dependencies();

    println!("Tools:");
    for status in &report.tools {
        let mark = if status.present { "✓" } else { "✗" };
        let version = status
            .version
            .as_deref()
            .map(|v| format!(" {v}"))
            .unwrap_or_default();
        println!(
            "  {mark} {:<14}{version:<8} {}",
            status.tool,
            status.tool.purpose()
        );
    }

    println!("\nWorkflow:");
    for (ok, label) in [
        (
            report.can_manage_monitor(),
            "monitor-mode control (airmon-ng)",
        ),
        (report.can_scan(), "scan / target discovery (airodump-ng)"),
        (
            report.can_capture(),
            "capture PMKID + handshake (hcxdumptool + hcxpcapngtool)",
        ),
        (
            report.can_deauth(),
            "deauth to force a handshake (aireplay-ng)",
        ),
        (report.can_crack(), "crack (hashcat or aircrack-ng)"),
    ] {
        println!("  {} {label}", if ok { "•" } else { "✗" });
    }

    let missing = report.missing();
    if !missing.is_empty() {
        let names: Vec<&str> = missing.iter().map(|t| t.binary()).collect();
        println!("\nMissing: {}", names.join(", "));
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
        Err(e) => println!("no capture backend for this platform: {e}"),
    }
    Ok(())
}

fn monitor(args: MonitorArgs) -> Result<()> {
    let orch = Orchestrator::new();
    if args.stop {
        match orch.stop_monitor(&args.iface) {
            Ok(()) => println!("monitor mode stopped on {}", args.iface),
            Err(e) => println!("monitor stop: {e}"),
        }
        return Ok(());
    }
    if args.kill {
        if let Err(e) = orch.check_kill() {
            println!("check kill: {e}");
        }
    }
    match orch.start_monitor(&args.iface) {
        Ok(mon) => {
            println!("monitor mode enabled: {mon}");
            println!("next: skael scan {mon}");
        }
        Err(e) => println!("monitor start: {e}"),
    }
    Ok(())
}

fn scan(args: ScanArgs) -> Result<()> {
    let orch = Orchestrator::new();
    match orch.scan(&args.iface, args.seconds) {
        Ok(targets) if targets.is_empty() => println!("no access points found"),
        Ok(mut targets) => {
            strongest_first(&mut targets);
            for t in targets {
                println!(
                    "{}  {:<20} ch{:<3} {:?}  {} dBm  {} client(s)",
                    t.bssid,
                    t.ssid.as_deref().unwrap_or("<hidden>"),
                    t.channel,
                    t.encryption,
                    t.signal_dbm,
                    t.clients
                );
            }
        }
        Err(e) => println!("scan: {e}"),
    }
    Ok(())
}

fn capture(args: CaptureArgs) -> Result<()> {
    let orch = Orchestrator::new();
    let target = Target {
        bssid: args.bssid,
        ssid: None,
        channel: args.channel,
        band: Band::TwoGhz,
        signal_dbm: 0,
        encryption: Encryption::Wpa2,
        pmf: Pmf::Disabled,
        enterprise: false,
        clients: 0,
    };
    match orch.capture(&target, &args.iface, args.seconds) {
        Ok((path, summary)) => {
            println!(
                "captured {} PMKID(s), {} EAPOL pair(s)",
                summary.pmkids, summary.eapol_pairs
            );
            if summary.is_empty() {
                println!("nothing usable captured — no PMKID or handshake");
            } else {
                println!("hash file: {path}");
            }
        }
        Err(e) => println!("capture: {e}"),
    }
    Ok(())
}

fn deauth(args: DeauthArgs) -> Result<()> {
    let orch = Orchestrator::new();
    let target = Target {
        bssid: args.bssid,
        ssid: None,
        channel: 0,
        band: Band::TwoGhz,
        signal_dbm: 0,
        encryption: Encryption::Wpa2,
        pmf: args.pmf.into(),
        enterprise: false,
        clients: 0,
    };
    let cap = CapabilityReport {
        adapter: "cli".into(),
        driver: None,
        monitor_mode: true,
        injection: args.inject,
        channel_hopping: true,
    };
    match orch.deauth(
        &target,
        &cap,
        &args.iface,
        args.client.as_deref(),
        args.count,
    ) {
        Ok(()) => println!("sent {} deauth frame(s) to {}", args.count, target.bssid),
        Err(e) => println!("deauth: {e}"),
    }
    Ok(())
}

fn crack(args: CrackArgs) -> Result<()> {
    let orch = Orchestrator::new();
    match orch.crack(&args.hashfile, &args.wordlist) {
        Ok(Some(key)) => println!("KEY FOUND: {key}"),
        Ok(None) => println!("not cracked — passphrase not in the wordlist"),
        Err(e) => println!("crack: {e}"),
    }
    Ok(())
}

fn run_plan(args: PlanArgs) {
    let target = Target {
        bssid: args.bssid,
        ssid: args.ssid,
        channel: 0,
        band: Band::TwoGhz,
        signal_dbm: 0,
        encryption: args.encryption.into(),
        pmf: args.pmf.into(),
        enterprise: args.enterprise,
        clients: args.clients,
    };
    let cap = CapabilityReport {
        adapter: "described".into(),
        driver: None,
        monitor_mode: !args.no_monitor,
        injection: args.inject,
        channel_hopping: true,
    };

    println!(
        "Target:  {} [{:?}], PMF {:?}, {} client(s)",
        target.ssid.as_deref().unwrap_or("<hidden>"),
        target.encryption,
        target.pmf,
        target.clients
    );
    println!(
        "Adapter: monitor={}, injection={}\n",
        cap.monitor_mode, cap.injection
    );

    let plan = plan(&target, &cap);
    if plan.available.is_empty() {
        println!("No attack is possible.");
    } else {
        println!("Available:");
        for attack in &plan.available {
            println!("  • {}", attack_label(*attack));
        }
    }
    for blocked in &plan.blocked {
        println!("  ✗ {}", blocked_label(*blocked));
    }
}

fn attack_label(attack: Attack) -> &'static str {
    match attack {
        Attack::Pmkid => "PMKID — clientless, no deauth",
        Attack::DeauthHandshake => "deauth → 4-way handshake",
        Attack::PassiveHandshake => "passive 4-way handshake capture",
    }
}

fn blocked_label(blocked: Blocked) -> &'static str {
    match blocked {
        Blocked::OpenNetwork => "open network — nothing to crack",
        Blocked::Wpa3NotCrackable => "WPA3-SAE — not crackable by handshake capture",
        Blocked::EnterpriseNotPsk => {
            "WPA-Enterprise (802.1X) — needs an EAP attack, not handshake capture"
        }
        Blocked::NoMonitorMode => "adapter has no monitor mode",
        Blocked::NoInjectionNoClients => "no injection, and no clients to capture passively",
        Blocked::DeauthPmfProtected => "deauth blocked — PMF (802.11w) protects management frames",
    }
}
