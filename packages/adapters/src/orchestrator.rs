//! The honest orchestrator: Skael drives the proven wireless tools
//! (`hcxdumptool`, the `aircrack-ng` suite, `hashcat`) instead of
//! reimplementing the radio stack. The value stays in Skael's layer — the
//! capability-aware planner, the scope gate, validation and a clean UI — while
//! capture, deauth and cracking are delegated to battle-tested binaries.
//!
//! This module is step zero of that story: discover which tools are installed
//! and report what the workflow can actually do, before any hardware is
//! touched. It mirrors the adapter capability probe — never offer a step the
//! system can't run.
//!
//! Every external call goes through [`CommandRunner`]. Production uses
//! [`SystemRunner`]; tests use a fake. That seam keeps all the command-building
//! and output-parsing logic unit-testable with *no tools installed and no
//! Wi-Fi hardware* — which is the only way this can be verified off a rig.

use skael_core::{Band, CapabilityReport, Encryption, Pmf, Target};
use std::fmt;
use std::fs;
use std::process::Command;

/// Captured result of running an external command.
#[derive(Debug, Clone)]
pub struct CommandResult {
    /// Exit code, or `None` if the process was killed by a signal.
    pub status: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl CommandResult {
    /// stdout and stderr joined — version banners land on either stream.
    pub fn combined(&self) -> String {
        match (self.stdout.is_empty(), self.stderr.is_empty()) {
            (false, true) => self.stdout.clone(),
            (true, false) => self.stderr.clone(),
            _ => format!("{}\n{}", self.stdout, self.stderr),
        }
    }
}

/// Runs external commands — the one seam between Skael and the host. Production
/// uses [`SystemRunner`]; tests use a fake so the orchestration logic is
/// verifiable without the tools installed.
pub trait CommandRunner {
    /// Run `program` with `args`, capturing its output. Returns `Err` only when
    /// the program could not be launched (e.g. not installed); a non-zero exit
    /// is still `Ok` — presence, not success, is what this reports.
    fn run(&self, program: &str, args: &[&str]) -> std::io::Result<CommandResult>;
}

/// Runs commands with [`std::process::Command`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemRunner;

impl CommandRunner for SystemRunner {
    fn run(&self, program: &str, args: &[&str]) -> std::io::Result<CommandResult> {
        let output = Command::new(program).args(args).output()?;
        Ok(CommandResult {
            status: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

/// An external tool Skael orchestrates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tool {
    /// Monitor-mode control (enable/disable).
    AirmonNg,
    /// Scan / target discovery and capture.
    AirodumpNg,
    /// Deauthentication / injection.
    AireplayNg,
    /// PMKID + handshake capture.
    Hcxdumptool,
    /// Converts hcxdumptool captures to hashcat 22000.
    HcxPcapngTool,
    /// GPU cracking, hashcat mode 22000 (preferred).
    Hashcat,
    /// CPU cracking (fallback).
    AircrackNg,
}

impl Tool {
    /// Every tool Skael knows how to drive, in report order (workflow order).
    pub const ALL: [Tool; 7] = [
        Tool::AirmonNg,
        Tool::AirodumpNg,
        Tool::AireplayNg,
        Tool::Hcxdumptool,
        Tool::HcxPcapngTool,
        Tool::Hashcat,
        Tool::AircrackNg,
    ];

    /// The executable name looked up on `PATH`.
    pub fn binary(self) -> &'static str {
        match self {
            Tool::AirmonNg => "airmon-ng",
            Tool::AirodumpNg => "airodump-ng",
            Tool::AireplayNg => "aireplay-ng",
            Tool::Hcxdumptool => "hcxdumptool",
            Tool::HcxPcapngTool => "hcxpcapngtool",
            Tool::Hashcat => "hashcat",
            Tool::AircrackNg => "aircrack-ng",
        }
    }

    /// One line on what Skael uses it for.
    pub fn purpose(self) -> &'static str {
        match self {
            Tool::AirmonNg => "enable/disable monitor mode",
            Tool::AirodumpNg => "scan and target discovery",
            Tool::AireplayNg => "deauthentication (force a handshake)",
            Tool::Hcxdumptool => "PMKID + handshake capture",
            Tool::HcxPcapngTool => "convert captures to hashcat 22000",
            Tool::Hashcat => "GPU cracking, mode 22000",
            Tool::AircrackNg => "CPU cracking (fallback)",
        }
    }

    /// Args that make the tool print a banner so we can confirm it launches and
    /// read its version. The aircrack-ng suite prints its banner on `--help`;
    /// the others accept `--version`.
    fn probe_args(self) -> &'static [&'static str] {
        match self {
            Tool::Hcxdumptool | Tool::HcxPcapngTool | Tool::Hashcat => &["--version"],
            Tool::AirmonNg | Tool::AirodumpNg | Tool::AireplayNg | Tool::AircrackNg => &["--help"],
        }
    }
}

impl fmt::Display for Tool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.binary())
    }
}

/// Discovery result for one tool.
#[derive(Debug, Clone)]
pub struct ToolStatus {
    pub tool: Tool,
    pub present: bool,
    /// Best-effort version read from the tool's banner.
    pub version: Option<String>,
}

/// What the installed toolchain can do — the honest "can I even run this?"
/// answer, before any hardware is touched.
#[derive(Debug, Clone)]
pub struct DependencyReport {
    pub tools: Vec<ToolStatus>,
}

impl DependencyReport {
    pub fn status(&self, tool: Tool) -> Option<&ToolStatus> {
        self.tools.iter().find(|s| s.tool == tool)
    }

    pub fn present(&self, tool: Tool) -> bool {
        self.status(tool).is_some_and(|s| s.present)
    }

    /// Monitor-mode control needs airmon-ng.
    pub fn can_manage_monitor(&self) -> bool {
        self.present(Tool::AirmonNg)
    }

    /// Scanning / target discovery needs airodump-ng.
    pub fn can_scan(&self) -> bool {
        self.present(Tool::AirodumpNg)
    }

    /// Capture needs hcxdumptool to capture and hcxpcapngtool to turn the
    /// result into a crackable hash.
    pub fn can_capture(&self) -> bool {
        self.present(Tool::Hcxdumptool) && self.present(Tool::HcxPcapngTool)
    }

    /// Deauth needs aireplay-ng.
    pub fn can_deauth(&self) -> bool {
        self.present(Tool::AireplayNg)
    }

    /// Cracking needs either hashcat (preferred) or aircrack-ng.
    pub fn can_crack(&self) -> bool {
        self.present(Tool::Hashcat) || self.present(Tool::AircrackNg)
    }

    /// Tools Skael knows about that are not installed, in report order.
    pub fn missing(&self) -> Vec<Tool> {
        self.tools
            .iter()
            .filter(|s| !s.present)
            .map(|s| s.tool)
            .collect()
    }
}

/// Drives the external wireless tools. Generic over the command runner so the
/// logic is testable with a fake.
#[derive(Debug, Clone)]
pub struct Orchestrator<R: CommandRunner = SystemRunner> {
    runner: R,
}

impl Default for Orchestrator<SystemRunner> {
    fn default() -> Self {
        Self::new()
    }
}

impl Orchestrator<SystemRunner> {
    /// An orchestrator that runs real system commands.
    pub fn new() -> Self {
        Self {
            runner: SystemRunner,
        }
    }
}

impl<R: CommandRunner> Orchestrator<R> {
    /// An orchestrator over a specific runner (tests pass a fake).
    pub fn with_runner(runner: R) -> Self {
        Self { runner }
    }

    /// Discover which tools are installed and read their versions.
    pub fn dependencies(&self) -> DependencyReport {
        let tools = Tool::ALL.into_iter().map(|t| self.discover(t)).collect();
        DependencyReport { tools }
    }

    fn discover(&self, tool: Tool) -> ToolStatus {
        match self.runner.run(tool.binary(), tool.probe_args()) {
            Ok(result) => ToolStatus {
                tool,
                present: true,
                version: parse_version(&result.combined()),
            },
            Err(_) => ToolStatus {
                tool,
                present: false,
                version: None,
            },
        }
    }
}

/// Best-effort version extraction: the first dotted-number token on the first
/// non-empty line of a banner, e.g. `hcxdumptool 6.2.7` → `6.2.7`,
/// `Aircrack-ng 1.7 - (C)` → `1.7`, `v6.2.6` → `6.2.6`. Scanning only the first
/// line keeps noise like `802.11` out of the result. Informational only.
fn parse_version(banner: &str) -> Option<String> {
    let first = banner.lines().map(str::trim).find(|l| !l.is_empty())?;
    first
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '.'))
        .find_map(clean_version_token)
}

fn clean_version_token(token: &str) -> Option<String> {
    let trimmed = token.trim_start_matches(['v', 'V']);
    let version: String = trimmed
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    if version.contains('.') && version.starts_with(|c: char| c.is_ascii_digit()) {
        Some(version.trim_end_matches('.').to_string())
    } else {
        None
    }
}

// ===========================================================================
// Workflow: monitor control, scan, capture, deauth, crack.
//
// Each step builds a command line and parses the tool's output — both pure and
// fake-runner tested. The `Orchestrator` methods that spawn processes and touch
// temp files (scan/capture) need root and a radio, so they are thin glue over
// the tested functions. Long-lived capture tools are bounded by wrapping them
// in coreutils `timeout`.
// ===========================================================================

/// Something went wrong while driving a tool.
#[derive(Debug, thiserror::Error)]
pub enum OrchestratorError {
    #[error("could not launch {0}: {1}")]
    Launch(&'static str, String),
    #[error("{tool} failed (exit {code:?})")]
    CommandFailed {
        tool: &'static str,
        code: Option<i32>,
    },
    #[error("could not parse {0} output")]
    Parse(&'static str),
    #[error("deauth needs packet injection, which this adapter cannot do")]
    NoInjection,
    #[error("deauth blocked: the AP requires PMF (802.11w)")]
    PmfProtected,
    #[error("no cracker installed — need hashcat or aircrack-ng")]
    NoCracker,
}

// --- monitor-mode control (airmon-ng) --------------------------------------

/// Pull the monitor interface name out of `airmon-ng start` output, e.g.
/// "(mac80211 monitor mode vif enabled for [phy0]wlan0 on [phy0]wlan0mon)"
/// → "wlan0mon".
fn parse_monitor_iface(output: &str) -> Option<String> {
    for line in output.lines() {
        let low = line.to_ascii_lowercase();
        if !low.contains("monitor mode") || !low.contains("enabled") {
            continue;
        }
        let after = line.rsplit(" on ").next()?;
        let token = after.trim().trim_end_matches([')', '.', ' ']);
        let name = token.rsplit(']').next().unwrap_or(token).trim();
        if !name.is_empty() {
            return Some(name.to_string());
        }
    }
    None
}

// --- scan (airodump-ng) -----------------------------------------------------

/// Map a channel number to its band (best-effort; airodump rarely reports 6 GHz).
fn band_from_channel(channel: u16) -> Band {
    match channel {
        1..=14 => Band::TwoGhz,
        32..=177 => Band::FiveGhz,
        _ => Band::SixGhz,
    }
}

/// Classify airodump's Privacy + Authentication columns into our model, and
/// flag enterprise (802.1X / "MGT").
fn classify_airodump(privacy: &str, auth: &str) -> (Encryption, bool) {
    let p = privacy.to_ascii_uppercase();
    let a = auth.to_ascii_uppercase();
    let enterprise = a.contains("MGT");
    let enc = if p.contains("WPA3") && p.contains("WPA2") {
        Encryption::Wpa2Wpa3
    } else if p.contains("WPA3") {
        Encryption::Wpa3
    } else if p.contains("WPA2") {
        if a.contains("SAE") {
            Encryption::Wpa2Wpa3
        } else {
            Encryption::Wpa2
        }
    } else if p.contains("WPA") {
        Encryption::Wpa
    } else if p.contains("WEP") {
        Encryption::Wep
    } else {
        Encryption::Open
    };
    (enc, enterprise)
}

/// Parse an airodump-ng CSV dump into targets. The file has an AP section and a
/// station section; we read the APs and tally clients per BSSID.
fn parse_airodump_csv(csv: &str) -> Vec<Target> {
    let mut aps: Vec<Target> = Vec::new();
    let mut clients: std::collections::HashMap<String, u32> = std::collections::HashMap::new();
    let mut in_stations = false;

    for line in csv.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("BSSID,") {
            in_stations = false;
            continue;
        }
        if trimmed.starts_with("Station MAC,") {
            in_stations = true;
            continue;
        }

        let f: Vec<&str> = line.split(',').map(str::trim).collect();
        if in_stations {
            if let Some(bssid) = f.get(5) {
                if bssid.len() == 17 {
                    *clients.entry(bssid.to_string()).or_insert(0) += 1;
                }
            }
            continue;
        }

        if f.len() < 14 || f[0].len() != 17 {
            continue;
        }
        let channel = f[3].parse::<u16>().unwrap_or(0);
        let (encryption, enterprise) = classify_airodump(f[5], f[7]);
        let essid = f[13];
        let ssid = if essid.is_empty() {
            None
        } else {
            Some(essid.to_string())
        };
        aps.push(Target {
            bssid: f[0].to_string(),
            ssid,
            channel,
            band: band_from_channel(channel),
            signal_dbm: f[8].parse::<i16>().unwrap_or(0),
            encryption,
            pmf: Pmf::Disabled,
            enterprise,
            clients: 0,
        });
    }

    for ap in &mut aps {
        if let Some(n) = clients.get(&ap.bssid) {
            ap.clients = *n;
        }
    }
    aps
}

// --- capture (hcxdumptool + hcxpcapngtool) ----------------------------------

/// What a capture yielded, read from hcxpcapngtool's summary.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CaptureSummary {
    pub pmkids: u32,
    pub eapol_pairs: u32,
}

impl CaptureSummary {
    pub fn is_empty(&self) -> bool {
        self.pmkids == 0 && self.eapol_pairs == 0
    }
}

fn hcxdumptool_args(iface: &str, channel: u16, out_pcapng: &str) -> Vec<String> {
    vec![
        "-i".into(),
        iface.into(),
        "-w".into(),
        out_pcapng.into(),
        "-c".into(),
        channel.to_string(),
        "--rds=1".into(),
    ]
}

fn hcxpcapngtool_args(in_pcapng: &str, out_hc22000: &str) -> Vec<String> {
    vec!["-o".into(), out_hc22000.into(), in_pcapng.into()]
}

/// The integer after the last ':' on a line — how hcxpcapngtool prints counts.
fn trailing_count(line: &str) -> Option<u32> {
    line.rsplit(':').next()?.trim().parse().ok()
}

/// Parse hcxpcapngtool's summary for PMKID and EAPOL-pair counts.
fn parse_hcxpcapngtool_summary(output: &str) -> CaptureSummary {
    let mut s = CaptureSummary::default();
    for line in output.lines() {
        let Some(n) = trailing_count(line) else {
            continue;
        };
        let low = line.to_ascii_lowercase();
        if low.contains("pmkid") {
            s.pmkids = s.pmkids.max(n);
        } else if low.contains("eapol") && low.contains("pair") {
            s.eapol_pairs = s.eapol_pairs.max(n);
        }
    }
    s
}

// --- deauth (aireplay-ng) ---------------------------------------------------

fn aireplay_deauth_args(
    monitor_iface: &str,
    bssid: &str,
    client: Option<&str>,
    count: u32,
) -> Vec<String> {
    let mut args = vec![
        "--deauth".into(),
        count.to_string(),
        "-a".into(),
        bssid.into(),
    ];
    if let Some(c) = client {
        args.push("-c".into());
        args.push(c.into());
    }
    args.push(monitor_iface.into());
    args
}

// --- crack (hashcat / aircrack-ng) ------------------------------------------

fn hashcat_args(hc22000: &str, wordlist: &str) -> Vec<String> {
    vec!["-m".into(), "22000".into(), hc22000.into(), wordlist.into()]
}

fn aircrack_args(capture: &str, wordlist: &str) -> Vec<String> {
    vec!["-w".into(), wordlist.into(), capture.into()]
}

/// Recover a passphrase from hashcat output (`hash:...:passphrase`; the key is
/// the field after the last ':').
fn parse_hashcat_key(output: &str) -> Option<String> {
    output.lines().map(str::trim).find_map(|l| {
        if l.is_empty() || !l.contains(':') {
            return None;
        }
        let key = l.rsplit(':').next().unwrap_or("").trim();
        if key.is_empty() {
            None
        } else {
            Some(key.to_string())
        }
    })
}

/// Recover a passphrase from aircrack-ng output ("KEY FOUND! [ pass ]").
fn parse_aircrack_key(output: &str) -> Option<String> {
    let marker = "KEY FOUND! [";
    let start = output.find(marker)? + marker.len();
    let rest = &output[start..];
    let end = rest.find(']')?;
    let key = rest[..end].trim();
    if key.is_empty() {
        None
    } else {
        Some(key.to_string())
    }
}

// --- orchestrator methods ---------------------------------------------------

/// A unique temp-file prefix under the system temp dir.
fn scratch_prefix(stem: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut path = std::env::temp_dir();
    path.push(format!("{stem}-{}-{nanos}", std::process::id()));
    path.to_string_lossy().into_owned()
}

impl<R: CommandRunner> Orchestrator<R> {
    /// Run a one-shot tool, turning a launch failure or non-zero exit into an
    /// error.
    fn run_checked(&self, tool: Tool, args: &[&str]) -> Result<CommandResult, OrchestratorError> {
        let result = self
            .runner
            .run(tool.binary(), args)
            .map_err(|e| OrchestratorError::Launch(tool.binary(), e.to_string()))?;
        match result.status {
            Some(0) => Ok(result),
            code => Err(OrchestratorError::CommandFailed {
                tool: tool.binary(),
                code,
            }),
        }
    }

    /// Enable monitor mode on `iface`, returning the monitor interface created.
    pub fn start_monitor(&self, iface: &str) -> Result<String, OrchestratorError> {
        let out = self.run_checked(Tool::AirmonNg, &["start", iface])?;
        parse_monitor_iface(&out.combined()).ok_or(OrchestratorError::Parse("airmon-ng start"))
    }

    /// Disable monitor mode on a monitor interface.
    pub fn stop_monitor(&self, monitor_iface: &str) -> Result<(), OrchestratorError> {
        self.run_checked(Tool::AirmonNg, &["stop", monitor_iface])?;
        Ok(())
    }

    /// Kill processes (NetworkManager, wpa_supplicant) that fight monitor mode.
    pub fn check_kill(&self) -> Result<(), OrchestratorError> {
        self.run_checked(Tool::AirmonNg, &["check", "kill"])?;
        Ok(())
    }

    /// Scan on `monitor_iface` for `secs` seconds, then parse airodump's CSV.
    pub fn scan(&self, monitor_iface: &str, secs: u64) -> Result<Vec<Target>, OrchestratorError> {
        let prefix = scratch_prefix("skael-scan");
        let secs_s = secs.to_string();
        let args = [
            secs_s.as_str(),
            Tool::AirodumpNg.binary(),
            "--output-format",
            "csv",
            "-w",
            prefix.as_str(),
            monitor_iface,
        ];
        // airodump-ng runs until stopped; `timeout` bounds it (exit 124 is normal).
        self.runner
            .run("timeout", &args)
            .map_err(|e| OrchestratorError::Launch("timeout", e.to_string()))?;
        let csv_path = format!("{prefix}-01.csv");
        let csv = fs::read_to_string(&csv_path)
            .map_err(|_| OrchestratorError::Parse("airodump-ng csv"))?;
        let targets = parse_airodump_csv(&csv);
        let _ = fs::remove_file(&csv_path);
        Ok(targets)
    }

    /// Capture PMKID + handshakes from `target` for `secs` seconds, convert to
    /// hashcat 22000, and report what landed. Returns the hc22000 path.
    pub fn capture(
        &self,
        target: &Target,
        monitor_iface: &str,
        secs: u64,
    ) -> Result<(String, CaptureSummary), OrchestratorError> {
        let pcapng = format!("{}.pcapng", scratch_prefix("skael-cap"));
        let hc = format!("{}.hc22000", scratch_prefix("skael-cap"));
        let secs_s = secs.to_string();
        let dump = hcxdumptool_args(monitor_iface, target.channel, &pcapng);
        let mut argv: Vec<&str> = vec![secs_s.as_str(), Tool::Hcxdumptool.binary()];
        argv.extend(dump.iter().map(String::as_str));
        self.runner
            .run("timeout", &argv)
            .map_err(|e| OrchestratorError::Launch("timeout", e.to_string()))?;
        let conv = hcxpcapngtool_args(&pcapng, &hc);
        let conv_refs: Vec<&str> = conv.iter().map(String::as_str).collect();
        let out = self.run_checked(Tool::HcxPcapngTool, &conv_refs)?;
        let summary = parse_hcxpcapngtool_summary(&out.combined());
        let _ = fs::remove_file(&pcapng);
        Ok((hc, summary))
    }

    /// Deauthenticate clients of `target` to force a handshake — gated, like the
    /// planner, on injection and on PMF not being required. The honest gate,
    /// enforced before a single frame is sent.
    pub fn deauth(
        &self,
        target: &Target,
        cap: &CapabilityReport,
        monitor_iface: &str,
        client: Option<&str>,
        count: u32,
    ) -> Result<(), OrchestratorError> {
        if !cap.injection {
            return Err(OrchestratorError::NoInjection);
        }
        if target.pmf == Pmf::Required {
            return Err(OrchestratorError::PmfProtected);
        }
        let args = aireplay_deauth_args(monitor_iface, &target.bssid, client, count);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.run_checked(Tool::AireplayNg, &refs)?;
        Ok(())
    }

    /// Crack a hashcat 22000 file with a wordlist, preferring hashcat and
    /// falling back to aircrack-ng. Returns the passphrase if one was found.
    pub fn crack(
        &self,
        hc22000: &str,
        wordlist: &str,
    ) -> Result<Option<String>, OrchestratorError> {
        let deps = self.dependencies();
        if deps.present(Tool::Hashcat) {
            let args = hashcat_args(hc22000, wordlist);
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let out = self.run_checked(Tool::Hashcat, &refs)?;
            Ok(parse_hashcat_key(&out.combined()))
        } else if deps.present(Tool::AircrackNg) {
            let args = aircrack_args(hc22000, wordlist);
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let out = self.run_checked(Tool::AircrackNg, &refs)?;
            Ok(parse_aircrack_key(&out.combined()))
        } else {
            Err(OrchestratorError::NoCracker)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// A runner with a fixed set of "installed" tools and the banner each
    /// prints. Any other program fails to launch, i.e. is reported absent.
    struct FakeRunner {
        installed: HashMap<&'static str, CommandResult>,
    }

    impl FakeRunner {
        fn new() -> Self {
            Self {
                installed: HashMap::new(),
            }
        }

        /// Mark a tool present, with `banner` on stdout.
        fn with(mut self, program: &'static str, banner: &str) -> Self {
            self.installed.insert(
                program,
                CommandResult {
                    status: Some(0),
                    stdout: banner.to_string(),
                    stderr: String::new(),
                },
            );
            self
        }
    }

    impl CommandRunner for FakeRunner {
        fn run(&self, program: &str, _args: &[&str]) -> std::io::Result<CommandResult> {
            match self.installed.get(program) {
                Some(r) => Ok(r.clone()),
                None => Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "program not found",
                )),
            }
        }
    }

    fn full_toolchain() -> FakeRunner {
        FakeRunner::new()
            .with("airmon-ng", "Usage: airmon-ng <start|stop> <interface>")
            .with(
                "airodump-ng",
                "Airodump-ng 1.7 - (C) 2006-2022 Thomas d'Otreppe",
            )
            .with(
                "aireplay-ng",
                "Aireplay-ng 1.7 - (C) 2006-2022 Thomas d'Otreppe",
            )
            .with("hcxdumptool", "hcxdumptool 6.2.7")
            .with("hcxpcapngtool", "hcxpcapngtool 6.2.7")
            .with("hashcat", "v6.2.6")
            .with(
                "aircrack-ng",
                "Aircrack-ng 1.7 - (C) 2006-2022 Thomas d'Otreppe",
            )
    }

    #[test]
    fn an_empty_system_can_do_nothing() {
        let report = Orchestrator::with_runner(FakeRunner::new()).dependencies();
        assert!(!report.can_manage_monitor());
        assert!(!report.can_scan());
        assert!(!report.can_capture());
        assert!(!report.can_deauth());
        assert!(!report.can_crack());
        assert_eq!(report.missing().len(), Tool::ALL.len());
    }

    #[test]
    fn a_full_toolchain_can_do_everything() {
        let report = Orchestrator::with_runner(full_toolchain()).dependencies();
        assert!(report.can_manage_monitor());
        assert!(report.can_scan());
        assert!(report.can_capture());
        assert!(report.can_deauth());
        assert!(report.can_crack());
        assert!(report.missing().is_empty());
    }

    #[test]
    fn hashcat_alone_is_enough_to_crack() {
        // aircrack-ng absent, hashcat present — cracking is still possible.
        let report =
            Orchestrator::with_runner(full_toolchain_without("aircrack-ng")).dependencies();
        assert!(report.can_crack());
        assert_eq!(report.missing(), vec![Tool::AircrackNg]);
    }

    #[test]
    fn capture_needs_both_hcx_tools() {
        // hcxdumptool present but hcxpcapngtool missing — capture can't produce
        // a crackable hash, so it's reported unavailable.
        let report =
            Orchestrator::with_runner(full_toolchain_without("hcxpcapngtool")).dependencies();
        assert!(report.present(Tool::Hcxdumptool));
        assert!(!report.can_capture());
    }

    #[test]
    fn version_is_read_from_the_banner() {
        let report = Orchestrator::with_runner(full_toolchain()).dependencies();
        assert_eq!(
            report.status(Tool::Hashcat).unwrap().version.as_deref(),
            Some("6.2.6")
        );
        assert_eq!(
            report.status(Tool::Hcxdumptool).unwrap().version.as_deref(),
            Some("6.2.7")
        );
        assert_eq!(
            report.status(Tool::AircrackNg).unwrap().version.as_deref(),
            Some("1.7")
        );
    }

    #[test]
    fn version_parsing_rejects_noise() {
        assert_eq!(
            parse_version("hcxdumptool 6.2.7\nmore"),
            Some("6.2.7".into())
        );
        assert_eq!(parse_version("Aircrack-ng 1.7 - (C)"), Some("1.7".into()));
        assert_eq!(parse_version("v6.2.6"), Some("6.2.6".into()));
        assert_eq!(parse_version("no version in here"), None);
        assert_eq!(parse_version(""), None);
    }

    // --- workflow tests -----------------------------------------------------

    /// A runner that must never be called — proves a gate blocked first.
    struct PanicRunner;
    impl CommandRunner for PanicRunner {
        fn run(&self, _program: &str, _args: &[&str]) -> std::io::Result<CommandResult> {
            panic!("the gate should have blocked before running a command");
        }
    }

    fn sample_target() -> Target {
        Target {
            bssid: "AA:BB:CC:DD:EE:FF".into(),
            ssid: Some("testnet".into()),
            channel: 6,
            band: Band::TwoGhz,
            signal_dbm: -45,
            encryption: Encryption::Wpa2,
            pmf: Pmf::Disabled,
            enterprise: false,
            clients: 1,
        }
    }

    fn cap(injection: bool) -> CapabilityReport {
        CapabilityReport {
            adapter: "wlan0".into(),
            driver: None,
            monitor_mode: true,
            injection,
            channel_hopping: true,
        }
    }

    #[test]
    fn monitor_iface_parsed_from_airmon_output() {
        let out = "(mac80211 monitor mode vif enabled for [phy0]wlan0 on [phy0]wlan0mon)";
        assert_eq!(parse_monitor_iface(out).as_deref(), Some("wlan0mon"));
        assert_eq!(parse_monitor_iface("nothing relevant here"), None);
    }

    #[test]
    fn airodump_csv_parses_aps_and_counts_clients() {
        let csv = "\
BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key
AA:BB:CC:DD:EE:FF, t, t, 6, 130, WPA2, CCMP, PSK, -45, 100, 0, 0.0.0.0, 7, HomeNet,
11:22:33:44:55:66, t, t, 36, 866, WPA2 WPA3, CCMP, SAE, -70, 50, 0, 0.0.0.0, 0, ,

Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs
99:99:99:99:99:99, t, t, -50, 20, AA:BB:CC:DD:EE:FF,
88:88:88:88:88:88, t, t, -55, 10, AA:BB:CC:DD:EE:FF,
";
        let targets = parse_airodump_csv(csv);
        assert_eq!(targets.len(), 2);

        let home = &targets[0];
        assert_eq!(home.bssid, "AA:BB:CC:DD:EE:FF");
        assert_eq!(home.ssid.as_deref(), Some("HomeNet"));
        assert_eq!(home.channel, 6);
        assert_eq!(home.band, Band::TwoGhz);
        assert_eq!(home.encryption, Encryption::Wpa2);
        assert_eq!(home.signal_dbm, -45);
        assert_eq!(home.clients, 2);

        let transition = &targets[1];
        assert_eq!(transition.ssid, None); // empty ESSID = hidden
        assert_eq!(transition.band, Band::FiveGhz); // channel 36
        assert_eq!(transition.encryption, Encryption::Wpa2Wpa3); // WPA2 WPA3
        assert_eq!(transition.clients, 0);
    }

    #[test]
    fn hcxpcapngtool_summary_counts_pmkid_and_eapol() {
        let out = "\
reading from capture.pcapng
PMKID(s)......................: 3
EAPOL pairs...................: 7
EAPOL pairs best..............: 2
";
        let s = parse_hcxpcapngtool_summary(out);
        assert_eq!(s.pmkids, 3);
        assert_eq!(s.eapol_pairs, 7);
        assert!(!s.is_empty());
        assert!(parse_hcxpcapngtool_summary("nothing to report").is_empty());
    }

    #[test]
    fn capture_and_crack_argv_builders() {
        assert_eq!(
            hcxdumptool_args("wlan0mon", 6, "/tmp/c.pcapng"),
            vec![
                "-i",
                "wlan0mon",
                "-w",
                "/tmp/c.pcapng",
                "-c",
                "6",
                "--rds=1"
            ]
        );
        assert_eq!(
            hcxpcapngtool_args("/tmp/c.pcapng", "/tmp/c.hc22000"),
            vec!["-o", "/tmp/c.hc22000", "/tmp/c.pcapng"]
        );
        assert_eq!(
            hashcat_args("a.hc22000", "w.txt"),
            vec!["-m", "22000", "a.hc22000", "w.txt"]
        );
        assert_eq!(
            aircrack_args("a.cap", "w.txt"),
            vec!["-w", "w.txt", "a.cap"]
        );
    }

    #[test]
    fn deauth_argv_includes_client_only_when_given() {
        assert_eq!(
            aireplay_deauth_args("wlan0mon", "AA:BB:CC:DD:EE:FF", None, 5),
            vec!["--deauth", "5", "-a", "AA:BB:CC:DD:EE:FF", "wlan0mon"]
        );
        assert_eq!(
            aireplay_deauth_args(
                "wlan0mon",
                "AA:BB:CC:DD:EE:FF",
                Some("11:22:33:44:55:66"),
                0
            ),
            vec![
                "--deauth",
                "0",
                "-a",
                "AA:BB:CC:DD:EE:FF",
                "-c",
                "11:22:33:44:55:66",
                "wlan0mon"
            ]
        );
    }

    #[test]
    fn deauth_is_blocked_before_any_frame() {
        // The runner panics if reached — so these must fail at the gate.
        let orch = Orchestrator::with_runner(PanicRunner);

        let target = sample_target();
        assert!(matches!(
            orch.deauth(&target, &cap(false), "wlan0mon", None, 5),
            Err(OrchestratorError::NoInjection)
        ));

        let mut pmf_target = sample_target();
        pmf_target.pmf = Pmf::Required;
        assert!(matches!(
            orch.deauth(&pmf_target, &cap(true), "wlan0mon", None, 5),
            Err(OrchestratorError::PmfProtected)
        ));
    }

    #[test]
    fn hashcat_and_aircrack_keys_parse() {
        assert_eq!(
            parse_hashcat_key("WPA*01*abc*def:MyPassphrase").as_deref(),
            Some("MyPassphrase")
        );
        assert_eq!(parse_hashcat_key("no key emitted"), None);
        assert_eq!(
            parse_aircrack_key("Aircrack-ng 1.7\n\n   KEY FOUND! [ hunter2 ]\n").as_deref(),
            Some("hunter2")
        );
        assert_eq!(parse_aircrack_key("KEY NOT FOUND"), None);
    }

    #[test]
    fn crack_prefers_hashcat_then_errors_without_a_cracker() {
        let hashcat = FakeRunner::new().with("hashcat", "WPA*01*x*y:topsecret");
        let orch = Orchestrator::with_runner(hashcat);
        assert_eq!(
            orch.crack("x.hc22000", "words.txt").unwrap().as_deref(),
            Some("topsecret")
        );

        let empty = Orchestrator::with_runner(FakeRunner::new());
        assert!(matches!(
            empty.crack("x.hc22000", "words.txt"),
            Err(OrchestratorError::NoCracker)
        ));
    }

    // Helper: a full toolchain minus one program.
    fn full_toolchain_without(absent: &str) -> FakeRunner {
        let mut r = FakeRunner::new();
        for (prog, banner) in [
            ("airmon-ng", "Usage: airmon-ng"),
            ("airodump-ng", "Airodump-ng 1.7"),
            ("aireplay-ng", "Aireplay-ng 1.7"),
            ("hcxdumptool", "hcxdumptool 6.2.7"),
            ("hcxpcapngtool", "hcxpcapngtool 6.2.7"),
            ("hashcat", "v6.2.6"),
            ("aircrack-ng", "Aircrack-ng 1.7"),
        ] {
            if prog != absent {
                r = r.with(prog, banner);
            }
        }
        r
    }
}
