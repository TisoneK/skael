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

use std::fmt;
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
