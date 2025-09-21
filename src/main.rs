use anyhow::{Context, Result};
use clap::Parser;
use colored::*;
use indicatif::{ProgressBar, ProgressStyle};
use quick_xml::events::Event;
use quick_xml::Reader;
use serde::Serialize;
use std::net::ToSocketAddrs;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;
use tokio::time::timeout;

/// CLI arguments
#[derive(Parser, Debug)]
#[command(author, version, about = "Fast Rust port scanner using masscan + nmap (fallback to nmap) — colored + progress")]
struct Args {
    /// Target IP or URL (example: 8.8.8.8 or example.com)
    target: String,

    /// Port range (example: 1-65535) or comma separated (default: 1-1024)
    #[arg(short, long, default_value = "1-1024")]
    ports: String,

    /// Output JSON file (optional)
    #[arg(short, long)]
    out: Option<String>,

    /// Timeout seconds for external tools
    #[arg(short = 't', long, default_value_t = 60)]
    timeout: u64,

    /// masscan rate (if masscan used). Default 1000
    #[arg(long, default_value_t = 1000)]
    rate: u32,

    /// Verbose (print raw tool outputs)
    #[arg(short, long, action = clap::ArgAction::SetTrue)]
    verbose: bool,
}

#[derive(Debug, Serialize)]
struct PortInfo {
    port: u16,
    protocol: String,
    state: String,
    service: Option<String>,
    product: Option<String>,
    version: Option<String>,
}

#[derive(Debug, Serialize)]
struct ScanReport {
    target: String,
    resolved_ip: Option<String>,
    open_ports: Vec<PortInfo>,
    notes: Vec<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();

    print_header();

    // Resolve target to IP (if possible)
    let resolved_ip = resolve_target(&args.target).ok();

    let mut notes = Vec::new();

    // Which tools exist?
    let masscan_exists = which::which("masscan").is_ok();
    let nmap_exists = which::which("nmap").is_ok();

    if !nmap_exists {
        eprintln!(
            "{}",
            "❗ nmap not found. Please install nmap (pkg install nmap in Termux). Exiting."
                .red()
        );
        return Ok(());
    }

    let open_ports = if masscan_exists {
        notes.push(format!("masscan found: using masscan (rate={}) for fast discovery", args.rate));
        run_masscan_then_nmap(&args.target, &args.ports, args.timeout, args.rate, args.verbose, &mut notes).await?
    } else {
        notes.push("masscan not found: falling back to nmap-only fast scan".into());
        run_nmap_fast(&args.target, &args.ports, args.timeout, args.verbose, &mut notes).await?
    };

    let report = ScanReport {
        target: args.target.clone(),
        resolved_ip,
        open_ports,
        notes,
    };

    print_summary(&report);

    if let Some(path) = args.out {
        let json = serde_json::to_string_pretty(&report)?;
        tokio::fs::write(&path, json).await
            .with_context(|| format!("failed to write JSON to {}", path))?;
        println!("{}", format!("💾 JSON report written to {}", path).green());
    }

    Ok(())
}

fn print_header() {
    println!("{}", "==============================================".bright_blue());
    println!("{}", "⚡ ProScanner — masscan + nmap (Rust)".bold().bright_white());
    println!("{}", "==============================================".bright_blue());
}

/// Resolve hostname to IP (returns first A record)
fn resolve_target(target: &str) -> Result<String> {
    let addrs = (target, 0).to_socket_addrs()?;
    if let Some(sock) = addrs.into_iter().next() {
        return Ok(sock.ip().to_string());
    }
    Err(anyhow::anyhow!("could not resolve target"))
}

/// Run masscan -> nmap flow
async fn run_masscan_then_nmap(
    target: &str,
    ports: &str,
    timeout_secs: u64,
    rate: u32,
    verbose: bool,
    notes: &mut Vec<String>,
) -> Result<Vec<PortInfo>> {
    // Build masscan command
    let masscan_args = vec![
        target.to_string(),
        "-p".into(),
        ports.to_string(),
        "--rate".into(),
        rate.to_string(),
        "--wait".into(),
        "0".into(),
    ];

    println!("{}", "🔎 Running masscan (fast discovery)...".yellow());
    let pb = create_spinner("masscan running...");

    let mut cmd = Command::new("masscan");
    for a in &masscan_args {
        cmd.arg(a);
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let out = match timeout(Duration::from_secs(timeout_secs), cmd.output()).await {
        Ok(Ok(o)) => {
            pb.finish_with_message("masscan finished");
            o
        }
        Ok(Err(e)) => {
            pb.finish_and_clear();
            notes.push(format!("masscan failed to start: {}", e));
            return run_nmap_fast(target, ports, timeout_secs, verbose, notes).await;
        }
        Err(_) => {
            pb.finish_and_clear();
            notes.push("masscan timed out".into());
            return run_nmap_fast(target, ports, timeout_secs, verbose, notes).await;
        }
    };

    if verbose {
        if !out.stdout.is_empty() {
            println!("{}", "---- masscan stdout ----".dimmed());
            println!("{}", String::from_utf8_lossy(&out.stdout));
        }
        if !out.stderr.is_empty() {
            println!("{}", "---- masscan stderr ----".dimmed());
            println!("{}", String::from_utf8_lossy(&out.stderr));
        }
    }

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        notes.push(format!("masscan exited non-zero: {}", stderr.trim()));
        return run_nmap_fast(target, ports, timeout_secs, verbose, notes).await;
    }

    // Parse masscan output lines like: "open tcp 80 192.168.1.1 1520333802"
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut open_ports: Vec<u16> = Vec::new();
    for line in stdout.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 4 && parts[0] == "open" {
            // try to find the number token from the line
            for token in &parts[1..] {
                if let Ok(p) = token.parse::<u16>() {
                    open_ports.push(p);
                    break;
                }
            }
        }
    }

    open_ports.sort_unstable();
    open_ports.dedup();

    if open_ports.is_empty() {
        notes.push("masscan found no open ports (or output couldn't be parsed)".into());
        return run_nmap_fast(target, ports, timeout_secs, verbose, notes).await;
    }

    notes.push(format!("masscan discovered {} open ports", open_ports.len()));
    let port_list = open_ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",");
    notes.push(format!("running nmap -sV on discovered ports: {}", port_list));
    run_nmap_and_parse(target, &port_list, timeout_secs, verbose, notes).await
}

/// Run nmap fast over full/range and parse XML
async fn run_nmap_fast(
    target: &str,
    ports: &str,
    timeout_secs: u64,
    verbose: bool,
    notes: &mut Vec<String>,
) -> Result<Vec<PortInfo>> {
    println!("{}", "⚡ Running nmap fast scan...".yellow());
    let pb = create_spinner("nmap scanning...");

    let mut cmd = Command::new("nmap");
    cmd.arg("-Pn")
        .arg("-T4")
        .arg("-p")
        .arg(ports)
        .arg("-sV")
        .arg("-oX")
        .arg("-")
        .arg(target);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let out = match timeout(Duration::from_secs(timeout_secs), cmd.output()).await {
        Ok(Ok(o)) => {
            pb.finish_with_message("nmap finished");
            o
        }
        Ok(Err(e)) => {
            pb.finish_and_clear();
            notes.push(format!("nmap failed to start: {}", e));
            return Ok(vec![]);
        }
        Err(_) => {
            pb.finish_and_clear();
            notes.push("nmap timed out".into());
            return Ok(vec![]);
        }
    };

    if verbose {
        if !out.stdout.is_empty() {
            println!("{}", "---- nmap stdout ----".dimmed());
            println!("{}", String::from_utf8_lossy(&out.stdout));
        }
        if !out.stderr.is_empty() {
            println!("{}", "---- nmap stderr ----".dimmed());
            println!("{}", String::from_utf8_lossy(&out.stderr));
        }
    }

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        notes.push(format!("nmap exited non-zero: {}", stderr.trim()));
        return Ok(vec![]);
    }

    parse_nmap_xml(&out.stdout)
}

/// Run nmap -sV on specific ports and parse
async fn run_nmap_and_parse(
    target: &str,
    port_list: &str,
    timeout_secs: u64,
    verbose: bool,
    notes: &mut Vec<String>,
) -> Result<Vec<PortInfo>> {
    println!("{}", format!("🔎 nmap -sV on: {}", port_list).yellow());
    let pb = create_spinner("nmap (detailed) running...");

    let mut cmd = Command::new("nmap");
    cmd.arg("-Pn")
        .arg("-sV")
        .arg("-p")
        .arg(port_list)
        .arg("-oX")
        .arg("-")
        .arg(target);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let out = match timeout(Duration::from_secs(timeout_secs), cmd.output()).await {
        Ok(Ok(o)) => {
            pb.finish_with_message("nmap finished");
            o
        }
        Ok(Err(e)) => {
            pb.finish_and_clear();
            notes.push(format!("nmap failed to start: {}", e));
            return Ok(vec![]);
        }
        Err(_) => {
            pb.finish_and_clear();
            notes.push("nmap timed out".into());
            return Ok(vec![]);
        }
    };

    if verbose {
        if !out.stdout.is_empty() {
            println!("{}", "---- nmap stdout ----".dimmed());
            println!("{}", String::from_utf8_lossy(&out.stdout));
        }
        if !out.stderr.is_empty() {
            println!("{}", "---- nmap stderr ----".dimmed());
            println!("{}", String::from_utf8_lossy(&out.stderr));
        }
    }

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        notes.push(format!("nmap exited non-zero: {}", stderr.trim()));
        return Ok(vec![]);
    }

    parse_nmap_xml(&out.stdout)
}

/// Parse nmap XML bytes into Vec<PortInfo>
fn parse_nmap_xml(xml: &[u8]) -> Result<Vec<PortInfo>> {
    let mut reader = Reader::from_reader(xml);
    reader.trim_text(true);

    let mut buf = Vec::new();
    let mut ports = Vec::new();
    let mut current_port: Option<PortInfo> = None;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                match e.name().as_ref() {
                    b"port" => {
                        let mut portnum: Option<u16> = None;
                        let mut proto = "tcp".to_string();
                        for attr in e.attributes().with_checks(false) {
                            if let Ok(attr) = attr {
                                match attr.key.as_ref() {
                                    b"portid" => {
                                        if let Ok(s) = attr.unescape_value() {
                                            if let Ok(p) = s.parse::<u16>() {
                                                portnum = Some(p);
                                            }
                                        }
                                    }
                                    b"protocol" => {
                                        if let Ok(s) = attr.unescape_value() {
                                            proto = s.to_string();
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                        if let Some(pnum) = portnum {
                            current_port = Some(PortInfo {
                                port: pnum,
                                protocol: proto,
                                state: "unknown".into(),
                                service: None,
                                product: None,
                                version: None,
                            });
                        }
                    }
                    b"state" => {
                        if let Some(ref mut cp) = current_port {
                            for attr in e.attributes().with_checks(false) {
                                if let Ok(attr) = attr {
                                    if attr.key.as_ref() == b"state" {
                                        if let Ok(s) = attr.unescape_value() {
                                            cp.state = s.to_string();
                                        }
                                    }
                                }
                            }
                        }
                    }
                    b"service" => {
                        if let Some(ref mut cp) = current_port {
                            for attr in e.attributes().with_checks(false) {
                                if let Ok(attr) = attr {
                                    match attr.key.as_ref() {
                                        b"name" => if let Ok(s) = attr.unescape_value() { cp.service = Some(s.to_string()); }
                                        b"product" => if let Ok(s) = attr.unescape_value() { cp.product = Some(s.to_string()); }
                                        b"version" => if let Ok(s) = attr.unescape_value() { cp.version = Some(s.to_string()); }
                                        _ => {}
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::End(ref e)) => {
                if e.name().as_ref() == b"port" {
                    if let Some(cp) = current_port.take() {
                        ports.push(cp);
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(anyhow::anyhow!("XML parse error: {}", e)),
            _ => {}
        }
        buf.clear();
    }

    Ok(ports)
}

/// Print a compact colored summary to terminal
fn print_summary(report: &ScanReport) {
    println!("\n{}", "================= Scan Summary =================".bright_blue());
    println!("{} {}", "🎯 Target:".bright_white().bold(), report.target.green());
    if let Some(ip) = &report.resolved_ip {
        println!("{} {}", "🔗 Resolved IP:".bright_white().bold(), ip.green());
    }
    println!("\n{}", "📝 Notes:".bright_yellow());
    for n in &report.notes {
        println!("  - {}", n.dimmed());
    }
    println!("\n{} ({})", "📂 Open ports:".bright_yellow(), report.open_ports.len());
    for p in &report.open_ports {
        let svc = p.service.as_deref().unwrap_or("-");
        let prod = p.product.as_deref().unwrap_or("-");
        let ver = p.version.as_deref().unwrap_or("-");
        let line = format!("  • {}/{} — {} — {} {} {}", p.port, p.protocol, p.state, svc, prod, ver);
        if p.state.to_lowercase().contains("open") {
            println!("{}", line.green());
        } else {
            println!("{}", line.dimmed());
        }
    }
    println!("{}", "================================================".bright_blue());
}

fn create_spinner(msg: &str) -> ProgressBar {
    let pb = ProgressBar::new_spinner();
    pb.enable_steady_tick(Duration::from_millis(100));
    pb.set_style(
        ProgressStyle::with_template("{spinner} {msg}")
            .unwrap()
            .tick_chars("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"),
    );
    pb.set_message(msg.to_string());
    pb
}
