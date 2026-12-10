use ipnetwork::{IpNetwork, Ipv4Network};
use pnet_datalink::{self, Channel, Config, MacAddr, NetworkInterface};
use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::io::ErrorKind;
use std::net::Ipv4Addr;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const ARP_FRAME_LEN: usize = 42;
const CHANNEL_BUFFER_SIZE: usize = 65_536;
const RX_POLL_TIMEOUT: Duration = Duration::from_millis(50);
const POST_SEND_WAIT: Duration = Duration::from_millis(400);
const ARP_PASSES: usize = 2;
const PASS_INTERVAL: Duration = Duration::from_millis(40);
const BURST_SIZE: usize = 64;
const BURST_PAUSE: Duration = Duration::from_millis(1);

#[derive(Debug, Default, PartialEq, Eq)]
struct CliArgs {
    help: bool,
    version: bool,
    list: bool,
    all: bool,
    json: bool,
    quiet: bool,
    interfaces: Vec<String>,
}

struct InterfaceInfo {
    name: String,
    ip: Ipv4Addr,
    mac: MacAddr,
    network: Ipv4Network,
    ignored: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct InterfaceScan {
    interface_name: String,
    source_ip: Ipv4Addr,
    source_mac: MacAddr,
    network: Ipv4Network,
    results: Vec<(Ipv4Addr, MacAddr)>,
}

fn push_interface_list(
    out: &mut Vec<String>,
    seen: &mut HashSet<String>,
    raw: &str,
) -> Result<(), String> {
    if raw.is_empty() {
        return Err("Interface name cannot be empty".to_string());
    }
    for part in raw.split(',') {
        if part.is_empty() {
            return Err(format!("Empty interface name in '{}'", raw));
        }
        if seen.insert(part.to_string()) {
            out.push(part.to_string());
        }
    }
    Ok(())
}

fn parse_args<I, S>(args: I) -> Result<CliArgs, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut parsed = CliArgs::default();
    let mut seen_interfaces = HashSet::new();
    let mut iter = args.into_iter().map(|s| s.as_ref().to_string());

    while let Some(arg) = iter.next() {
        if arg == "--" {
            if let Some(extra) = iter.next() {
                return Err(format!("Unexpected argument '{}'", extra));
            }
            break;
        }

        if let Some(long) = arg.strip_prefix("--") {
            if let Some(val) = long.strip_prefix("interface=") {
                push_interface_list(&mut parsed.interfaces, &mut seen_interfaces, val)?;
                continue;
            }
            match long {
                "help" => parsed.help = true,
                "version" => parsed.version = true,
                "list" => parsed.list = true,
                "all" => parsed.all = true,
                "json" => parsed.json = true,
                "quiet" => parsed.quiet = true,
                "interface" => {
                    let val = iter
                        .next()
                        .ok_or_else(|| "Option '--interface' requires a value".to_string())?;
                    push_interface_list(&mut parsed.interfaces, &mut seen_interfaces, &val)?;
                }
                _ => return Err(format!("Unknown option '--{}'", long)),
            }
            continue;
        }

        if arg.starts_with('-') && arg.len() > 1 {
            let chars: Vec<char> = arg[1..].chars().collect();
            let mut idx = 0;
            while idx < chars.len() {
                match chars[idx] {
                    'h' => parsed.help = true,
                    'V' => parsed.version = true,
                    'l' => parsed.list = true,
                    'a' => parsed.all = true,
                    'q' => parsed.quiet = true,
                    'I' => {
                        let rest: String = chars[idx + 1..].iter().collect();
                        let val = if !rest.is_empty() {
                            rest
                        } else {
                            iter.next()
                                .ok_or_else(|| "Option '-I' requires a value".to_string())?
                        };
                        push_interface_list(&mut parsed.interfaces, &mut seen_interfaces, &val)?;
                        break;
                    }
                    other => return Err(format!("Unknown option '-{}'", other)),
                }
                idx += 1;
            }
            continue;
        }

        return Err(format!("Unexpected argument '{}'", arg));
    }

    Ok(parsed)
}

fn print_help() {
    println!(
        "\
macmap {} - Fast local network ARP scanner

USAGE:
    macmap [OPTIONS]

OPTIONS:
    -h, --help                Show this help message and exit
    -V, --version             Show version information and exit
    -l, --list                List available network interfaces and exit (no root required)
    -I, --interface <IF>      Scan only the specified interface(s) (repeatable or comma-separated)
    -a, --all                 Include virtual/tunnel interfaces and disable duplicate skipping
        --json                Output results in JSON format
    -q, --quiet               Suppress progress and table headers

EXAMPLES:
    sudo macmap
    sudo macmap -I en0
    sudo macmap -I en0,en1 --json
    macmap -l",
        env!("CARGO_PKG_VERSION")
    );
}

fn is_root() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions and cannot cause undefined behavior.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn is_ignored_interface(interface: &NetworkInterface) -> bool {
    let name = interface.name.as_str();

    name.starts_with("docker")
        || name.starts_with("br-")
        || name.starts_with("veth")
        || name.starts_with("vmnet")
        || name.starts_with("bridge")
        || name.starts_with("tun")
        || name.starts_with("tap")
        || name.starts_with("utun")
}

fn primary_ipv4_network(interface: &NetworkInterface) -> Option<Ipv4Network> {
    interface.ips.iter().find_map(|ip| match ip {
        IpNetwork::V4(network) if network.prefix() < 32 => Some(*network),
        _ => None,
    })
}

fn format_cidr(net: Ipv4Network) -> String {
    format!("{}/{}", net.network(), net.prefix())
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn collect_list_interfaces(include_all: bool) -> Vec<InterfaceInfo> {
    pnet_datalink::interfaces()
        .into_iter()
        .filter_map(|iface| {
            if iface.is_loopback() {
                return None;
            }
            let mac = iface.mac?;
            let network = primary_ipv4_network(&iface)?;
            let ignored = is_ignored_interface(&iface);
            if !include_all && ignored {
                return None;
            }
            Some(InterfaceInfo {
                name: iface.name,
                ip: network.ip(),
                mac,
                network,
                ignored,
            })
        })
        .collect()
}

fn format_interfaces_json(interfaces: &[InterfaceInfo]) -> String {
    let mut out = String::from("[");
    for (idx, info) in interfaces.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "\n  {{\n    \"interface\": \"{}\",\n    \"ip\": \"{}\",\n    \"network\": \"{}\",\n    \"mac\": \"{}\",\n    \"ignored\": {}\n  }}",
            json_escape(&info.name),
            info.ip,
            format_cidr(info.network),
            info.mac,
            info.ignored
        );
    }
    if !interfaces.is_empty() {
        out.push('\n');
    }
    out.push(']');
    out
}

fn print_interface_list(args: &CliArgs) {
    let interfaces = collect_list_interfaces(args.all);

    if args.json {
        println!("{}", format_interfaces_json(&interfaces));
        return;
    }

    if args.quiet {
        for info in &interfaces {
            println!("{}", info.name);
        }
        return;
    }

    if interfaces.is_empty() {
        println!("No suitable network interfaces found.");
        return;
    }

    if args.all {
        println!(
            "{:<14} {:<17} {:<19} {:<19} {}",
            "Interface", "IP Address", "Network", "MAC Address", "Status"
        );
        println!(
            "{:-<14} {:-<17} {:-<19} {:-<19} {:-<8}",
            "", "", "", "", ""
        );
        for info in &interfaces {
            let status = if info.ignored { "ignored" } else { "default" };
            println!(
                "{:<14} {:<17} {:<19} {:<19} {}",
                info.name,
                info.ip,
                format_cidr(info.network),
                info.mac,
                status
            );
        }
    } else {
        println!(
            "{:<14} {:<17} {:<19} {}",
            "Interface", "IP Address", "Network", "MAC Address"
        );
        println!("{:-<14} {:-<17} {:-<19} {:-<19}", "", "", "", "");
        for info in &interfaces {
            println!(
                "{:<14} {:<17} {:<19} {}",
                info.name,
                info.ip,
                format_cidr(info.network),
                info.mac
            );
        }
    }
}

fn select_scan_interfaces(args: &CliArgs) -> Result<Vec<(NetworkInterface, Ipv4Network)>, String> {
    let all_interfaces = pnet_datalink::interfaces();

    if !args.interfaces.is_empty() {
        let mut selected = Vec::with_capacity(args.interfaces.len());
        for name in &args.interfaces {
            let iface = all_interfaces
                .into_iter_find_by_name(name)
                .ok_or_else(|| {
                    format!(
                        "Interface '{}' not found. Run 'macmap -l' to list available interfaces.",
                        name
                    )
                })?;

            if iface.mac.is_none() {
                return Err(format!("Interface '{}' has no MAC address.", name));
            }

            let network = primary_ipv4_network(&iface).ok_or_else(|| {
                format!(
                    "Interface '{}' has no scannable IPv4 network (prefix < 32).",
                    name
                )
            })?;

            selected.push((iface, network));
        }
        return Ok(selected);
    }

    Ok(all_interfaces
        .into_iter()
        .filter_map(|iface| {
            if iface.is_loopback() || iface.mac.is_none() {
                return None;
            }
            if !args.all && is_ignored_interface(&iface) {
                return None;
            }
            let network = primary_ipv4_network(&iface)?;
            Some((iface, network))
        })
        .collect())
}

trait FindInterfaceByName {
    fn into_iter_find_by_name(&self, name: &str) -> Option<NetworkInterface>;
}

impl FindInterfaceByName for Vec<NetworkInterface> {
    fn into_iter_find_by_name(&self, name: &str) -> Option<NetworkInterface> {
        self.iter().find(|iface| iface.name == name).cloned()
    }
}

fn build_arp_request_template(source_mac: MacAddr, source_ip: Ipv4Addr) -> [u8; ARP_FRAME_LEN] {
    let mut frame = [0u8; ARP_FRAME_LEN];
    let mac = source_mac.octets();
    let ip = source_ip.octets();

    // Ethernet header (14 bytes)
    frame[0..6].copy_from_slice(&[0xff; 6]);
    frame[6..12].copy_from_slice(&mac);
    frame[12..14].copy_from_slice(&[0x08, 0x06]); // EtherType: ARP

    // ARP payload (28 bytes)
    frame[14..16].copy_from_slice(&[0x00, 0x01]); // HTYPE: Ethernet
    frame[16..18].copy_from_slice(&[0x08, 0x00]); // PTYPE: IPv4
    frame[18] = 6; // HLEN
    frame[19] = 4; // PLEN
    frame[20..22].copy_from_slice(&[0x00, 0x01]); // OPER: Request
    frame[22..28].copy_from_slice(&mac); // SHA
    frame[28..32].copy_from_slice(&ip); // SPA
    // THA [32..38] and TPA [38..42] remain zeroed until target IP is set.

    frame
}

#[inline]
fn set_arp_target_ip(frame: &mut [u8; ARP_FRAME_LEN], target_ip: Ipv4Addr) {
    frame[38..42].copy_from_slice(&target_ip.octets());
}

fn parse_arp_reply(frame: &[u8]) -> Option<(Ipv4Addr, MacAddr)> {
    if frame.len() < ARP_FRAME_LEN {
        return None;
    }
    // EtherType == ARP (0x0806)
    if frame[12] != 0x08 || frame[13] != 0x06 {
        return None;
    }
    // HTYPE == 1, PTYPE == 0x0800, HLEN == 6, PLEN == 4, OPER == 2 (Reply)
    if frame[14..22] != [0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x02] {
        return None;
    }

    let sender_mac = MacAddr(
        frame[22], frame[23], frame[24], frame[25], frame[26], frame[27],
    );
    let sender_ip = Ipv4Addr::new(frame[28], frame[29], frame[30], frame[31]);
    Some((sender_ip, sender_mac))
}

fn host_range(network: Ipv4Network) -> (u32, u32) {
    let net = u32::from(network.network());
    let bcast = u32::from(network.broadcast());
    if network.prefix() <= 30 {
        (net + 1, bcast - 1)
    } else {
        (net, bcast)
    }
}

fn target_host_ips(network: Ipv4Network, source_ip: Ipv4Addr) -> impl Iterator<Item = Ipv4Addr> {
    let (start, end) = host_range(network);
    (start..=end)
        .map(Ipv4Addr::from)
        .filter(move |&ip| ip != source_ip)
}

fn is_in_host_range(network: Ipv4Network, ip: Ipv4Addr) -> bool {
    let (start, end) = host_range(network);
    let raw = u32::from(ip);
    raw >= start && raw <= end
}

fn expected_target_count(network: Ipv4Network, source_ip: Ipv4Addr) -> u64 {
    let (start, end) = host_range(network);
    if end < start {
        return 0;
    }
    let total = u64::from(end - start) + 1;
    let src = u32::from(source_ip);
    if src >= start && src <= end {
        total - 1
    } else {
        total
    }
}

fn scan_interface(
    interface: &NetworkInterface,
    ipv4_network: Ipv4Network,
    verbose: bool,
) -> Option<InterfaceScan> {
    let source_mac = interface.mac?;
    let source_ip = ipv4_network.ip();

    if verbose {
        println!("\nScanning on interface: {}", interface.name);
        println!("  - Interface IP: {}", source_ip);
        println!("  - Network: {}", format_cidr(ipv4_network));
        println!("Scanning hosts... Please wait.");
    }

    let expected_targets = expected_target_count(ipv4_network, source_ip);
    if expected_targets == 0 {
        return Some(InterfaceScan {
            interface_name: interface.name.clone(),
            source_ip,
            source_mac,
            network: ipv4_network,
            results: vec![(source_ip, source_mac)],
        });
    }

    let config = Config {
        write_buffer_size: CHANNEL_BUFFER_SIZE,
        read_buffer_size: CHANNEL_BUFFER_SIZE,
        read_timeout: Some(RX_POLL_TIMEOUT),
        ..Default::default()
    };

    let (mut tx, mut rx) = match pnet_datalink::channel(interface, config) {
        Ok(Channel::Ethernet(tx, rx)) => (tx, rx),
        Ok(_) => {
            eprintln!("Unsupported channel type for interface {}", interface.name);
            return None;
        }
        Err(e) => {
            eprintln!(
                "Failed to create datalink channel for {}: {}",
                interface.name, e
            );
            return None;
        }
    };

    let (done_tx, done_rx) = mpsc::channel::<Instant>();
    let mut frame = build_arp_request_template(source_mac, source_ip);

    let mut deduped_results: BTreeMap<Ipv4Addr, MacAddr> = thread::scope(|s| {
        let rx_handle = s.spawn(move || {
            let mut discovered = BTreeMap::new();
            let mut finished_at: Option<Instant> = None;

            loop {
                if finished_at.is_none() {
                    if let Ok(ts) = done_rx.try_recv() {
                        finished_at = Some(ts);
                    }
                }

                if (discovered.len() as u64) >= expected_targets {
                    break;
                }
                if let Some(ts) = finished_at {
                    if Instant::now() >= ts + POST_SEND_WAIT {
                        break;
                    }
                }

                match rx.next() {
                    Ok(packet) => {
                        if let Some((ip, mac)) = parse_arp_reply(packet) {
                            if ip != source_ip && is_in_host_range(ipv4_network, ip) {
                                discovered.insert(ip, mac);
                            }
                        }
                    }
                    Err(e) => match e.kind() {
                        ErrorKind::TimedOut | ErrorKind::WouldBlock | ErrorKind::Interrupted => {
                            continue;
                        }
                        _ => break,
                    },
                }
            }

            discovered
        });

        for pass in 0..ARP_PASSES {
            for (idx, target_ip) in target_host_ips(ipv4_network, source_ip).enumerate() {
                set_arp_target_ip(&mut frame, target_ip);
                if let Some(Err(_)) = tx.send_to(&frame, None) {
                    thread::sleep(Duration::from_millis(2));
                    let _ = tx.send_to(&frame, None);
                }

                if (idx + 1) % BURST_SIZE == 0 {
                    thread::sleep(BURST_PAUSE);
                }
            }

            if pass + 1 < ARP_PASSES {
                thread::sleep(PASS_INTERVAL);
            }
        }

        let _ = done_tx.send(Instant::now());
        rx_handle.join().unwrap_or_default()
    });

    deduped_results.insert(source_ip, source_mac);

    Some(InterfaceScan {
        interface_name: interface.name.clone(),
        source_ip,
        source_mac,
        network: ipv4_network,
        results: deduped_results.into_iter().collect(),
    })
}

fn find_hiding_interfaces(
    displayed_scans: &[InterfaceScan],
    candidate: &InterfaceScan,
) -> Vec<String> {
    let mut matching = Vec::new();
    let mut seen = HashSet::new();

    for displayed in displayed_scans {
        let displayed_sees_candidate = displayed
            .results
            .iter()
            .any(|(ip, mac)| *ip == candidate.source_ip && *mac == candidate.source_mac);
        let candidate_sees_displayed = candidate
            .results
            .iter()
            .any(|(ip, mac)| *ip == displayed.source_ip && *mac == displayed.source_mac);

        if (displayed_sees_candidate || candidate_sees_displayed)
            && seen.insert(displayed.interface_name.clone())
        {
            matching.push(displayed.interface_name.clone());
        }
    }

    matching
}

fn format_scans_json(scans: &[InterfaceScan]) -> String {
    let mut out = String::from("[");
    for (scan_idx, scan) in scans.iter().enumerate() {
        if scan_idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "\n  {{\n    \"interface\": \"{}\",\n    \"source_ip\": \"{}\",\n    \"source_mac\": \"{}\",\n    \"network\": \"{}\",\n    \"devices\": [",
            json_escape(&scan.interface_name),
            scan.source_ip,
            scan.source_mac,
            format_cidr(scan.network)
        );
        for (dev_idx, (ip, mac)) in scan.results.iter().enumerate() {
            if dev_idx > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "\n      {{\"ip\": \"{}\", \"mac\": \"{}\"}}",
                ip, mac
            );
        }
        if !scan.results.is_empty() {
            out.push_str("\n    ");
        }
        out.push_str("]\n  }");
    }
    if !scans.is_empty() {
        out.push('\n');
    }
    out.push(']');
    out
}

fn print_scan_results(scans: &[InterfaceScan], args: &CliArgs) {
    if args.json {
        println!("{}", format_scans_json(scans));
        return;
    }

    if args.quiet {
        for scan in scans {
            for (ip, mac) in &scan.results {
                println!("{} {}", ip, mac);
            }
        }
        return;
    }

    for scan in scans {
        if scan.results.is_empty() {
            println!(
                "\nNo devices found on network {} (interface {}).",
                format_cidr(scan.network),
                scan.interface_name
            );
            continue;
        }

        println!(
            "\nScan complete. Found {} devices on network {} (interface {}):",
            scan.results.len(),
            format_cidr(scan.network),
            scan.interface_name
        );
        println!("{:<17} {}", "IP Address", "MAC Address");
        println!("{:-<17} {:-<17}", "", "");
        for (ip, mac) in &scan.results {
            println!("{:<17} {}", ip, mac);
        }
    }
}

fn main() {
    let args = match parse_args(std::env::args().skip(1)) {
        Ok(args) => args,
        Err(msg) => {
            eprintln!("Error: {}\nTry 'macmap --help' for more information.", msg);
            std::process::exit(2);
        }
    };

    if args.help {
        print_help();
        return;
    }

    if args.version {
        println!("macmap {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    if args.list {
        print_interface_list(&args);
        return;
    }

    if !is_root() {
        eprintln!("This program must be run with root privileges. Try `sudo`.");
        std::process::exit(1);
    }

    let verbose = !args.quiet && !args.json;
    if verbose {
        println!("Searching for network interfaces...");
    }

    let selected_interfaces = match select_scan_interfaces(&args) {
        Ok(list) => list,
        Err(msg) => {
            eprintln!("Error: {}", msg);
            std::process::exit(1);
        }
    };

    if selected_interfaces.is_empty() {
        if args.json {
            println!("[]");
        } else if !args.quiet {
            eprintln!("No suitable network interface found.");
        }
        return;
    }

    if verbose {
        println!("Found {} suitable interface(s).", selected_interfaces.len());
    }

    let dedup_enabled = !args.all && args.interfaces.is_empty();
    let mut displayed_scans: Vec<InterfaceScan> = Vec::new();

    for (interface, ipv4_network) in &selected_interfaces {
        if dedup_enabled {
            if let Some(source_mac) = interface.mac {
                let source_ip = ipv4_network.ip();
                if let Some(existing) = displayed_scans.iter().find(|displayed| {
                    displayed
                        .results
                        .iter()
                        .any(|(ip, mac)| *ip == source_ip && *mac == source_mac)
                }) {
                    if verbose {
                        println!(
                            "\nSkipping interface {} because it is already visible from {}.",
                            interface.name, existing.interface_name
                        );
                    }
                    continue;
                }
            }
        }

        let Some(scan) = scan_interface(interface, *ipv4_network, verbose) else {
            continue;
        };

        if dedup_enabled {
            let matching_interfaces = find_hiding_interfaces(&displayed_scans, &scan);
            if !matching_interfaces.is_empty() {
                if verbose {
                    println!(
                        "\nSkipping interface {} because it overlaps with local interface(s): {}.",
                        scan.interface_name,
                        matching_interfaces.join(", ")
                    );
                }
                continue;
            }
        }

        displayed_scans.push(scan);
    }

    print_scan_results(&displayed_scans, &args);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_args_flags_and_combinations() {
        let args = parse_args(["-laq", "--json"]).unwrap();
        assert!(args.list);
        assert!(args.all);
        assert!(args.quiet);
        assert!(args.json);
        assert!(!args.help);
        assert!(!args.version);
        assert!(args.interfaces.is_empty());

        let args = parse_args(["-h"]).unwrap();
        assert!(args.help);

        let args = parse_args(["--version"]).unwrap();
        assert!(args.version);
    }

    #[test]
    fn test_parse_args_interfaces() {
        let args = parse_args(["-I", "en0", "-Ien1", "--interface=en2,en0", "--interface", "en3"])
            .unwrap();
        assert_eq!(args.interfaces, vec!["en0", "en1", "en2", "en3"]);

        let args = parse_args(["-qIen0,en1"]).unwrap();
        assert!(args.quiet);
        assert_eq!(args.interfaces, vec!["en0", "en1"]);
    }

    #[test]
    fn test_parse_args_errors() {
        assert!(parse_args(["-I"]).is_err());
        assert!(parse_args(["--interface"]).is_err());
        assert!(parse_args(["-I", ""]).is_err());
        assert!(parse_args(["-I", "en0,"]).is_err());
        assert!(parse_args(["--unknown"]).is_err());
        assert!(parse_args(["-x"]).is_err());
        assert!(parse_args(["en0"]).is_err());
        assert!(parse_args(["--", "en0"]).is_err());
    }

    #[test]
    fn test_build_and_set_arp_request_template() {
        let src_mac = MacAddr(0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff);
        let src_ip = Ipv4Addr::new(192, 168, 1, 10);
        let target_ip = Ipv4Addr::new(192, 168, 1, 1);

        let mut frame = build_arp_request_template(src_mac, src_ip);
        set_arp_target_ip(&mut frame, target_ip);

        assert_eq!(&frame[0..6], &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!(&frame[6..12], &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        assert_eq!(&frame[12..14], &[0x08, 0x06]);
        assert_eq!(&frame[14..22], &[0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x01]);
        assert_eq!(&frame[22..28], &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        assert_eq!(&frame[28..32], &[192, 168, 1, 10]);
        assert_eq!(&frame[32..38], &[0, 0, 0, 0, 0, 0]);
        assert_eq!(&frame[38..42], &[192, 168, 1, 1]);
    }

    #[test]
    fn test_parse_arp_reply() {
        let mut reply = [0u8; 42];
        reply[12..14].copy_from_slice(&[0x08, 0x06]);
        reply[14..22].copy_from_slice(&[0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x02]);
        reply[22..28].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        reply[28..32].copy_from_slice(&[192, 168, 1, 42]);

        assert_eq!(
            parse_arp_reply(&reply),
            Some((
                Ipv4Addr::new(192, 168, 1, 42),
                MacAddr(0x11, 0x22, 0x33, 0x44, 0x55, 0x66)
            ))
        );

        // ARP Request should be rejected
        let mut req = reply;
        req[21] = 0x01;
        assert_eq!(parse_arp_reply(&req), None);

        // Non-ARP EtherType should be rejected
        let mut non_arp = reply;
        non_arp[13] = 0x00;
        assert_eq!(parse_arp_reply(&non_arp), None);

        // Short buffer should be rejected
        assert_eq!(parse_arp_reply(&reply[..41]), None);
    }

    #[test]
    fn test_target_host_ips() {
        let net24: Ipv4Network = "192.168.1.10/24".parse().unwrap();
        let ips24: Vec<Ipv4Addr> = target_host_ips(net24, net24.ip()).collect();
        assert_eq!(ips24.len(), 253);
        assert_eq!(ips24.first().copied(), Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(ips24.last().copied(), Some(Ipv4Addr::new(192, 168, 1, 254)));
        assert!(!ips24.contains(&Ipv4Addr::new(192, 168, 1, 0)));
        assert!(!ips24.contains(&Ipv4Addr::new(192, 168, 1, 10)));
        assert!(!ips24.contains(&Ipv4Addr::new(192, 168, 1, 255)));

        let net30: Ipv4Network = "10.0.0.1/30".parse().unwrap();
        let ips30: Vec<Ipv4Addr> = target_host_ips(net30, net30.ip()).collect();
        assert_eq!(ips30, vec![Ipv4Addr::new(10, 0, 0, 2)]);

        let net31: Ipv4Network = "10.0.0.0/31".parse().unwrap();
        let ips31: Vec<Ipv4Addr> = target_host_ips(net31, net31.ip()).collect();
        assert_eq!(ips31, vec![Ipv4Addr::new(10, 0, 0, 1)]);
    }

    #[test]
    fn test_find_hiding_interfaces() {
        let mac_a = MacAddr(0x00, 0x11, 0x22, 0x33, 0x44, 0x01);
        let mac_b = MacAddr(0x00, 0x11, 0x22, 0x33, 0x44, 0x02);
        let mac_c = MacAddr(0x00, 0x11, 0x22, 0x33, 0x44, 0x03);

        let scan_a = InterfaceScan {
            interface_name: "en0".to_string(),
            source_ip: Ipv4Addr::new(192, 168, 1, 10),
            source_mac: mac_a,
            network: "192.168.1.10/24".parse().unwrap(),
            results: vec![(Ipv4Addr::new(192, 168, 1, 10), mac_a)],
        };
        let scan_b = InterfaceScan {
            interface_name: "en1".to_string(),
            source_ip: Ipv4Addr::new(10, 0, 0, 10),
            source_mac: mac_b,
            network: "10.0.0.10/24".parse().unwrap(),
            results: vec![(Ipv4Addr::new(10, 0, 0, 10), mac_b)],
        };

        // Candidate sees en0 (via scan_a's IP/MAC), does not overlap en1
        let candidate = InterfaceScan {
            interface_name: "en2".to_string(),
            source_ip: Ipv4Addr::new(192, 168, 1, 11),
            source_mac: mac_c,
            network: "192.168.1.11/24".parse().unwrap(),
            results: vec![
                (Ipv4Addr::new(192, 168, 1, 10), mac_a),
                (Ipv4Addr::new(192, 168, 1, 11), mac_c),
            ],
        };

        let displayed = vec![scan_a, scan_b];
        assert_eq!(find_hiding_interfaces(&displayed, &candidate), vec!["en0"]);
    }

    #[test]
    fn test_json_escape_and_formatting() {
        assert_eq!(json_escape("a\"b\\c\n\x01"), "a\\\"b\\\\c\\n\\u0001");

        let scan = InterfaceScan {
            interface_name: "en0".to_string(),
            source_ip: Ipv4Addr::new(192, 168, 1, 10),
            source_mac: MacAddr(0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff),
            network: "192.168.1.10/24".parse().unwrap(),
            results: vec![(
                Ipv4Addr::new(192, 168, 1, 1),
                MacAddr(0x11, 0x22, 0x33, 0x44, 0x55, 0x66),
            )],
        };
        let json = format_scans_json(&[scan]);
        assert!(json.contains("\"interface\": \"en0\""));
        assert!(json.contains("\"network\": \"192.168.1.0/24\""));
        assert!(json.contains("{\"ip\": \"192.168.1.1\", \"mac\": \"11:22:33:44:55:66\"}"));
    }
}
