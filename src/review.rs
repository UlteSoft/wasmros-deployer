//! Deployment-specific assessments and the operator's final confirmation.
use wros_deployer::manifest::{hidden_key, Deployment, Permission, Result, HIDE_ABI, HIDE_SELF_REPORT, SELF_REPORT};
use wros_deployer::guest_imports::ImportAssessment;
use wros_deployer::policy_audit::{dds_link_risk, payload_risk, permission_risk, right_display, Risk};
use wros_deployer::verdict::Signature;
use std::collections::BTreeMap;
use std::io::{self, BufRead, IsTerminal, Write};
use std::os::unix::fs::MetadataExt;

fn grade(value: &str) -> Option<u8> {
    match value.as_bytes() {
        [n @ b'0'..=b'9'] => Some(n - b'0'),
        b"10" => Some(10),
        _ => None,
    }
}

pub fn acceptance_threshold(value: &str) -> Result<u8> {
    if value == "default" {
        return Ok(3);
    }
    grade(value).ok_or_else(|| "invalid --risk-accept-threshold value; use default or 0 through 10".into())
}

/// Operator output filter. No display mode modifies permission decisions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RiskReport {
    None,
    AtLeast(u8),
}

impl Default for RiskReport {
    fn default() -> Self { Self::AtLeast(5) }
}

impl RiskReport {
    pub fn parse(value: &str) -> Result<Self> {
        if value == "none" { return Ok(Self::None); }
        grade(value.strip_prefix(">=").unwrap_or(value)).map(Self::AtLeast)
            .ok_or_else(|| "invalid --risk-report value; use none or a threshold from 0 through 10, optionally prefixed with >=".into())
    }

    fn show(self, label: &str, items: impl IntoIterator<Item = (String, Risk)>) {
        let Self::AtLeast(minimum) = self else { return };
        let mut unknown = Vec::new();
        let mut shown = false;
        println!("Risk report {label} (threshold >={minimum}/10)");
        for (subject, risk) in items {
            match risk {
                Risk::Scored(score, _) if score >= minimum => {
                    println!("  {subject}: {risk}");
                    shown = true;
                }
                Risk::Unassessed(reason) => unknown.push((subject, reason)),
                _ => {}
            }
        }
        if !shown {
            println!("  no scored items at this threshold");
        }
        if !unknown.is_empty() {
            println!("  UNASSESSED");
            for (subject, reason) in unknown {
                println!("    {subject}: {reason}");
            }
        }
    }
}

fn read_answer(input: &mut impl BufRead) -> Result<Option<String>> {
    // Control input is bounded even if a terminal sends an oversized line.
    let mut line = Vec::new();
    loop {
        let available = input.fill_buf().map_err(|e| e.to_string())?;
        if available.is_empty() { return Ok(None); }
        let end = available.iter().position(|b| *b == b'\n');
        let bytes = end.map_or(available.len(), |i| i + 1);
        if line.len() + bytes > 1024 {
            return Err("operator review cancelled because an answer exceeded 1024 bytes".into());
        }
        line.extend_from_slice(&available[..bytes]);
        input.consume(bytes);
        if end.is_some() {
            return String::from_utf8(line).map(Some).map_err(|_| "operator review requires UTF-8 input".into());
        }
    }
}

pub fn require_terminal() -> Result<()> {
    let error = "interactive review requires stdin, stdout and stderr on the same terminal; recommendations cannot authorize deployment";
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() || !io::stderr().is_terminal() {
        return Err(error.into());
    }
    let devices = [0, 1, 2].map(|fd| {
        std::fs::metadata(format!("/proc/self/fd/{fd}")).map(|meta| (meta.dev(), meta.ino(), meta.rdev()))
    });
    match devices {
        [Ok(input), Ok(output), Ok(prompts)] if input == output && output == prompts => Ok(()),
        _ => Err(error.into()),
    }
}

pub fn show_rights(phase: &str, vm: &str, rights: &BTreeMap<String, bool>, report: RiskReport) {
    println!("Review {phase} for VM {vm:?}");
    if rights.is_empty() {
        println!("  no explicit interface or resource decisions");
    }
    if !rights.contains_key(SELF_REPORT) && !rights.contains_key(HIDE_SELF_REPORT) {
        println!("  default read-only self observation via {SELF_REPORT:?}");
    }
    let default_abi = !rights.contains_key("abi") && !rights.contains_key(HIDE_ABI);
    if default_abi {
        println!("  default read-only ABI version via \"abi\"");
    }
    for (name, enabled) in rights {
        let (name, access) = right_display(name, *enabled);
        println!("  {access} {name:?}");
    }
    report.show(&format!("VM {vm:?} {phase}"), rights.iter().map(|(key, enabled)| {
        let (name, access) = right_display(key, *enabled);
        (format!("{access} {name:?} (risk if allowed)"), permission_risk(key))
    }).chain(default_abi.then(|| ("default read-only ABI version via \"abi\"".into(), permission_risk("abi")))));
    let wasip1 = rights.iter().filter(|(_, enabled)| **enabled).filter_map(|(key, _)| Permission::from_key(key));
    let (mut time, mut res, mut time_grant, mut res_grant) = (false, false, false, false);
    for key in wasip1 {
        match key {
            Permission::ClockInterface(name) if name.starts_with("clock_time_get") => time = true,
            Permission::ClockInterface(_) => res = true,
            Permission::ClockGrant(name) if name.ends_with("-clock") => time_grant = true,
            Permission::ClockGrant(_) => res_grant = true,
            _ => {}
        }
    }
    if time != time_grant || res != res_grant {
        println!("  WARNING incomplete WASIp1 clock access: each time or resolution operation needs both its interface and a matching source grant");
    }
}

fn edit(rights: &mut BTreeMap<String, bool>, name: &str, action: &str) -> Result<()> {
    let hidden = hidden_key(name);
    let replacing_hidden = hidden.is_some_and(|key| rights.contains_key(key));
    if action != "remove" && rights.len() >= wros_deployer::manifest::MAX_PERMISSIONS
        && !rights.contains_key(name) && !replacing_hidden {
        return Err("permission count exceeds budget; remove a decision before adding another".into());
    }
    if let Some(key) = hidden {
        rights.remove(key);
        rights.remove(name);
    }
    match action {
        "allow" | "deny" => { rights.insert(name.into(), action == "allow"); }
        "hide" => { rights.insert(hidden.ok_or("unsupported hidden interface")?.into(), true); }
        "remove" => { rights.remove(name); }
        _ => unreachable!("validated edit"),
    }
    Ok(())
}

pub fn approve(vm: &str, mut rights: BTreeMap<String, bool>, report: RiskReport, threshold: Option<u8>,
    mut assess: impl FnMut(&BTreeMap<String, bool>) -> Result<wros_deployer::import_permissions::Assessment>,
) -> Result<BTreeMap<String, bool>> {
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let mut manual = threshold.is_none();
    for (key, enabled) in rights.clone() {
        let (name, recommendation) = right_display(&key, enabled);
        let risk = permission_risk(&key);
        if matches!((threshold, risk), (Some(maximum), Risk::Scored(score, _)) if score <= maximum) {
            println!("  Adopted {recommendation} {name:?} under the configured acceptance threshold");
            continue;
        }
        manual = true;
        let choices = if hidden_key(name).is_some() { "allow, deny or hide" } else { "allow or deny" };
        loop {
            eprint!(
                "VM {vm:?} {name:?} [recommended {recommendation}] review detail {}. {choices}? ",
                risk
            );
            io::stderr().flush().map_err(|e| e.to_string())?;
            let answer = read_answer(&mut input)?.ok_or("review cancelled")?;
            match answer.trim() {
                action if matches!(action, "allow" | "deny") || (action == "hide" && hidden_key(name).is_some()) => {
                    edit(&mut rights, name, action)?;
                    break;
                }
                "cancel" => return Err("operator cancelled review".into()),
                _ => {}
            }
        }
    }
    if !manual && assess(&rights)?.blocked.is_empty() {
        wros_deployer::manifest::reviewed_grants(&rights)?;
        return Ok(rights);
    }
    loop {
        eprint!("VM {vm:?} edits [allow NAME | deny NAME | hide abi | hide permission.report | remove NAME | show | confirm | cancel]: ");
        io::stderr().flush().map_err(|e| e.to_string())?;
        let line = read_answer(&mut input)?.ok_or("review cancelled")?;
        match line.split_whitespace().collect::<Vec<_>>().as_slice() {
            ["cancel"] => return Err("operator cancelled review".into()),
            ["show"] => {
                show_rights("pending", vm, &rights, report);
                assess(&rights)?.show(vm, "pending edits");
            }
            ["confirm"] => {
                let pending = assess(&rights)?;
                if !pending.blocked.is_empty() { pending.show(vm, "pending edits"); continue; }
                match wros_deployer::manifest::reviewed_grants(&rights) {
                    Ok(_) => return Ok(rights),
                    Err(error) => eprintln!("{error}"),
                }
            }
            [_, name] if wros_deployer::manifest::native_preload_request(name) =>
                eprintln!("{}", wros_deployer::manifest::NATIVE_PRELOAD_REFUSED),
            [action, name] if !name.starts_with("hide/") && Permission::from_key(name).is_some()
                && (matches!(*action, "allow" | "deny" | "remove") || (*action == "hide" && hidden_key(name).is_some())) => {
                if let Err(error) = edit(&mut rights, name, action) {
                    eprintln!("{error}");
                } else if matches!(*action, "allow" | "deny") {
                    println!("  input {name:?}; review detail {}", permission_risk(name));
                }
            }
            _ => eprintln!("enter a registered interface, a clock read permission or a local/, metadata/, report/ or driver/ decision, or confirm"),
        }
    }
}

pub fn approve_payload(driver: &str, vm: &str, request: u32, response: u32, threshold: Option<u8>) -> Result<()> {
    let risk = payload_risk(request, response);
    if request <= 32 && response <= 32 || threshold.is_some_and(|maximum| risk <= maximum) {
        return Ok(());
    }
    eprint!("Approve driver {driver:?} for VM {vm:?} with {request} request bytes and {response} response bytes (risk {risk}/10) [confirm or cancel]? ");
    io::stderr().flush().map_err(|e| e.to_string())?;
    match read_answer(&mut io::stdin().lock())?.as_deref().map(str::trim) {
        Some("confirm") => Ok(()),
        _ => Err("operator did not approve the larger driver message budgets".into()),
    }
}

pub fn show_deployment(plan: &Deployment, report: RiskReport) {
    println!("Deployment assessment: VM filesystem mounts, host folder access and guest sockets are unsupported by this manifest schema.");
    println!("The deployer provisions each approved VM/driver attachment for the endpoint and operation displayed in this assessment.");
    println!("Deployment assessment: legacy ROS is limited to the two independently reviewed ABI-version queries; production VMs omit legacy modules by default.");
    println!("Deployment assessment: in-process native preload is unavailable through this deployer; report/preloaddl controls read-only build-status visibility.");
    println!("Deployment assessment: external DDS connectivity is permitted strictly through passive <dds-link> declarations; self-controlled ROS1/ROS2 stacks are refused.");
    let mut items = Vec::new();
    if plan.dds_links.is_empty() {
        items.push((
            "cross-VM DDS topic conflicts and independent motion interlocks".into(),
            Risk::Unassessed("this deployment format does not configure their endpoints"),
        ));
    } else {
        for (i, link) in plan.dds_links.iter().enumerate() {
            items.push((
                format!(
                    "DDS link {:?} for VM {:?} ({}, domain {}, peer {}, security {})",
                    link.id,
                    link.vm,
                    link.transport.as_str(),
                    link.domain_id,
                    link.peer,
                    link.security.label()
                ),
                dds_link_risk(link),
            ));
            for peer_link in &plan.dds_links[..i] {
                if peer_link.domain_id == link.domain_id && peer_link.vm != link.vm {
                    items.push((
                        format!(
                            "cross-VM DDS domain {} shared by VM {:?} ({:?}) and VM {:?} ({:?})",
                            link.domain_id, link.vm, link.id, peer_link.vm, peer_link.id
                        ),
                        Risk::Scored(8, "multiple VMs share an external DDS domain; verify topic ownership and motion interlocks"),
                    ));
                }
            }
        }
    }
    for (i, a) in plan.processes.iter().enumerate() {
        items.push((format!("VM {:?} engine {:?}, AOT tuning {:?}", a.id, a.engine, a.aot_policy),
            Risk::Scored(2, "engine and compiler tuning can affect startup time and compute budgets")));
        items.push((format!("VM {:?} placement and resource budgets", a.id),
            Risk::Scored(4, "CPU, memory and task caps can delay or stop the workload; platform timing needs verification")));
        items.push((format!("VM {:?} automatic cold start at boot {}", a.id, a.boot_start),
            Risk::Scored(if a.boot_start {6} else {0}, "cold start grants no retained actuator authority")));
        items.push((format!("VM {:?} authorized crash restart {}", a.id, a.crash_restart),
            Risk::Scored(if a.crash_restart {5} else {0}, "configured cold restart can repeat initialization after a fault")));
        let routes = plan.drivers.iter().filter_map(|d| d.attachment.as_ref()).filter(|d| d.serves(&a.id)).collect::<Vec<_>>();
        if !routes.is_empty() {
            let reserved: u64 = routes.iter().map(|d| d.buffer_bytes().0).sum();
            println!("INFO VM {:?} driver registry: {} routes, {} reserved bytes, {} byte ceiling.", a.id, routes.len(), reserved, a.driver_budget_bytes);
        }
        for b in &plan.processes[..i] {
            if let (Some(a_set), Some(b_set)) = (&a.cpus, &b.cpus) {
                if a_set.overlaps(b_set) {
                    items.push((format!("VM {:?} and {:?} use overlapping CPUs", a.id, b.id),
                        Risk::Scored(5, "CPU contention can delay either workload")));
                }
            }
            if let (Some(a_set), Some(b_set)) = (&a.memory_nodes, &b.memory_nodes) {
                if a_set.overlaps(b_set) {
                    items.push((format!("VM {:?} and {:?} use overlapping NUMA nodes", a.id, b.id),
                        Risk::Scored(4, "memory traffic can contend even when process memory is isolated")));
                }
            }
        }
    }
    for (i, driver) in plan.drivers.iter().enumerate() {
        let Some(attachment) = &driver.attachment else { continue };
        items.push((format!("Driver {:?} for VM {:?}, read-only sandbox {:?}", driver.id, attachment.vm, attachment.sandbox),
            Risk::Scored(7, "can execute a native process after admission with a separate identity, isolated network and no physical device access")));
        println!("INFO Driver {:?} for VM {:?}, operation {}, request {} bytes, response {} bytes, request deadline {} ms. Alias {:?}, dedicated UID/GID {:?}.",
            driver.id, attachment.vm, attachment.aimdk.map_or("buffer.read",|r|r.key), attachment.request_bytes, attachment.response_bytes, attachment.request_millis, attachment.alias, attachment.identity);
        items.push((format!("Driver {:?} request {} bytes, response {} bytes", driver.id, attachment.request_bytes, attachment.response_bytes),
            Risk::Scored(payload_risk(attachment.request_bytes, attachment.response_bytes),
                "a larger authenticated frame can disclose more telemetry and reserve more memory at each endpoint")));
        for other in &plan.drivers[..i] {
            if let Some(peer) = &other.attachment {
                if attachment.sandbox.starts_with(&peer.sandbox) || peer.sandbox.starts_with(&attachment.sandbox) {
                    items.push((format!("driver sandboxes {:?} and {:?} overlap", driver.id, other.id),
                        Risk::Scored(5, "providers may read common files from the operator's read-only driver root")));
                }
            }
        }
    }
    report.show("deployment configuration", items);
}

pub fn show_signature_exception(kind: Signature, id: &str, report: RiskReport) {
    let risk = match kind {
        Signature::Unsigned => Risk::Scored(9, "missing signature; the requested exception is bound to this artifact digest"),
        Signature::Invalid => Risk::Scored(10, "invalid signature; the requested exception is bound to this artifact digest"),
        Signature::Verified => return,
    };
    report.show("requested signature exception", [(format!("artifact {id:?}"), risk)]);
}

pub fn show_imports(vm: &str, result: &ImportAssessment, requires: &std::collections::BTreeSet<String>, report: RiskReport) {
    let mut unknown = Vec::new();
    match result {
        ImportAssessment::Complete { imports } => {
            println!("  VM {vm:?} has {} declared Wasm imports.", imports.len());
            for (namespace, name) in imports {
                let status = match namespace.as_str() {
                    alias if requires.contains(alias) => "declared Wasm library; the closure checks its submitted function type and export",
                    "uwvm_ros_v2" => "ROSv2 host namespace; individual interface and resource decisions apply",
                    "uwvm_ros1_v1" | "uwvm_ros2_v1" if name == "abi_version" =>
                        "deprecated legacy ABI-version query; both an exact permission and a legacy-enabled VM build are required",
                    "wasi_snapshot_preview1" => "WASIp1 host namespace; only reviewed clock declarations are supported",
                    "wasi_unstable" => "no provider for this namespace in the managed profile",
                    "wasi" if name == "thread-spawn" =>
                        "WASI Threads host namespace; this manifest cannot grant thread-spawn",
                    _ => {
                        let reason = "the managed launch needs a matching provider declaration";
                        unknown.push((format!("import {namespace:?} {name:?}"), Risk::Unassessed(reason)));
                        reason
                    }
                };
                println!("    imports {namespace:?} {name:?} — {status}");
            }
        }
        ImportAssessment::Unassessed { reason } => {
            println!("  VM {vm:?} Wasm imports unavailable: {reason}");
            unknown.push(("declared imports".into(), Risk::Unassessed(reason)));
        }
    }
    if !unknown.is_empty() {
        report.show(&format!("VM {vm:?} imports"), unknown);
    }
    if !requires.is_empty() {
        println!("  Declared Wasm libraries are resolved against this VM’s explicit dependency graph and checked against their submitted images.");
    }
}

pub fn confirm_deployment(action: &str, id: &str, digest: &str) -> Result<()> {
    let verb = if action == "authorize" { "authorize" } else { "deploy" };
    let answer = format!("{verb} {id}");
    eprint!("Confirm {id:?}, manifest SHA256 {digest}. Type {answer:?} to proceed: ");
    io::stderr().flush().map_err(|e| e.to_string())?;
    let stdin = io::stdin();
    if read_answer(&mut stdin.lock())?.as_deref().map(str::trim) != Some(answer.as_str()) {
        return Err("deployment was not confirmed".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_read_only_clock_from_control_and_unassessed() {
        for name in ["wasip1.clock_time_get", "wasip1.clock.monotonic-clock", "local/clock.ros/time/clock.read"] {
            assert!(matches!(permission_risk(name), Risk::Scored(0, _)), "{name}");
        }
        assert!(matches!(permission_risk("control.submit"), Risk::Scored(9, _)));
        for name in include_str!("../protocol/ros-interfaces.txt").lines().filter(|op| wros_deployer::manifest::known_interface(op)) {
            assert!(matches!(permission_risk(name), Risk::Scored(0..=10, _)), "{name}");
        }
        assert!(matches!(permission_risk("wasip1.sock_open"), Risk::Unassessed(_)));
    }

    #[test]
    fn terminal_input_requires_a_complete_bounded_line() {
        assert_eq!(read_answer(&mut b"confirm\n".as_slice()).unwrap().as_deref(), Some("confirm\n"));
        assert!(read_answer(&mut b"confirm".as_slice()).unwrap().is_none());
        assert!(read_answer(&mut vec![b'a'; 1025].as_slice()).is_err());
    }
}
