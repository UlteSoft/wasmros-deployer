//! Shared 100% permission risk scoring and security-warning audit engine.
//!
//! Both interactive `plan`/`review` and non-interactive one-click `deploy`
//! consume this single implementation so risk classification and security
//! warnings never drift.

use crate::dds_link::{DdsLink, DdsSecurityMode};
use crate::manifest::{Deployment, Permission, HIDE_ABI, HIDE_SELF_REPORT, SELF_REPORT};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Risk {
    Scored(u8, &'static str),
    Unassessed(&'static str),
}

impl Risk {
    pub fn score(self) -> Option<u8> {
        match self {
            Self::Scored(s, _) => Some(s),
            Self::Unassessed(_) => None,
        }
    }
}

impl fmt::Display for Risk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Scored(score, reason) => {
                let class = match score {
                    0 => "informational",
                    1..=3 => "low",
                    4..=6 => "moderate",
                    _ => "high",
                };
                write!(f, "{score}/10 ({class}) — {reason}")
            }
            Self::Unassessed(reason) => write!(f, "UNASSESSED — {reason}"),
        }
    }
}

pub fn payload_risk(request: u32, response: u32) -> u8 {
    if request > 32 || response > 32 {
        6
    } else {
        3
    }
}

pub fn dds_link_risk(link: &DdsLink) -> Risk {
    match &link.security {
        DdsSecurityMode::PlaintextLoopback => Risk::Scored(
            7,
            "plaintext UDPv4 loopback DDS link; inspect peers carefully",
        ),
        DdsSecurityMode::DdsSecurity { .. } if link.max_datagram_bytes > 4096 => Risk::Scored(
            6,
            "DDS Security link with large datagram ceiling (>4096 bytes)",
        ),
        DdsSecurityMode::DdsSecurity { .. } => Risk::Scored(
            5,
            "digest-pinned DDS Security link to an external DDS domain",
        ),
    }
}

pub fn operation_risk(name: &str) -> Risk {
    let (score, reason) = match name {
        "abi" => (0, "reports the ROSv2 ABI version"),
        "clock.read" => (0, "reads a clock through a separately authorized handle"),
        "permission.report" | "type.describe" | "communication.profile.describe" => (1, "exposes permission or type metadata"),
        "clock.create"
        | "timer.create"
        | "timer.reset"
        | "timer.cancel"
        | "timer.take"
        | "guard.create"
        | "guard.take"
        | "guard.trigger"
        | "wait.create"
        | "wait.add"
        | "wait.remove"
        | "wait.poll"
        | "wait.acknowledge" => (3, "manages or consumes process-local scheduling resources"),
        "clock.update" => (
            5,
            "changes a local ROS clock and can affect time-dependent behavior",
        ),
        "resource.observe" | "resource.close" | "capability.close" | "capability.revoke" => {
            (3, "observes or closes a separately authorized local resource")
        }
        "capability.open" => (
            3,
            "opens only an alias independently authorized for this VM",
        ),
        "driver.connect" | "driver.disconnect" | "driver.result" | "driver.submit" => (
            6,
            "uses an isolated native provider through its separately reviewed endpoint grant",
        ),
        "control.open" | "control.stop" | "control.submit" | "device.open" | "device.stop"
        | "device.submit" => (
            9,
            "can address a controller or device with operational consequences",
        ),
        "action.cancel"
        | "action.cancel.set"
        | "action.respond"
        | "action.submit"
        | "lifecycle.respond"
        | "lifecycle.submit"
        | "service.respond"
        | "service.submit"
        | "topic.publish"
        | "transform.clear"
        | "transform.publish"
        | "transform.submit" => (
            8,
            "can send a command or change state observed by other components",
        ),
        "bridge.create" | "bridge.start" | "bridge.stop" => {
            (9, "can change communication across domains")
        }
        "artifact.append"
        | "artifact.begin"
        | "artifact.commit"
        | "artifact.publish"
        | "artifact.remove"
        | "recording.append"
        | "recording.checkpoint"
        | "recording.open" => (
            7,
            "can write, publish, or remove data through a separate capability",
        ),
        "parameter.declare"
        | "parameter.set"
        | "parameter.set.atomic"
        | "parameter.undeclare"
        | "module.call.submit"
        | "module.call.respond"
        | "context.shutdown" => (7, "can change operational state or call another module"),
        "module.describe"
        | "module.exports"
        | "module.group"
        | "module.importers"
        | "module.imports"
        | "module.permission.report"
        | "vm.describe" => (
            4,
            "can disclose metadata of a separately selected module or VM target",
        ),
        "diagnostic.read"
        | "graph.snapshot"
        | "graph.watch"
        | "sensor.take"
        | "device.describe"
        | "driver.describe"
        | "control.sample"
        | "control.result"
        | "device.result" => (4, "can disclose topology, diagnostics, or device data"),
        "action.describe"
        | "artifact.describe"
        | "artifact.receipt"
        | "artifact.status"
        | "bridge.describe"
        | "buffer.describe"
        | "context.describe"
        | "lifecycle.state"
        | "lifecycle.transitions"
        | "model.describe"
        | "node.describe"
        | "parameter.describe"
        | "parameter.exists"
        | "parameter.get"
        | "parameter.list"
        | "parameter.search"
        | "qos.describe"
        | "request.describe"
        | "sensor.describe"
        | "service.available"
        | "service.describe"
        | "topic.describe"
        | "transform.available"
        | "transform.lookup"
        | "transform.velocity" => (4, "reads information through a separately authorized handle"),
        "artifact.open" | "artifact.read" | "buffer.read" | "media.take" | "replay.read" => {
            (5, "reads application data and can disclose its contents")
        }
        "data.export" => (6, "exports bounded data from an approved scene resource"),
        "buffer.create" | "buffer.seal" | "buffer.write" => {
            (4, "manages an independently authorized buffer")
        }
        "model.open" | "model.submit" | "media.open" | "media.submit" => (
            6,
            "can submit data for processing through a separately authorized resource",
        ),
        "context.open" | "node.open" => (
            3,
            "opens a context or node through its separately approved resource",
        ),
        "action.open"
        | "lifecycle.open"
        | "parameter.open"
        | "sensor.open"
        | "service.open"
        | "topic.open"
        | "transform.open"
        | "event.stream.open"
        | "replay.open" => (
            5,
            "opens a separately authorized operational or application data channel",
        ),
        "action.take"
        | "lifecycle.take"
        | "model.take"
        | "module.call.result"
        | "module.call.take"
        | "parameter.take"
        | "service.take"
        | "topic.take"
        | "transform.take"
        | "event.stream.poll"
        | "proposal.read"
        | "communication.open.take" => (
            5,
            "receives a result, request or data from a separately approved resource",
        ),
        "module.call.acknowledge"
        | "qos.acknowledgements.wait"
        | "service.acknowledge"
        | "topic.acknowledge"
        | "topic.reserve"
        | "service.reserve" => (
            5,
            "can advance delivery or reserve bounded communication capacity",
        ),
        "artifact.abort"
        | "communication.open.cancel"
        | "model.cancel"
        | "module.call.cancel"
        | "recording.stop"
        | "service.abandon"
        | "transform.cancel"
        | "replay.seek" => (
            6,
            "can interrupt an outstanding operation or change replay position",
        ),
        "event.stream.close"
        | "media.close"
        | "request.release"
        | "service.release"
        | "topic.release" => (4, "closes a stream or releases a retained request or delivery"),
        "parameter.respond"
        | "qos.liveliness.assert"
        | "proposal.capture"
        | "proposal.publish"
        | "proposal.accept" => (
            7,
            "can change a peer's observed state or share and accept a resource proposal",
        ),
        "log.emit" => (3, "writes diagnostic output"),
        _ => {
            return Risk::Unassessed(
                "registered interface with no reviewed risk classification; an independent resource grant may still be required",
            )
        }
    };
    Risk::Scored(score, reason)
}

pub fn permission_risk(name: &str) -> Risk {
    match Permission::from_key(name) {
        Some(Permission::StartupGrant("private-workspace")) => Risk::Scored(
            6, "per-generation writable disk inside the VM private root; requires separately managed disk capacity",
        ),
        Some(Permission::StartupGrant("stdout.write" | "stderr.write")) => Risk::Scored(
            5, "guest output to a reviewed standard stream may disclose application data",
        ),
        Some(Permission::StartupInterface(_) | Permission::StartupGrant(_)) => Risk::Scored(
            3, "WASIp1 startup uses independently reviewed interfaces and grants with no inherited environment",
        ),
        Some(Permission::ClockInterface(_) | Permission::ClockGrant(_)) => Risk::Scored(
            0,
            "read-only WASIp1 clock or resolution; interface and source grant are independent",
        ),
        Some(Permission::LegacyRosAbi { .. }) => Risk::Scored(
            0,
            "legacy ABI version only; requires an explicit legacy VM build and provides no ROS data or gateway rights",
        ),
        Some(Permission::HideSelfReport) => {
            Risk::Scored(0, "hides the guest's read-only self report")
        }
        Some(Permission::HideAbi) => {
            Risk::Scored(0, "hides the guest's read-only ABI version query")
        }
        Some(
            Permission::RosInterface(operation)
            | Permission::LocalOperation { operation, .. }
            | Permission::SceneOperation { operation, .. },
        ) => operation_risk(operation),
        #[cfg(feature = "scenario-isolated")]
        Some(Permission::Communication { operation, .. }) => operation_risk(operation),
        Some(Permission::DdsOperation { operation, .. }) => match operation_risk(operation) {
            Risk::Scored(s, reason) => Risk::Scored(s.max(5), reason),
            Risk::Unassessed(r) => Risk::Unassessed(r),
        },
        Some(Permission::Metadata { .. }) => Risk::Scored(
            4,
            "reads metadata from a separately selected module or VM target",
        ),
        Some(Permission::SelfReport("preloaddl")) => Risk::Scored(
            1,
            "read-only native preload build status; grants no ability to load native code",
        ),
        Some(Permission::SelfReport(_)) => {
            Risk::Scored(1, "leaves the VM's ordinary self-report visibility in place")
        }
        Some(Permission::DriverRead(_)) => {
            Risk::Scored(5, "reads data supplied by the named isolated native provider")
        }
        Some(Permission::AgilexCodec) => {
            Risk::Scored(1, "converts the caller's AgileX records in VM memory")
        }
        Some(Permission::BoosterCodec) => {
            Risk::Scored(1, "converts the caller's Booster records in VM memory")
        }
        Some(Permission::BostonDynamicsCodec) => Risk::Scored(
            1,
            "converts the caller's BostonDynamics records in VM memory",
        ),
        Some(Permission::ClearpathCodec) => {
            Risk::Scored(1, "converts the caller's Clearpath records in VM memory")
        }
        Some(Permission::DeepRoboticsCodec) => Risk::Scored(
            1,
            "converts the caller's DeepRobotics records in VM memory",
        ),
        Some(Permission::DobotCodec) => {
            Risk::Scored(1, "converts the caller's Dobot records in VM memory")
        }
        Some(Permission::DoosanCodec) => {
            Risk::Scored(1, "converts the caller's Doosan records in VM memory")
        }
        Some(Permission::ElephantCodec) => {
            Risk::Scored(1, "converts the caller's Elephant records in VM memory")
        }
        Some(Permission::FanucCodec) => {
            Risk::Scored(1, "converts the caller's Fanuc records in VM memory")
        }
        Some(Permission::FlexivCodec) => {
            Risk::Scored(1, "converts the caller's Flexiv records in VM memory")
        }
        Some(Permission::FourierCodec) => {
            Risk::Scored(1, "converts the caller's Fourier records in VM memory")
        }
        Some(Permission::FrankaCodec) => {
            Risk::Scored(1, "converts the caller's Franka records in VM memory")
        }
        Some(Permission::HelloRobotCodec) => {
            Risk::Scored(1, "converts the caller's HelloRobot records in VM memory")
        }
        Some(Permission::KinovaCodec) => {
            Risk::Scored(1, "converts the caller's Kinova records in VM memory")
        }
        Some(Permission::KukaCodec) => {
            Risk::Scored(1, "converts the caller's Kuka records in VM memory")
        }
        Some(Permission::PlatformCodec(_)) => {
            Risk::Scored(1, "converts the caller's platform records in VM memory")
        }
        Some(Permission::AimdkCodec) => {
            Risk::Scored(1, "converts the caller's AgiBot records in VM memory")
        }
        Some(Permission::AimdkDriver(_, route)) if route.contains(":read:") => Risk::Scored(
            5,
            "reads one release-pinned platform topic through the isolated driver",
        ),
        Some(Permission::AimdkDriver(..)) => {
            Risk::Scored(9, "may command hardware using one signed platform endpoint")
        }
        None => Risk::Unassessed("unknown permission key"),
    }
}

pub fn right_display(name: &str, enabled: bool) -> (&str, &str) {
    match name {
        HIDE_SELF_REPORT => (SELF_REPORT, "hidden"),
        HIDE_ABI => ("abi", "hidden"),
        _ => (name, if enabled { "allow" } else { "deny" }),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecurityWarning {
    pub code: &'static str,
    pub vm: String,
    pub message: String,
}

impl fmt::Display for SecurityWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "wros-deployer: [security-warning] {} (vm={:?}): {}",
            self.code, self.vm, self.message
        )
    }
}

pub fn append_elf_signature_warnings(
    warnings: &mut Vec<SecurityWarning>,
    elf_exceptions: &BTreeMap<String, (String, crate::verdict::Signature)>,
) {
    for (id, (digest, kind)) in elf_exceptions {
        warnings.push(SecurityWarning {
            code: "SEC_WARN_ELF_SIGNATURE_WAIVER",
            vm: id.clone(),
            message: format!(
                "explicit {kind:?} ELF signature waiver bound to {id:?} digest {digest}"
            ),
        });
    }
}

pub fn collect_security_warnings(
    plan: &Deployment,
    per_vm_rights: &BTreeMap<String, BTreeMap<String, bool>>,
    per_vm_assessment_warnings: &BTreeMap<String, Vec<String>>,
    signature_exceptions: &BTreeMap<String, (String, crate::verdict::Signature)>,
) -> Vec<SecurityWarning> {
    let mut warnings = Vec::new();

    for (vm_id, rights) in per_vm_rights {
        for (key, &enabled) in rights {
            let risk = permission_risk(key);
            if matches!(risk, Risk::Unassessed(_)) {
                warnings.push(SecurityWarning {
                    code: "SEC_WARN_UNSCORED_PERMISSION",
                    vm: vm_id.clone(),
                    message: format!("permission {key:?} is unscored ({risk})"),
                });
            }
            if enabled {
                if let Risk::Scored(score, reason) = risk {
                    if score >= 7 {
                        warnings.push(SecurityWarning {
                            code: "SEC_WARN_HIGH_RISK_PERMISSION",
                            vm: vm_id.clone(),
                            message: format!(
                                "high-risk permission {key:?} allowed (score {score}/10: {reason})"
                            ),
                        });
                    }
                }
            }
        }
    }

    for (vm_id, raw_warnings) in per_vm_assessment_warnings {
        for detail in raw_warnings {
            if detail.contains("no static import of") {
                warnings.push(SecurityWarning {
                    code: "SEC_WARN_UNUSED_RECOMMENDATION",
                    vm: vm_id.clone(),
                    message: detail.clone(),
                });
            } else if detail.contains("explicitly denied by") {
                warnings.push(SecurityWarning {
                    code: "SEC_WARN_EXPLICIT_DENY_LINKED",
                    vm: vm_id.clone(),
                    message: detail.clone(),
                });
            }
        }
    }

    for (item, (digest, kind)) in signature_exceptions {
        let vm = item.split('/').next().unwrap_or(item).to_owned();
        warnings.push(SecurityWarning {
            code: "SEC_WARN_SIGNATURE_WAIVER",
            vm,
            message: format!(
                "explicit {kind:?} signature waiver bound to {item:?} digest {digest}"
            ),
        });
    }

    for link in &plan.dds_links {
        if matches!(link.security, DdsSecurityMode::PlaintextLoopback) {
            warnings.push(SecurityWarning {
                code: "SEC_WARN_DDS_PLAINTEXT_LOOPBACK",
                vm: link.vm.clone(),
                message: format!(
                    "DDS link {:?} uses plaintext-loopback on {} (domain {})",
                    link.id, link.peer, link.domain_id
                ),
            });
        }
    }

    // Detect cross-VM DDS domain sharing and overlapping write targets
    let mut by_domain: BTreeMap<u16, BTreeSet<&str>> = BTreeMap::new();
    let mut writes_by_domain_target: BTreeMap<(u16, String), BTreeSet<(&str, &str)>> =
        BTreeMap::new();
    let link_lookup: BTreeMap<(&str, &str), u16> = plan
        .dds_links
        .iter()
        .map(|l| ((l.vm.as_str(), l.id.as_str()), l.domain_id))
        .collect();

    for link in &plan.dds_links {
        by_domain
            .entry(link.domain_id)
            .or_default()
            .insert(link.vm.as_str());
    }
    for (domain, vms) in &by_domain {
        if vms.len() > 1 {
            let joined = vms.iter().copied().collect::<Vec<_>>().join(", ");
            warnings.push(SecurityWarning {
                code: "SEC_WARN_CROSS_VM_DDS_DOMAIN",
                vm: vms.iter().next().copied().unwrap_or("global").to_owned(),
                message: format!(
                    "multiple VMs ({joined}) share external DDS domain {domain}"
                ),
            });
        }
    }

    for (vm_id, rights) in per_vm_rights {
        for (key, &enabled) in rights {
            if !enabled {
                continue;
            }
            if let Some(Permission::DdsOperation {
                link,
                target,
                operation,
                ..
            }) = Permission::from_key(key)
            {
                if matches!(
                    operation,
                    "topic.publish" | "service.respond" | "action.respond" | "action.submit"
                ) {
                    if let Some(&domain) = link_lookup.get(&(vm_id.as_str(), link)) {
                        writes_by_domain_target
                            .entry((domain, target.to_owned()))
                            .or_default()
                            .insert((vm_id.as_str(), operation));
                    }
                }
            }
        }
    }
    for ((domain, target), writers) in &writes_by_domain_target {
        let unique_vms: BTreeSet<&str> = writers.iter().map(|(vm, _)| *vm).collect();
        if unique_vms.len() > 1 {
            let joined = unique_vms.iter().copied().collect::<Vec<_>>().join(", ");
            warnings.push(SecurityWarning {
                code: "SEC_WARN_CROSS_VM_DDS_CONFLICT",
                vm: unique_vms
                    .iter()
                    .next()
                    .copied()
                    .unwrap_or("global")
                    .to_owned(),
                message: format!(
                    "cross-VM DDS write conflict on domain {domain} target {target:?} by VMs ({joined})"
                ),
            });
        }
    }

    for (i, a) in plan.processes.iter().enumerate() {
        for b in &plan.processes[..i] {
            if let (Some(a_set), Some(b_set)) = (&a.cpus, &b.cpus) {
                if a_set.overlaps(b_set) {
                    warnings.push(SecurityWarning {
                        code: "SEC_WARN_CPU_NUMA_OVERLAP",
                        vm: a.id.clone(),
                        message: format!(
                            "VM {:?} and {:?} have overlapping CPU affinity",
                            a.id, b.id
                        ),
                    });
                }
            }
            if let (Some(a_set), Some(b_set)) = (&a.memory_nodes, &b.memory_nodes) {
                if a_set.overlaps(b_set) {
                    warnings.push(SecurityWarning {
                        code: "SEC_WARN_CPU_NUMA_OVERLAP",
                        vm: a.id.clone(),
                        message: format!(
                            "VM {:?} and {:?} share NUMA memory nodes",
                            a.id, b.id
                        ),
                    });
                }
            }
        }
    }

    warnings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agibot::EXTRA_PLATFORMS;

    #[test]
    fn scores_100_percent_of_all_universal_platform_clock_and_dds_permissions() {
        let mut checked = 0usize;
        for op in include_str!("../protocol/ros-interfaces.txt").lines().filter(|op| crate::manifest::known_interface(op)) {
            assert!(
                matches!(operation_risk(op), Risk::Scored(0..=10, _)),
                "unassessed universal operation {op}"
            );
            assert!(
                matches!(permission_risk(op), Risk::Scored(0..=10, _)),
                "unassessed universal permission {op}"
            );
            checked += 1;
        }
        assert_eq!(checked, 163 + usize::from(cfg!(feature = "scenario-isolated")));

        for extra_op in ["resource.observe", "data.export"] {
            assert!(
                matches!(operation_risk(extra_op), Risk::Scored(0..=10, _)),
                "unassessed resource operation {extra_op}"
            );
        }

        for codec in [
            crate::agibot::CODEC,
            crate::agibot::AGILEX_CODEC,
            crate::agibot::BOOSTER_CODEC,
            crate::agibot::BOSTON_DYNAMICS_CODEC,
            crate::agibot::CLEARPATH_CODEC,
            crate::agibot::DEEP_ROBOTICS_CODEC,
            crate::agibot::DOBOT_CODEC,
            crate::agibot::DOOSAN_CODEC,
            crate::agibot::ELEPHANT_CODEC,
            crate::agibot::FANUC_CODEC,
            crate::agibot::FLEXIV_CODEC,
            crate::agibot::FOURIER_CODEC,
            crate::agibot::FRANKA_CODEC,
            crate::agibot::HELLO_ROBOT_CODEC,
            crate::agibot::KINOVA_CODEC,
            crate::agibot::KUKA_CODEC,
        ]
        .into_iter()
        .chain(EXTRA_PLATFORMS.iter().map(|p| p.codec))
        {
            assert!(
                matches!(permission_risk(codec), Risk::Scored(1, _)),
                "codec {codec}"
            );
        }

        for sample in [
            "wasip1.clock_time_get",
            "wasip1.clock.monotonic-clock",
            "local/guard/sig/guard.create",
            "local/timer/t/timer.reset",
            "local/wait/w/resource.observe",
            "scene/topic/pub//chatter/ros-topic/topic.publish",
            "scene/topic/pub//chatter/ros-topic/data.export",
            "dds/ext/topic/pub//chatter@std_msgs/msg/String/topic.publish",
            "metadata/vm/view/runtime/vm.describe",
            "report/wasip1.clock_time_get",
            "driver/joints/buffer.read",
            "hide/abi",
            "hide/permission.report",
        ] {
            assert!(
                matches!(permission_risk(sample), Risk::Scored(0..=10, _)),
                "sample {sample}"
            );
        }
    }
}
