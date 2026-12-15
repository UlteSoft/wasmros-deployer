//! Compare a main image's static imports with the managed VM's effective interface settings.
use crate::guest_imports::ImportAssessment;
use crate::manifest::{hidden_key, Permission};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub struct Assessment {
    pub blocked: Vec<String>,
    pub warnings: Vec<String>,
    pub immutable_blocker: bool,
}

impl Assessment {
    fn unavailable(&mut self, message: String) {
        self.immutable_blocker = true;
        self.blocked.push(message);
    }

    pub fn show(&self, vm: &str, stage: &str) {
        for detail in &self.blocked { eprintln!("STARTUP BLOCKED for VM {vm:?} ({stage}): {detail}"); }
        for detail in &self.warnings { eprintln!("WARNING for VM {vm:?} ({stage}): {detail}"); }
    }

    pub fn ensure_linkable(&self, vm: &str) -> crate::manifest::Result<()> {
        if self.blocked.is_empty() { Ok(()) } else {
            Err(format!("VM {vm:?} has {} unresolved static import requirement(s); deployment cannot start", self.blocked.len()))
        }
    }
}

pub fn assess(inventory: &ImportAssessment, requires: &BTreeSet<String>, rights: &BTreeMap<String, bool>) -> Assessment {
    let mut result = Assessment::default();
    let ImportAssessment::Complete { imports } = inventory else {
        result.unavailable("the admitted image has no complete static import inventory".into());
        return result;
    };
    let mut imported = BTreeSet::new();
    let mut preview1_active = false;
    let mut time_sources = 0;
    let mut resolution_sources = 0;
    for (key, enabled) in rights {
        match Permission::from_key(key) {
            Some(Permission::StartupInterface(field)) => {
                preview1_active = true;
                if *enabled && !crate::manifest::startup_allowed(field,
                    rights.get("wasip1.grant.private-workspace") == Some(&true)) {
                    result.unavailable(format!("WASIp1 startup interface {field:?} is unavailable with these grants"));
                }
            }
            Some(Permission::ClockInterface(_)) => preview1_active = true,
            Some(Permission::ClockGrant(clock)) => {
                preview1_active = true;
                if *enabled {
                    if clock.ends_with("-resolution") { resolution_sources += 1; } else { time_sources += 1; }
                }
            }
            _ => {}
        }
    }
    // A module can declare the same host import multiple times at the same type.
    let unique: BTreeSet<_> = imports.iter().map(|(ns, field)| (ns.as_str(), field.as_str())).collect();
    for (ns, field) in unique {
        let key = match ns {
            "uwvm_ros_v2" => field.to_owned(),
            crate::agibot::AGILEX_NAMESPACE if matches!(field,"version"|"profile") => "abi".to_owned(),
            crate::agibot::BOOSTER_NAMESPACE if matches!(field,"version"|"profile") => "abi".to_owned(),
            crate::agibot::BOSTON_DYNAMICS_NAMESPACE if matches!(field,"version"|"profile") => "abi".to_owned(),
            crate::agibot::CLEARPATH_NAMESPACE if matches!(field,"version"|"profile") => "abi".to_owned(),
            crate::agibot::DEEP_ROBOTICS_NAMESPACE if matches!(field,"version"|"profile") => "abi".to_owned(),
            crate::agibot::DOBOT_NAMESPACE if matches!(field,"version"|"profile") => "abi".to_owned(),
            crate::agibot::DOOSAN_NAMESPACE if matches!(field,"version"|"profile") => "abi".to_owned(),
            crate::agibot::ELEPHANT_NAMESPACE if matches!(field,"version"|"profile") => "abi".to_owned(),
            crate::agibot::FANUC_NAMESPACE if matches!(field,"version"|"profile") => "abi".to_owned(),
            crate::agibot::FLEXIV_NAMESPACE if matches!(field,"version"|"profile") => "abi".to_owned(),
            crate::agibot::FOURIER_NAMESPACE if matches!(field,"version"|"profile") => "abi".to_owned(),
            crate::agibot::FRANKA_NAMESPACE if matches!(field,"version"|"profile") => "abi".to_owned(),
            crate::agibot::HELLO_ROBOT_NAMESPACE if matches!(field,"version"|"profile") => "abi".to_owned(),
            crate::agibot::KINOVA_NAMESPACE if matches!(field,"version"|"profile") => "abi".to_owned(),
            crate::agibot::KUKA_NAMESPACE if matches!(field,"version"|"profile") => "abi".to_owned(),
            crate::agibot::NAMESPACE if field=="version" => "abi".to_owned(),
            crate::agibot::AGILEX_NAMESPACE if matches!(field,"wire.encode"|"wire.decode") => crate::agibot::AGILEX_CODEC.to_owned(),
            crate::agibot::BOOSTER_NAMESPACE if matches!(field,"wire.encode"|"wire.decode") => crate::agibot::BOOSTER_CODEC.to_owned(),
            crate::agibot::BOSTON_DYNAMICS_NAMESPACE if matches!(field,"wire.encode"|"wire.decode") => crate::agibot::BOSTON_DYNAMICS_CODEC.to_owned(),
            crate::agibot::CLEARPATH_NAMESPACE if matches!(field,"wire.encode"|"wire.decode") => crate::agibot::CLEARPATH_CODEC.to_owned(),
            crate::agibot::DEEP_ROBOTICS_NAMESPACE if matches!(field,"wire.encode"|"wire.decode") => crate::agibot::DEEP_ROBOTICS_CODEC.to_owned(),
            crate::agibot::DOBOT_NAMESPACE if matches!(field,"wire.encode"|"wire.decode") => crate::agibot::DOBOT_CODEC.to_owned(),
            crate::agibot::DOOSAN_NAMESPACE if matches!(field,"wire.encode"|"wire.decode") => crate::agibot::DOOSAN_CODEC.to_owned(),
            crate::agibot::ELEPHANT_NAMESPACE if matches!(field,"wire.encode"|"wire.decode") => crate::agibot::ELEPHANT_CODEC.to_owned(),
            crate::agibot::FANUC_NAMESPACE if matches!(field,"wire.encode"|"wire.decode") => crate::agibot::FANUC_CODEC.to_owned(),
            crate::agibot::FLEXIV_NAMESPACE if matches!(field,"wire.encode"|"wire.decode") => crate::agibot::FLEXIV_CODEC.to_owned(),
            crate::agibot::FOURIER_NAMESPACE if matches!(field,"wire.encode"|"wire.decode") => crate::agibot::FOURIER_CODEC.to_owned(),
            crate::agibot::FRANKA_NAMESPACE if matches!(field,"wire.encode"|"wire.decode"|"rt.compute"|"rt.validate") => crate::agibot::FRANKA_CODEC.to_owned(),
            crate::agibot::HELLO_ROBOT_NAMESPACE if matches!(field,"wire.encode"|"wire.decode") => crate::agibot::HELLO_ROBOT_CODEC.to_owned(),
            crate::agibot::KINOVA_NAMESPACE if matches!(field,"wire.encode"|"wire.decode") => crate::agibot::KINOVA_CODEC.to_owned(),
            crate::agibot::KUKA_NAMESPACE if matches!(field,"wire.encode"|"wire.decode") => crate::agibot::KUKA_CODEC.to_owned(),
            crate::agibot::NAMESPACE if matches!(field,"cdr.encode"|"cdr.decode") => crate::agibot::CODEC.to_owned(),
            ns if crate::agibot::find_extra_by_namespace(ns).is_some() && matches!(field,"version"|"profile") => "abi".to_owned(),
            ns if crate::agibot::find_extra_by_namespace(ns).is_some() && matches!(field,"wire.encode"|"wire.decode") => crate::agibot::find_extra_by_namespace(ns).unwrap().codec.to_owned(),
            ns if crate::agibot::find_extra_by_namespace(ns).is_some() && matches!(field,"feedback.submit"|"command.submit") => "driver.submit".to_owned(),
            ns if crate::agibot::find_extra_by_namespace(ns).is_some() && matches!(field,"feedback.take"|"command.result") => "driver.result".to_owned(),
            crate::agibot::AGILEX_NAMESPACE if matches!(field,"feedback.submit"|"command.submit") => "driver.submit".to_owned(),
            crate::agibot::BOOSTER_NAMESPACE if matches!(field,"feedback.submit"|"command.submit") => "driver.submit".to_owned(),
            crate::agibot::BOSTON_DYNAMICS_NAMESPACE if matches!(field,"feedback.submit"|"command.submit") => "driver.submit".to_owned(),
            crate::agibot::CLEARPATH_NAMESPACE if matches!(field,"feedback.submit"|"command.submit") => "driver.submit".to_owned(),
            crate::agibot::DEEP_ROBOTICS_NAMESPACE if matches!(field,"feedback.submit"|"command.submit") => "driver.submit".to_owned(),
            crate::agibot::DOBOT_NAMESPACE if matches!(field,"feedback.submit"|"command.submit") => "driver.submit".to_owned(),
            crate::agibot::DOOSAN_NAMESPACE if matches!(field,"feedback.submit"|"command.submit") => "driver.submit".to_owned(),
            crate::agibot::ELEPHANT_NAMESPACE if matches!(field,"feedback.submit"|"command.submit") => "driver.submit".to_owned(),
            crate::agibot::FANUC_NAMESPACE if matches!(field,"feedback.submit"|"command.submit") => "driver.submit".to_owned(),
            crate::agibot::FLEXIV_NAMESPACE if matches!(field,"feedback.submit"|"command.submit") => "driver.submit".to_owned(),
            crate::agibot::FOURIER_NAMESPACE if matches!(field,"feedback.submit"|"command.submit") => "driver.submit".to_owned(),
            crate::agibot::FRANKA_NAMESPACE if matches!(field,"feedback.submit"|"command.submit") => "driver.submit".to_owned(),
            crate::agibot::HELLO_ROBOT_NAMESPACE if matches!(field,"feedback.submit"|"command.submit") => "driver.submit".to_owned(),
            crate::agibot::KINOVA_NAMESPACE if matches!(field,"feedback.submit"|"command.submit") => "driver.submit".to_owned(),
            crate::agibot::KUKA_NAMESPACE if matches!(field,"feedback.submit"|"command.submit") => "driver.submit".to_owned(),
            crate::agibot::NAMESPACE if matches!(field,"feedback.submit"|"command.submit") => "driver.submit".to_owned(),
            crate::agibot::AGILEX_NAMESPACE if matches!(field,"feedback.take"|"command.result") => "driver.result".to_owned(),
            crate::agibot::BOOSTER_NAMESPACE if matches!(field,"feedback.take"|"command.result") => "driver.result".to_owned(),
            crate::agibot::BOSTON_DYNAMICS_NAMESPACE if matches!(field,"feedback.take"|"command.result") => "driver.result".to_owned(),
            crate::agibot::CLEARPATH_NAMESPACE if matches!(field,"feedback.take"|"command.result") => "driver.result".to_owned(),
            crate::agibot::DEEP_ROBOTICS_NAMESPACE if matches!(field,"feedback.take"|"command.result") => "driver.result".to_owned(),
            crate::agibot::DOBOT_NAMESPACE if matches!(field,"feedback.take"|"command.result") => "driver.result".to_owned(),
            crate::agibot::DOOSAN_NAMESPACE if matches!(field,"feedback.take"|"command.result") => "driver.result".to_owned(),
            crate::agibot::ELEPHANT_NAMESPACE if matches!(field,"feedback.take"|"command.result") => "driver.result".to_owned(),
            crate::agibot::FANUC_NAMESPACE if matches!(field,"feedback.take"|"command.result") => "driver.result".to_owned(),
            crate::agibot::FLEXIV_NAMESPACE if matches!(field,"feedback.take"|"command.result") => "driver.result".to_owned(),
            crate::agibot::FOURIER_NAMESPACE if matches!(field,"feedback.take"|"command.result") => "driver.result".to_owned(),
            crate::agibot::FRANKA_NAMESPACE if matches!(field,"feedback.take"|"command.result") => "driver.result".to_owned(),
            crate::agibot::HELLO_ROBOT_NAMESPACE if matches!(field,"feedback.take"|"command.result") => "driver.result".to_owned(),
            crate::agibot::KINOVA_NAMESPACE if matches!(field,"feedback.take"|"command.result") => "driver.result".to_owned(),
            crate::agibot::KUKA_NAMESPACE if matches!(field,"feedback.take"|"command.result") => "driver.result".to_owned(),
            crate::agibot::NAMESPACE if matches!(field,"feedback.take"|"command.result") => "driver.result".to_owned(),
            "wasi_snapshot_preview1" => {
                let mut key = format!("wasip1.{field}");
                if !matches!(Permission::from_key(&key), Some(Permission::ClockInterface(_))) {
                    key = format!("wasip1.startup.{field}");
                }
                if !matches!(Permission::from_key(&key), Some(Permission::ClockInterface(_) | Permission::StartupInterface(_))) {
                    result.unavailable(format!("{ns:?}.{field:?} has no interface setting in the managed profile; rebuild the guest using a supported host import"));
                    continue;
                }
                key
            }
            "uwvm_ros1_v1" | "uwvm_ros2_v1" => format!("{ns}.{field}"),
            name if requires.contains(name) => continue, // The signed library linker checks its direct edge, field, kind and signature.
            name if crate::manifest::libraries::host_namespace(name) => {
                result.unavailable(format!("{ns:?}.{field:?} has no enabled provider in this managed launch profile"));
                continue;
            }
            _ => {
                result.unavailable(format!("no declared Wasm library provides {ns:?}.{field:?}; declare the direct <requires> edge and submit its matching library export or rebuild the guest"));
                continue;
            }
        };
        imported.insert(key.clone());
        let hidden = hidden_key(&key).is_some_and(|hide| rights.contains_key(hide));
        let bound_default = hidden_key(&key).is_some() && !hidden;
        match rights.get(&key).copied().or_else(|| bound_default.then_some(true)) {
            None => {
                let reason = match ns {
                    "wasi_snapshot_preview1" if !preview1_active => "its Preview 1 namespace is disabled",
                    "uwvm_ros1_v1" | "uwvm_ros2_v1" => "its legacy namespace is disabled",
                    _ => "its exact interface is hidden",
                };
                let mut detail = format!("{ns:?}.{field:?} cannot link because {reason}. Enter 'allow {key}' to allow calls or 'deny {key}' to link with calls denied");
                if key.starts_with("wasip1.startup.") && crate::manifest::startup_grants(field).is_none() {
                    detail = format!("{ns:?}.{field:?} is deny-only. Enter 'deny {key}' to link with calls denied");
                } else if ns == "wasi_snapshot_preview1" && field.starts_with("clock_") {
                    let kind = if field.starts_with("clock_time_get") { "clock" } else { "resolution" };
                    detail.push_str(&format!(". Successful reads also require the selected source; for a monotonic source enter 'allow wasip1.clock.monotonic-{kind}'"));
                } else if matches!(field, "clock.create" | "clock.read" | "clock.update") {
                    detail.push_str(&format!(". Review a matching local clock and alias, for example 'allow local/clock.ros/ALIAS/{field}'"));
                } else if matches!(field, "driver.connect" | "driver.submit" | "driver.result" | "driver.disconnect") {
                    detail.push_str(". Review the declared driver's alias and exact endpoint permission");
                }
                result.blocked.push(detail);
            }
            Some(false) => result.warnings.push(format!("{ns:?}.{field:?} can link; calls are explicitly denied by {key:?}")),
            Some(true) if key.starts_with("wasip1.startup.") => {
                if let Some(grants) = crate::manifest::startup_grants(field) {
                    if !grants.is_empty() && !grants.iter().any(|g| rights.get(&format!("wasip1.grant.{g}")) == Some(&true)) {
                        result.blocked.push(format!("{key:?} requires an explicit matching startup grant: {grants:?}"));
                    }
                }
            }
            Some(true) if ns == "wasi_snapshot_preview1" => {
                let (count, kind) = if field.starts_with("clock_time_get") { (time_sources,"clock") } else { (resolution_sources,"resolution") };
                if count == 0 {
                    result.warnings.push(format!("{key:?} can link, but all clock sources for this operation are denied. Review the clock ID used at call time; for a monotonic source enter 'allow wasip1.clock.monotonic-{kind}'"));
                } else if count < 4 {
                    result.warnings.push(format!("{key:?} can link with {count} of four source grants. Calls using other clock IDs are denied; the clock ID is a runtime argument"));
                }
            }
            _ => {}
        }
    }
    for name in &imported {
        if rights.get(name) != Some(&true) { continue; }
        let applicable = match name.as_str() {
            "clock.create" | "clock.read" | "clock.update" | "guard.create" | "guard.trigger" | "guard.take" |
            "timer.create" | "timer.reset" | "timer.cancel" | "timer.take" | "wait.create" | "wait.add" |
            "wait.remove" | "wait.acknowledge" | "wait.poll" => Some("local resource operation"),
            "vm.describe" | "module.describe" | "module.imports" | "module.exports" | "module.importers" |
            "module.group" | "module.permission.report" => Some("metadata target operation"),
            "driver.connect" | "driver.submit" | "driver.result" | "driver.disconnect" => Some("driver/ALIAS/buffer.read"),
            _ => None,
        };
        if let Some(kind) = applicable {
            let granted = rights.iter().any(|(key, enabled)| *enabled && match Permission::from_key(key) {
                Some(Permission::LocalOperation { operation, .. } | Permission::Metadata { operation, .. }) => operation == name,
                #[cfg(feature = "scenario-isolated")]
                Some(Permission::Communication { operation, .. }) => operation == name,
                Some(Permission::DriverRead(_) | Permission::AimdkDriver(..)) => name.starts_with("driver."),
                _ => false,
            });
            if !granted { result.warnings.push(format!("interface {name:?} can link, but there is no allowed {kind} that grants this operation; calls still require a matching resource")); }
        }
    }
    for (key, enabled) in rights {
        let Some(permission) = Permission::from_key(key) else { continue };
        let (target, direct) = match permission {
            Permission::StartupGrant(grant) => {
                if *enabled && !imported.iter().any(|op| {
                    rights.get(op) == Some(&true) && op.strip_prefix("wasip1.startup.")
                        .and_then(crate::manifest::startup_grants).is_some_and(|names| names.contains(&grant))
                }) {
                    result.blocked.push(format!("{key:?} has no allowed imported startup interface"));
                }
                continue;
            }
            Permission::StartupInterface(_) if *enabled && !imported.contains(key) => {
                result.blocked.push(format!("{key:?} has no matching startup import"));
                continue;
            }
            Permission::StartupInterface(_) | Permission::RosInterface(_) | Permission::LegacyRosAbi { .. } | Permission::ClockInterface(_) => (key.as_str(), true),
            Permission::HideSelfReport => ("permission.report", true),
            Permission::HideAbi => ("abi", true),
            Permission::SelfReport(_) => ("permission.report", false),
            #[cfg(feature = "scenario-isolated")]
            Permission::Communication { operation, .. } => (operation, false),
            Permission::LocalOperation { operation, .. }
            | Permission::Metadata { operation, .. }
            | Permission::SceneOperation { operation, .. }
            | Permission::DdsOperation { operation, .. } => (operation, false),
            Permission::PlatformCodec(spec) => (spec.codec, true),
            Permission::AgilexCodec => (crate::agibot::AGILEX_CODEC, true),
            Permission::BoosterCodec => (crate::agibot::BOOSTER_CODEC, true),
            Permission::BostonDynamicsCodec => (crate::agibot::BOSTON_DYNAMICS_CODEC, true),
            Permission::ClearpathCodec => (crate::agibot::CLEARPATH_CODEC, true),
            Permission::DeepRoboticsCodec => (crate::agibot::DEEP_ROBOTICS_CODEC, true),
            Permission::DobotCodec => (crate::agibot::DOBOT_CODEC, true),
            Permission::DoosanCodec => (crate::agibot::DOOSAN_CODEC, true),
            Permission::ElephantCodec => (crate::agibot::ELEPHANT_CODEC, true),
            Permission::FanucCodec => (crate::agibot::FANUC_CODEC, true),
            Permission::FlexivCodec => (crate::agibot::FLEXIV_CODEC, true),
            Permission::FourierCodec => (crate::agibot::FOURIER_CODEC, true),
            Permission::FrankaCodec => (crate::agibot::FRANKA_CODEC, true),
            Permission::HelloRobotCodec => (crate::agibot::HELLO_ROBOT_CODEC, true),
            Permission::KinovaCodec => (crate::agibot::KINOVA_CODEC, true),
            Permission::KukaCodec => (crate::agibot::KUKA_CODEC, true),
            Permission::AimdkCodec => (crate::agibot::CODEC, true),
            Permission::DriverRead(_) | Permission::AimdkDriver(..) => {
                let matched = ["driver.submit", "driver.connect", "driver.result", "driver.disconnect"].into_iter().find(|op| imported.contains(*op));
                (matched.unwrap_or("driver.submit"), false)
            }
            Permission::ClockGrant(grant) => {
                let function = if grant.ends_with("-resolution") { "wasip1.clock_res_get" } else { "wasip1.clock_time_get" };
                let wide = format!("{function}_wasm64");
                if imported.contains(function) || imported.contains(&wide) {
                    if !*enabled { result.warnings.push(format!("clock grant {key:?} explicitly denies that source for {function}; the selected clock ID is known at call time")); }
                    continue;
                }
                (function, false)
            }
        };
        if imported.contains(target) {
            if !direct && !*enabled {
                result.warnings.push(format!("resource/selector decision {key:?} explicitly denies this selection for the imported operation {target:?}; its actual target is selected at call time"));
            }
            continue;
        }
        let access = match permission {
            Permission::HideSelfReport | Permission::HideAbi => "hidden restriction",
            _ if *enabled => "allow",
            _ => "deny restriction",
        };
        result.warnings.push(if direct {
            format!("explicit {access} for {key:?}: the main image has no static import of this interface")
        } else {
            format!("explicit {access} for {key:?}: the main image has no static import of the corresponding operation {target:?}; resource selection is a runtime decision")
        });
    }
    result
}

#[cfg(test)]
mod startup_tests {
    use super::*;

    fn review(field: &str, rules: &[(&str, bool)]) -> Assessment {
        let inventory = ImportAssessment::Complete {
            imports: vec![("wasi_snapshot_preview1".into(), field.into())],
        };
        let rights = rules.iter().map(|(k, v)| (k.to_string(), *v)).collect();
        assess(&inventory, &BTreeSet::new(), &rights)
    }

    #[test]
    fn command_grants_require_the_exact_import() {
        for suffix in ["", "_wasm64"] {
            let field = format!("proc_exit{suffix}");
            let op = format!("wasip1.startup.{field}");
            let grants = [(&*op, true), ("wasip1.grant.proc-exit", true)];
            assert!(review(&field, &grants).blocked.is_empty());
            for missing in [&grants[0..0], &grants[..1], &grants[1..]] {
                assert!(!review(&field, missing).blocked.is_empty());
            }
            assert!(!review("random_get", &grants).blocked.is_empty());
            let unused = [grants[0], grants[1], ("wasip1.startup.fd_seek", true)];
            assert!(!review(&field, &unused).blocked.is_empty());
        }
    }

    #[test]
    fn private_workspace_is_scoped_and_opt_in() {
        let grant = ("wasip1.grant.private-workspace", true);
        for field in ["path_open", "path_open_wasm64", "fd_read"] {
            let key = format!("wasip1.startup.{field}");
            assert!(review(field, &[(&key, true), grant]).blocked.is_empty());
            assert!(review(field, &[(&key, true), (grant.0, false)]).immutable_blocker);
            assert!(!review(field, &[(&key, false), grant]).blocked.is_empty());
        }
        assert!(review("path_link", &[("wasip1.startup.path_link", true), grant]).immutable_blocker);
        assert!(!review("fd_close", &[("wasip1.startup.fd_close", true), grant]).blocked.is_empty());
    }

    #[test]
    fn startup_does_not_enable_input_files_or_sockets() {
        for field in ["fd_read", "fd_pread", "path_open", "path_unlink_file_wasm64",
                      "path_create_directory", "path_link", "fd_sync", "fd_renumber", "path_rename"] {
            let key = format!("wasip1.startup.{field}");
            assert!(review(field, &[(&key, false)]).blocked.is_empty());
            assert!(review(field, &[(&key, true)]).immutable_blocker);
        }
        assert!(review("sock_recv", &[]).immutable_blocker);
        assert!(Permission::from_key("wasip1.grant.stdin.read").is_none());
        assert!(Permission::from_key("wasip1.grant.path.open").is_none());
    }
}
