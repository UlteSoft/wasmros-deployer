//! Common reviewed capability, platform and driver routes for run and deploy.
use crate::manifest::{self, Result};
use std::collections::BTreeMap;

pub fn append(
    argv: &mut Vec<String>,
    plan: &manifest::Deployment,
    vm: &manifest::Process,
    rights: &BTreeMap<String, bool>,
) -> Result<()> {
    for (alias, grant) in manifest::reviewed_grants(rights)? {
        if grant.binding == "dds-link" {
            continue;
        }
        argv.extend([
            "--ros-scene-grant".into(),
            vm.id.clone(),
            alias.into(),
            grant.kind.into(),
            grant.target.into(),
            grant.binding.into(),
            grant.operations.join(","),
        ]);
    }
    // Plan the static routes even before the supervisor creates one-use channels.
    let routes = plan
        .drivers
        .iter()
        .filter_map(|d| d.attachment.as_ref().map(|a| (d, a)))
        .filter(|(_, a)| a.serves(&vm.id) && rights.get(&a.grant()) == Some(&true))
        .collect::<Vec<_>>();
    use crate::agibot as platform;
    for (namespace, codec, version) in [
        (platform::NAMESPACE, platform::CODEC, &vm.aimdk_version),
        (
            platform::AGILEX_NAMESPACE,
            platform::AGILEX_CODEC,
            &vm.agilex_version,
        ),
        (
            platform::BOOSTER_NAMESPACE,
            platform::BOOSTER_CODEC,
            &vm.booster_version,
        ),
        (
            platform::BOSTON_DYNAMICS_NAMESPACE,
            platform::BOSTON_DYNAMICS_CODEC,
            &vm.boston_dynamics_version,
        ),
        (
            platform::CLEARPATH_NAMESPACE,
            platform::CLEARPATH_CODEC,
            &vm.clearpath_version,
        ),
        (
            platform::DEEP_ROBOTICS_NAMESPACE,
            platform::DEEP_ROBOTICS_CODEC,
            &vm.deep_robotics_version,
        ),
        (
            platform::DOBOT_NAMESPACE,
            platform::DOBOT_CODEC,
            &vm.dobot_version,
        ),
        (
            platform::DOOSAN_NAMESPACE,
            platform::DOOSAN_CODEC,
            &vm.doosan_version,
        ),
        (
            platform::ELEPHANT_NAMESPACE,
            platform::ELEPHANT_CODEC,
            &vm.elephant_version,
        ),
        (
            platform::FANUC_NAMESPACE,
            platform::FANUC_CODEC,
            &vm.fanuc_version,
        ),
        (
            platform::FLEXIV_NAMESPACE,
            platform::FLEXIV_CODEC,
            &vm.flexiv_version,
        ),
        (
            platform::FOURIER_NAMESPACE,
            platform::FOURIER_CODEC,
            &vm.fourier_version,
        ),
        (
            platform::FRANKA_NAMESPACE,
            platform::FRANKA_CODEC,
            &vm.franka_version,
        ),
        (
            platform::HELLO_ROBOT_NAMESPACE,
            platform::HELLO_ROBOT_CODEC,
            &vm.hello_robot_version,
        ),
        (
            platform::KINOVA_NAMESPACE,
            platform::KINOVA_CODEC,
            &vm.kinova_version,
        ),
        (
            platform::KUKA_NAMESPACE,
            platform::KUKA_CODEC,
            &vm.kuka_version,
        ),
    ] {
        if let Some(version) = version {
            argv.extend([
                "--ros-scene".into(),
                vm.id.clone(),
                "platform_extension.version".into(),
                namespace.into(),
                version.clone(),
            ]);
        }
        if rights.get(codec) == Some(&true)
            || routes
                .iter()
                .any(|(_, a)| a.aimdk.is_some_and(|r| r.namespace() == namespace))
        {
            argv.extend([
                "--ros-scene".into(),
                vm.id.clone(),
                "platform_extension".into(),
                namespace.into(),
                "enable".into(),
            ]);
            if rights.get(codec) != Some(&true) {
                argv.extend([
                    "--ros-scene".into(),
                    vm.id.clone(),
                    "platform_extension.codec".into(),
                    namespace.into(),
                    "deny".into(),
                ]);
            }
        }
    }
    for spec in platform::EXTRA_PLATFORMS {
        if let Some(version) = vm.extra_platform_versions.get(spec.id) {
            argv.extend([
                "--ros-scene".into(),
                vm.id.clone(),
                "platform_extension.version".into(),
                spec.namespace.into(),
                version.clone(),
            ]);
        }
        if rights.get(spec.codec) == Some(&true)
            || routes
                .iter()
                .any(|(_, a)| a.aimdk.is_some_and(|r| r.namespace() == spec.namespace))
        {
            argv.extend([
                "--ros-scene".into(),
                vm.id.clone(),
                "platform_extension".into(),
                spec.namespace.into(),
                "enable".into(),
            ]);
            if rights.get(spec.codec) != Some(&true) {
                argv.extend([
                    "--ros-scene".into(),
                    vm.id.clone(),
                    "platform_extension.codec".into(),
                    spec.namespace.into(),
                    "deny".into(),
                ]);
            }
        }
    }
    if !routes.is_empty() {
        argv.extend([
            "--ros-scene-driver-budget".into(),
            vm.id.clone(),
            routes.len().to_string(),
            vm.driver_budget_bytes.to_string(),
        ]);
        for (driver, route) in routes {
            argv.extend([
                "--ros-scene-grant".into(),
                vm.id.clone(),
                route.alias.clone(),
                "driver".into(),
                driver.hardware_id.clone(),
                "registered-driver".into(),
                crate::driver::IMPORTS.join(","),
            ]);
            if let Some(endpoint) = route.aimdk {
                if !endpoint.selected_in(vm) {
                    return Err(format!(
                        "platform endpoint {} and the VM release disagree",
                        endpoint.key
                    ));
                }
                argv.extend([
                    "--ros-scene".into(),
                    vm.id.clone(),
                    "platform_extension.bind".into(),
                    endpoint.namespace().into(),
                    route.alias.clone(),
                ]);
            }
        }
    }
    Ok(())
}
