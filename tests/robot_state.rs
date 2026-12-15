use std::collections::BTreeSet;
use wros_deployer::agibot::{Route, STATE_NAMESPACE, STATE_ROUTES, STATE_VERSIONS};
use wros_deployer::guest_imports::check_host_import;
use wros_deployer::manifest::deployment;

#[test]
fn state_sources_require_an_exact_profile_and_separate_principals() {
    let mut releases = BTreeSet::new();
    let mut digests = BTreeSet::new();
    for route in STATE_ROUTES {
        let version = route.release();
        assert!(releases.insert(version));
        assert!(digests.insert(route.digest));
        assert_eq!(route.namespace(), STATE_NAMESPACE);
        assert_eq!(route.operation, "robot_state.read");
        assert_eq!(Route::find(route.key), Some(route));
        let digest = route.digest.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let selection = format!(r#"robot-state-version="{version}""#);
        let xml = format!(
            r#"<deployment id="facility">
              <vm id="observer" module="state.wasm" sha256="{hash}" policy="trust.xml"
                memory-bytes="134217728" pids="8" uid="24001" gid="24001" {selection}/>
              <driver id="source" file="state-driver.elf" sha256="{hash}" kind="executable"
                vendor-version="1" hardware-id="source" elf-signer="vendor.pem">
                <attachment vm="observer" alias="joint-state" sandbox="tracker" uid="24002" gid="24002"
                  contract-sha256="{digest}" memory-bytes="134217728" pids="8" cpu-micros="100000"
                  request-bytes="4096" response-bytes="4096" robot-state-peer-uid="24003"
                  robot-state-frame-bytes="4096" robot-state-route="{key}"/>
              </driver></deployment>"#,
            hash = "a".repeat(64), key = route.key
        );
        let parsed = deployment(&xml).unwrap();
        let attachment = parsed.drivers[0].attachment.as_ref().unwrap();
        assert_eq!(attachment.request_millis, None);
        assert_eq!(attachment.request_ns(), wros_deployer::attachment::NO_DEADLINE_NS);
        let vm = &parsed.processes[0];
        assert_eq!(wros_deployer::supervisor::image_path(vm, None), "/wros-images/wros-admitted.wasm");
        assert_eq!(wros_deployer::supervisor::image_path(vm, Some(3)), "/wros-images/wros-library-3.wasm");
        assert_eq!(parsed.drivers[0].attachment.as_ref().unwrap().grant(), route.grant("joint-state"));
        let different = STATE_VERSIONS.iter().find(|&&v| v != version).unwrap();
        for bad in [
            xml.replace(&selection, ""),
            xml.replace(&selection, &format!(r#"robot-state-version="{different}""#)),
            xml.replace(&digest, &"0".repeat(64)),
            xml.replace(":read:/", ":publish:/"),
            xml.replace("24003", "0"),
            xml.replace("24003", "24001"),
            xml.replace("24003", "24002"),
            xml.replace(r#"robot-state-peer-uid="24003""#, ""),
            xml.replace("robot-state-frame-bytes=\"4096\"", "robot-state-frame-bytes=\"15382\""),
            xml.replace(r#"uid="24002""#, r#"uid="24001""#),
        ] {
            assert!(deployment(&bad).is_err(), "invalid attachment accepted for {version}");
        }
    }
    assert_eq!(releases, STATE_VERSIONS.iter().copied().collect());
    for target in ["tesla-optimus-site", "mj-bd-atlas", "mj-bd-stretch", "mj-agility-digit-v3", "agility-digit-llapi"] {
        assert!(releases.contains(format!("{target}@1.0.0").as_str()));
    }
    for target in ["tesla-optimus-site-full", "boston-dynamics-atlas-site-full",
                   "boston-dynamics-stretch-site-full", "agility-digit-site-full", "agility-digit-observation"] {
        assert!(STATE_VERSIONS.contains(&format!("{target}@1.0.0").as_str()));
    }
    for name in ["version", "profile", "wire.encode", "wire.decode", "feedback.submit", "feedback.take"] {
        assert!(check_host_import(STATE_NAMESPACE, name).is_ok());
    }
    for name in ["command.submit", "command.result", "publish", "control"] {
        assert!(check_host_import(STATE_NAMESPACE, name).is_err());
    }
}
