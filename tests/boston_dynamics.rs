use std::collections::BTreeSet;
use wros_deployer::agibot::{
    Route, BOSTON_DYNAMICS_DEFAULT, BOSTON_DYNAMICS_NAMESPACE, BOSTON_DYNAMICS_ROUTES,
    BOSTON_DYNAMICS_VERSIONS,
};
use wros_deployer::manifest::deployment;

#[test]
fn boston_routes_are_unique_and_resolve_to_their_release() {
    assert_eq!(BOSTON_DYNAMICS_DEFAULT, "spot-sdk@5.0.1");
    let mut digests = BTreeSet::new();
    for route in BOSTON_DYNAMICS_ROUTES {
        assert_eq!(Route::find(route.key), Some(route));
        assert_eq!(route.namespace(), BOSTON_DYNAMICS_NAMESPACE);
        assert!(BOSTON_DYNAMICS_VERSIONS.contains(&route.release()));
        assert!(digests.insert(route.digest));
    }
    assert_eq!(digests.len(), 866);
    let key = "spot-sdk@5.0.1:call:/bosdyn.api.RobotStateService/GetRobotState";
    let original = Route::find(key).unwrap();
    let upgraded = Route::find(&key.replace("5.0.1", "5.2.0")).unwrap();
    assert_ne!(original.digest, upgraded.digest);
}

#[test]
fn explicit_profile_and_exact_peer_contract_are_required() {
    for key in [
        "spot-sdk@5.2.0:call:/bosdyn.api.PowerService/GetFanInformation",
        "orbit-api@1.0.0:call:/wros.orbit.v1.Fleet/ListRobots",
        "orbit-api@1.0.0:call:/wros.orbit.v1.Fleet/GetRobot",
        "orbit-api@1.0.0:call:/wros.orbit.v1.Facilities/ListSiteWalks",
    ] {
        let route = Route::find(key).unwrap();
        let digest = route.digest.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let profile = format!(r#"boston-dynamics-version="{}""#, route.release());
        let xml = format!(r#"<deployment id="cell">
          <vm id="robot" module="main.wasm" sha256="{hash}" policy="trust.xml"
            memory-bytes="134217728" pids="8" uid="24001" gid="24001" {profile}/>
          <driver id="observer" file="spot.elf" sha256="{hash}" kind="executable"
            vendor-version="1" hardware-id="spot" elf-signer="vendor.pem">
            <attachment vm="robot" alias="info" sandbox="driver" uid="24002" gid="24002"
              contract-sha256="{digest}" memory-bytes="134217728" pids="8" cpu-micros="100000"
              request-bytes="4096" response-bytes="4096" boston-dynamics-peer-uid="24003"
              boston-dynamics-frame-bytes="65536" boston-dynamics-route="{key}"/>
          </driver></deployment>"#, hash = "a".repeat(64));
        let parsed = deployment(&xml).unwrap();
        assert_eq!(parsed.drivers[0].attachment.as_ref().unwrap().grant(), route.grant("info"));
        for bad in [
            xml.replace(&profile, ""),
            xml.replace(&profile, r#"boston-dynamics-version="spot-sdk@5.0.1""#),
            xml.replace(&profile, r#"boston-dynamics-version="spot-sdk@99.0.0""#),
            xml.replace(&digest, &"0".repeat(64)),
            xml.replace("boston-dynamics-peer-uid=\"24003\"", ""),
            xml.replace(":call:/", ":publish:/"),
        ] {
            assert!(deployment(&bad).is_err(), "accepted mismatched attachment for {key}");
        }
    }
}
