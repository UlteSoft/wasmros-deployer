use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use wros_deployer::agibot::{self, EXTRA_PLATFORMS};
use wros_deployer::dds_link::{
    build_rtps_data_packet, check_driver_not_legacy_ros, exchange_over_link,
    legacy_cli_flag_request, parse_peer_addr, validate_rtps_packet, DdsLink, DdsSecurityMode,
    DdsTransport, LEGACY_ROS_BYPASS_REFUSED, SHM_DDS_BYPASS_REFUSED,
};
use wros_deployer::manifest::{
    deployment, recommendations, reviewed_grants, sha256, validate_dds_grants_against_links, Permission,
};
use wros_deployer::policy_audit::{
    collect_security_warnings, dds_link_risk, operation_risk, permission_risk, Risk,
};
use wros_deployer::verdict::Signature;

struct TempBundle {
    root: PathBuf,
}

impl TempBundle {
    fn new(tag: &str) -> Self {
        let base = std::env::temp_dir();
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let pid = std::process::id();
        let root = base.join(format!("wros_dds_test_{tag}_{pid}_{unique}"));
        fs::create_dir_all(&root).unwrap();
        fs::set_permissions(&root, Permissions::from_mode(0o755)).unwrap();
        Self { root }
    }

    fn write(&self, rel: &str, contents: &[u8], mode: u32) -> PathBuf {
        let path = self.root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
            fs::set_permissions(parent, Permissions::from_mode(0o755)).unwrap();
        }
        let mut f = fs::File::create(&path).unwrap();
        f.write_all(contents).unwrap();
        f.flush().unwrap();
        fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
        path
    }
}

impl Drop for TempBundle {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Minimal valid Wasm module: type ()->(), func 0, export "_start", empty body.
fn minimal_wasm_bytes() -> Vec<u8> {
    vec![
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + version 1
        0x01, 0x04, 0x01, 0x60, 0x00, 0x00, // Type section: 1 func ()->()
        0x03, 0x02, 0x01, 0x00, // Function section: 1 func of type 0
        0x07, 0x0a, 0x01, 0x06, b'_', b's', b't', b'a', b'r', b't', 0x00, 0x00, // Export "_start"
        0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b, // Code section: empty body + end
    ]
}

#[test]
fn dds_link_manifest_and_dds_resource_validation() {
    let gov = "a".repeat(64);
    let perm = "b".repeat(64);
    let wasm_dig = "c".repeat(64);
    let drv_dig = "d".repeat(64);
    let xml = format!(
        r#"<deployment id="dds-cell">
  <supervisor memory-bytes="134217728" pids="64" cpu-micros="100000" cpus="0-3" memory-nodes="0"/>
  <driver id="kuka-drv" file="drv.so" sha256="{drv_dig}" vendor-version="kuka-2026.1" kind="executable" hardware-id="iiwa" elf-signer="signer"/>
  <vm id="planner" engine="interpreter" module="planner.wasm" sha256="{wasm_dig}" policy="planner.pol" start-on-boot="true" restart-on-crash="false" memory-bytes="67108864" pids="8" cpu-micros="20000" uid="1001" gid="1001" cpus="0,1" memory-nodes="0"/>
  <vm id="driver_vm" engine="interpreter" module="driver.wasm" sha256="{wasm_dig}" policy="driver.pol" start-on-boot="true" restart-on-crash="false" memory-bytes="67108864" pids="8" cpu-micros="20000" uid="1002" gid="1002" cpus="1,2" memory-nodes="0"/>
  <dds-link id="fastdds_plain" vm="planner" domain-id="42" transport="udp-loopback" peer="127.0.0.1:7400" security-mode="plaintext-loopback" max-datagram-bytes="4096" rate-limit-hz="250"/>
  <dds-link id="fastdds_sec" vm="driver_vm" domain-id="42" transport="udp-unicast" peer="127.0.0.1:7410" security-mode="dds-security" governance-sha256="{gov}" permissions-sha256="{perm}" max-datagram-bytes="8192" rate-limit-hz="500"/>
  <dds-link id="rtps_pipe_link" vm="driver_vm" domain-id="7" transport="rtps-pipe" peer="127.0.0.1:7412" security-mode="dds-security" governance-sha256="{gov}" permissions-sha256="{perm}" max-datagram-bytes="2048" rate-limit-hz="100"/>
</deployment>"#
    );
    let plan = deployment(&xml).expect("valid deployment with three <dds-link> entries");
    assert_eq!(plan.dds_links.len(), 3);
    assert_eq!(plan.dds_links[0].transport, DdsTransport::UdpLoopback);
    assert_eq!(plan.dds_links[1].transport, DdsTransport::UdpUnicast);
    assert_eq!(plan.dds_links[2].transport, DdsTransport::RtpsPipe);
    assert_eq!(dds_link_risk(&plan.dds_links[0]).score(), Some(7));
    assert_eq!(dds_link_risk(&plan.dds_links[1]).score(), Some(6)); // >4096 max datagram

    let recs_xml = r#"<recommendations>
  <dds-resource link="fastdds_plain" type="topic" alias="chatter_pub" target="/chatter" wire-type="std_msgs/msg/String" operation="topic.publish" access="allow"/>
  <dds-resource link="fastdds_plain" type="service" alias="set_bool_cli" target="/set_bool" wire-type="std_srvs/srv/SetBool" operation="service.available" access="allow"/>
  <dds-resource link="fastdds_plain" type="topic" alias="denied_sub" target="/secret" wire-type="std_msgs/msg/String" operation="topic.take" access="deny"/>
</recommendations>"#;
    let rights = recommendations(recs_xml).expect("valid <dds-resource> entries");
    let dds_grants = reviewed_grants(&rights).unwrap();
    assert_eq!(dds_grants["chatter_pub"].binding, "dds-link");
    assert!(matches!(
        Permission::from_key("dds/fastdds_plain/topic/chatter_pub//chatter@std_msgs/msg/String/topic.publish"),
        Some(Permission::DdsOperation { link: "fastdds_plain", kind: "topic", alias: "chatter_pub", target: "/chatter", wire_type: "std_msgs/msg/String", operation: "topic.publish" })
    ));
    validate_dds_grants_against_links("planner", &rights, &plan.dds_links)
        .expect("all dds links belong to planner");

    // Wrong VM referencing another VM's link must be rejected.
    let err = validate_dds_grants_against_links("driver_vm", &rights, &plan.dds_links).unwrap_err();
    assert!(
        err.contains("fastdds_plain") || err.contains("unknown DDS link"),
        "unexpected error: {err}"
    );
}

#[test]
fn hundred_percent_risk_scoring_and_all_security_warnings() {
    // 100% universal ops + resource.observe + data.export + 36 platform codecs
    let ops = include_str!("../protocol/ros-interfaces.txt");
    let mut op_count = 0usize;
    for op in ops.lines().filter(|op| wros_deployer::manifest::known_interface(op)) {
        assert!(matches!(operation_risk(op), Risk::Scored(0..=10, _)), "{op}");
        assert!(matches!(permission_risk(op), Risk::Scored(0..=10, _)), "{op}");
        op_count += 1;
    }
    assert_eq!(op_count, 163 + usize::from(cfg!(feature = "scenario-isolated")));
    for codec in [
        agibot::CODEC,
        agibot::AGILEX_CODEC,
        agibot::BOOSTER_CODEC,
        agibot::BOSTON_DYNAMICS_CODEC,
        agibot::CLEARPATH_CODEC,
        agibot::DEEP_ROBOTICS_CODEC,
        agibot::DOBOT_CODEC,
        agibot::DOOSAN_CODEC,
        agibot::ELEPHANT_CODEC,
        agibot::FANUC_CODEC,
        agibot::FLEXIV_CODEC,
        agibot::FOURIER_CODEC,
        agibot::FRANKA_CODEC,
        agibot::HELLO_ROBOT_CODEC,
        agibot::KINOVA_CODEC,
        agibot::KUKA_CODEC,
    ]
    .into_iter()
    .chain(EXTRA_PLATFORMS.iter().map(|p| p.codec))
    {
        assert!(matches!(permission_risk(codec), Risk::Scored(1, _)), "{codec}");
    }

    // Build two VMs sharing DDS domain 42 and writing to /cmd_vel on overlapping CPUs/NUMA
    let gov = "a".repeat(64);
    let perm = "b".repeat(64);
    let wasm_dig = "c".repeat(64);
    let xml = format!(
        r#"<deployment id="sec-warn-test">
  <vm id="vm_a" engine="interpreter" module="a.wasm" sha256="{wasm_dig}" policy="a.pol" start-on-boot="true" restart-on-crash="false" memory-bytes="67108864" pids="8" cpu-micros="20000" uid="1001" gid="1001" cpus="0,1" memory-nodes="0"/>
  <vm id="vm_b" engine="interpreter" module="b.wasm" sha256="{wasm_dig}" policy="b.pol" start-on-boot="true" restart-on-crash="false" memory-bytes="67108864" pids="8" cpu-micros="20000" uid="1002" gid="1002" cpus="1,2" memory-nodes="0"/>
  <dds-link id="link_a" vm="vm_a" domain-id="42" transport="udp-loopback" peer="127.0.0.1:7420" security-mode="plaintext-loopback" max-datagram-bytes="4096" rate-limit-hz="100"/>
  <dds-link id="link_b" vm="vm_b" domain-id="42" transport="udp-unicast" peer="127.0.0.1:7421" security-mode="dds-security" governance-sha256="{gov}" permissions-sha256="{perm}" max-datagram-bytes="4096" rate-limit-hz="100"/>
</deployment>"#
    );
    let plan = deployment(&xml).unwrap();

    let mut per_vm_rights = BTreeMap::new();
    per_vm_rights.insert(
        "vm_a".to_owned(),
        BTreeMap::from([(
            "dds/link_a/topic/pub_cmd//cmd_vel@geometry_msgs/msg/Twist/topic.publish".to_owned(),
            true,
        )]),
    );
    per_vm_rights.insert(
        "vm_b".to_owned(),
        BTreeMap::from([(
            "dds/link_b/topic/pub_cmd_b//cmd_vel@geometry_msgs/msg/Twist/topic.publish".to_owned(),
            true,
        )]),
    );

    let mut per_vm_warnings = BTreeMap::new();
    per_vm_warnings.insert(
        "vm_a".to_owned(),
        vec![
            "module imports no static import of \"topic.publish\"".to_owned(),
            "interface \"topic.take\" is explicitly denied by recommendations".to_owned(),
        ],
    );

    let mut waivers = BTreeMap::new();
    waivers.insert("vm_a".to_owned(), (wasm_dig.clone(), Signature::Unsigned));

    let warnings =
        collect_security_warnings(&plan, &per_vm_rights, &per_vm_warnings, &waivers);
    let codes: Vec<&str> = warnings.iter().map(|w| w.code).collect();
    for expected in [
        "SEC_WARN_HIGH_RISK_PERMISSION",
        "SEC_WARN_UNUSED_RECOMMENDATION",
        "SEC_WARN_EXPLICIT_DENY_LINKED",
        "SEC_WARN_SIGNATURE_WAIVER",
        "SEC_WARN_DDS_PLAINTEXT_LOOPBACK",
        "SEC_WARN_CROSS_VM_DDS_DOMAIN",
        "SEC_WARN_CROSS_VM_DDS_CONFLICT",
        "SEC_WARN_CPU_NUMA_OVERLAP",
    ] {
        assert!(codes.contains(&expected), "missing {expected} in {codes:?}");
    }
}

#[test]
fn anti_bypass_blocks_all_legacy_ros1_ros2_and_shm_vectors() {
    let wasm_dig = "c".repeat(64);
    let drv_dig = "d".repeat(64);

    // 1. Forbidden legacy XML tags
    for tag in [
        "ros1",
        "ros2",
        "roscore",
        "roslaunch",
        "ros2-daemon",
        "ros1-bridge",
        "ros-gateway",
        "rmw-host",
    ] {
        let xml = format!(
            r#"<deployment id="bad"><{tag}/><vm id="v" engine="interpreter" module="v.wasm" sha256="{wasm_dig}" policy="v.pol" start-on-boot="true" restart-on-crash="false" memory-bytes="67108864" pids="8" cpu-micros="20000" uid="1001" gid="1001"/></deployment>"#
        );
        assert_eq!(deployment(&xml).unwrap_err(), LEGACY_ROS_BYPASS_REFUSED, "tag={tag}");
    }

    // 2. Forbidden legacy XML attributes on deployment children
    for attr_kv in [
        r#"ros1-master-uri="http://127.0.0.1:11311""#,
        r#"master-uri="http://127.0.0.1:11311""#,
        r#"ros-distro="jazzy""#,
        r#"launch-file="bringup.launch.py""#,
        r#"spawn-daemon="yes""#,
        r#"rmw-implementation="rmw_fastrtps_cpp""#,
        r#"ros1-bridge="yes""#,
    ] {
        let xml = format!(
            r#"<deployment id="bad"><vm id="v" engine="interpreter" module="v.wasm" sha256="{wasm_dig}" policy="v.pol" start-on-boot="true" restart-on-crash="false" memory-bytes="67108864" pids="8" cpu-micros="20000" uid="1001" gid="1001" {attr_kv}/></deployment>"#
        );
        assert_eq!(
            deployment(&xml).unwrap_err(),
            LEGACY_ROS_BYPASS_REFUSED,
            "attr={attr_kv}"
        );
    }

    // 3. Forbidden SHM & legacy <dds-link> transports
    for bad_shm in ["shm", "iceoryx", "fastdds-shm", "posix-shm"] {
        let xml = format!(
            r#"<deployment id="bad">
  <vm id="v" engine="interpreter" module="v.wasm" sha256="{wasm_dig}" policy="v.pol" start-on-boot="true" restart-on-crash="false" memory-bytes="67108864" pids="8" cpu-micros="20000" uid="1001" gid="1001"/>
  <dds-link id="l" vm="v" domain-id="0" transport="{bad_shm}" peer="127.0.0.1:7400" security-mode="plaintext-loopback" max-datagram-bytes="4096" rate-limit-hz="100"/>
</deployment>"#
        );
        assert_eq!(deployment(&xml).unwrap_err(), SHM_DDS_BYPASS_REFUSED, "{bad_shm}");
    }
    for bad_legacy in ["tcpros", "udpros", "xmlrpc", "ros1", "ros2-daemon", "ros1-bridge"] {
        let xml = format!(
            r#"<deployment id="bad">
  <vm id="v" engine="interpreter" module="v.wasm" sha256="{wasm_dig}" policy="v.pol" start-on-boot="true" restart-on-crash="false" memory-bytes="67108864" pids="8" cpu-micros="20000" uid="1001" gid="1001"/>
  <dds-link id="l" vm="v" domain-id="0" transport="{bad_legacy}" peer="127.0.0.1:7400" security-mode="plaintext-loopback" max-datagram-bytes="4096" rate-limit-hz="100"/>
</deployment>"#
        );
        assert_eq!(deployment(&xml).unwrap_err(), LEGACY_ROS_BYPASS_REFUSED, "{bad_legacy}");
    }

    // 4. Forbidden legacy <driver> names / binaries
    for bin in ["roscore", "ros2_daemon.so", "ros1_bridge", "librclcpp.so"] {
        let xml = format!(
            r#"<deployment id="bad">
  <driver id="d" file="{bin}" sha256="{drv_dig}" vendor-version="1.0" kind="executable" hardware-id="hw" elf-signer="s"/>
  <vm id="v" engine="interpreter" module="v.wasm" sha256="{wasm_dig}" policy="v.pol" start-on-boot="true" restart-on-crash="false" memory-bytes="67108864" pids="8" cpu-micros="20000" uid="1001" gid="1001"/>
</deployment>"#
        );
        assert_eq!(deployment(&xml).unwrap_err(), LEGACY_ROS_BYPASS_REFUSED, "{bin}");
        assert_eq!(
            check_driver_not_legacy_ros("d", Path::new(bin), "hw").unwrap_err(),
            LEGACY_ROS_BYPASS_REFUSED
        );
    }

    // 5. Forbidden legacy CLI flags & URI schemes
    for flag in [
        "--ros1-master",
        "--ros2-rmw",
        "--roscore",
        "--roslaunch",
        "--ros1-bridge",
        "--master-uri",
    ] {
        assert!(legacy_cli_flag_request(flag), "{flag}");
    }
    assert_eq!(
        parse_peer_addr("tcpros://127.0.0.1:11311", DdsTransport::UdpLoopback).unwrap_err(),
        LEGACY_ROS_BYPASS_REFUSED
    );
}

#[test]
fn rtps_25_loopback_exchange_and_tcpros_rejection() {
    let server = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
    server
        .set_read_timeout(Some(Duration::from_millis(1500)))
        .unwrap();
    let port = server.local_addr().unwrap().port();

    let srv_thread = thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let (n, peer) = server.recv_from(&mut buf).unwrap();
        let req = validate_rtps_packet(&buf[..n], 4096).unwrap();
        assert_eq!((req.version_major, req.version_minor), (2, 5));
        assert!(req.has_data);
        let reply = build_rtps_data_packet(
            [0xaa; 12],
            [0x00, 0x00, 0x01, 0x02],
            [0x00, 0x00, 0x01, 0x07],
            99,
            &req.cdr_payload,
        );
        server.send_to(&reply, peer).unwrap();
    });

    let link = DdsLink {
        id: "loop0".into(),
        vm: "talker".into(),
        domain_id: 11,
        transport: DdsTransport::UdpLoopback,
        peer: SocketAddrV4::new(Ipv4Addr::LOCALHOST, port),
        security: DdsSecurityMode::PlaintextLoopback,
        max_datagram_bytes: 4096,
        rate_limit_hz: 100,
    };
    let receipt = exchange_over_link(&link, b"wros_rtps_ok", Duration::from_millis(1500))
        .expect("RTPS 2.5 UDPv4 loopback exchange");
    srv_thread.join().unwrap();
    assert_eq!(receipt.link_id, "loop0");
    assert_eq!(receipt.domain_id, 11);
    assert_eq!(receipt.cdr_reply_payload, b"wros_rtps_ok");
    assert!(receipt.anti_bypass_verified);

    // Also prove non-RTPS TCPROS response from peer is rejected.
    let bad_server = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
    bad_server
        .set_read_timeout(Some(Duration::from_millis(1500)))
        .unwrap();
    let bad_port = bad_server.local_addr().unwrap().port();
    let bad_thread = thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let (_n, peer) = bad_server.recv_from(&mut buf).unwrap();
        bad_server
            .send_to(b"\x14\x00\x00\x00callerid=/rostopic_bypass", peer)
            .unwrap();
    });
    let mut bad_link = link;
    bad_link.peer = SocketAddrV4::new(Ipv4Addr::LOCALHOST, bad_port);
    let err = exchange_over_link(&bad_link, b"ping", Duration::from_millis(1500)).unwrap_err();
    bad_thread.join().unwrap();
    assert_eq!(err, LEGACY_ROS_BYPASS_REFUSED);
}

#[test]
fn cli_deploy_enforces_confirmation_max_risk_anti_bypass_and_audit_receipt() {
    let deployer = env!("CARGO_BIN_EXE_wros-deployer");
    let workspace = TempBundle::new("cli_deploy");

    let wasm = minimal_wasm_bytes();
    let wasm_path = workspace.write("bundle/talker.wasm", &wasm, 0o444);
    let wasm_sha = sha256(fs::File::open(wasm_path).unwrap()).unwrap();
    workspace.write("trust/talker.pol", b"{}", 0o444);

    // Mock hardened runtime stub placed OUTSIDE bundle/ so protected() accepts it.
    let mock_rt = workspace.write(
        "bin/mock_uwvm2.sh",
        b"#!/bin/sh\nexit 0\n",
        0o755,
    );

    // Reserve the endpoint while building the reviewed configuration.
    let server = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
    server
        .set_read_timeout(Some(Duration::from_millis(2000)))
        .unwrap();
    let port = server.local_addr().unwrap().port();

    workspace.write(
        "bundle/talker.recs.xml",
        br#"<recommendations>
  <dds-resource link="ext_dds" type="topic" alias="chatter" target="/chatter" wire-type="std_msgs/msg/String" operation="topic.describe" access="allow"/>
  <dds-resource link="ext_dds" type="topic" alias="blocked" target="/secret" wire-type="std_msgs/msg/String" operation="topic.take" access="deny"/>
</recommendations>"#,
        0o444,
    );
    let recs = fs::read(workspace.root.join("bundle/talker.recs.xml")).unwrap();
    let lock = format!(
        r#"<lock version="1"><object file="talker.wasm" size="{}" sha256="{wasm_sha}"/><object file="talker.recs.xml" size="{}" sha256="{}"/></lock>"#,
        wasm.len(), recs.len(), wros_deployer::fast_sha256::sha256_hex(&recs)
    );
    workspace.write("bundle/deployment.lock", lock.as_bytes(), 0o444);
    let lock_sha = wros_deployer::fast_sha256::sha256_hex(lock.as_bytes());
    let lock_size = lock.len();
    let dep_xml = format!(
        r#"<deployment id="deploy-e2e">
  <lockfile file="deployment.lock" size="{lock_size}" sha256="{lock_sha}" security-generation="1"/>
  <vm id="talker" engine="interpreter" module="talker.wasm" sha256="{wasm_sha}" policy="talker.pol" recommendations="talker.recs.xml" start-on-boot="true" restart-on-crash="false" memory-bytes="67108864" pids="8" cpu-micros="20000" uid="1001" gid="1001"/>
  <dds-link id="ext_dds" vm="talker" domain-id="15" transport="udp-loopback" peer="127.0.0.1:{port}" security-mode="plaintext-loopback" max-datagram-bytes="4096" rate-limit-hz="100"/>
</deployment>"#
    );
    let dep_path = workspace.write("bundle/deployment.xml", dep_xml.as_bytes(), 0o444);
    let pol_root = workspace.root.join("trust");
    let audit_path = workspace.root.join("deploy-audit.json");

    // 1. Refuses legacy CLI flags
    for bad_flag in [
        "--ros1-master",
        "--ros2-rmw",
        "--enable-ros1-abi-query",
        "--dds-shm-enable",
    ] {
        let out = Command::new(deployer)
            .arg("deploy")
            .arg(&dep_path)
            .arg("--policy-root")
            .arg(&pol_root)
            .arg("--runtime")
            .arg(&mock_rt)
            .arg("--yes")
            .arg(bad_flag)
            .output()
            .unwrap();
        assert!(!out.status.success(), "{bad_flag} must fail");
    }

    // 2. Refuses risk exceeding --max-risk 3 (plaintext-loopback link has risk 7/10)
    let out_risk = Command::new(deployer)
        .arg("deploy")
        .arg(&dep_path)
        .arg("--policy-root")
        .arg(&pol_root)
        .arg("--runtime")
        .arg(&mock_rt)
        .arg("--yes")
        .arg("--max-risk")
        .arg("3")
        .arg("--allow-unsigned")
        .arg(format!("talker={wasm_sha}"))
        .output()
        .unwrap();
    assert!(!out_risk.status.success());
    let risk_err = String::from_utf8_lossy(&out_risk.stderr);
    assert!(
        risk_err.contains("RISK GATE BLOCKED"),
        "expected RISK GATE BLOCKED, got: {risk_err}"
    );

    // 3. Succeeds with --max-risk 8, waiver, live --dds-exchange-payload, and --audit-output
    // Start the existing two-second receive budget only for the approved
    // exchange. Earlier CLI denial checks must not consume its wait time.
    server.set_nonblocking(true).unwrap();
    assert_eq!(
        server.peek_from(&mut [0; 1]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "a rejected deployment must not send a datagram"
    );
    server.set_nonblocking(false).unwrap();
    let srv_thread = thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let (n, peer) = server.recv_from(&mut buf).unwrap();
        let req = validate_rtps_packet(&buf[..n], 4096).unwrap();
        let reply = build_rtps_data_packet(
            [0x55; 12],
            [0x00, 0x00, 0x02, 0x03],
            [0x00, 0x00, 0x02, 0x04],
            1,
            &req.cdr_payload,
        );
        server.send_to(&reply, peer).unwrap();
    });
    let out_ok = Command::new(deployer)
        .arg("deploy")
        .arg(&dep_path)
        .arg("--policy-root")
        .arg(&pol_root)
        .arg("--runtime")
        .arg(&mock_rt)
        .arg("--yes")
        .arg("--max-risk")
        .arg("8")
        .arg("--allow-unsigned")
        .arg(format!("talker={wasm_sha}"))
        .arg("--dds-exchange-payload")
        .arg("77726f73")
        .arg("--audit-output")
        .arg(&audit_path)
        .output()
        .unwrap();
    srv_thread.join().unwrap();

    let stdout_ok = String::from_utf8_lossy(&out_ok.stdout);
    let stderr_ok = String::from_utf8_lossy(&out_ok.stderr);
    assert!(
        out_ok.status.success(),
        "deploy should pass:\nSTDOUT:\n{stdout_ok}\nSTDERR:\n{stderr_ok}"
    );
    assert!(stdout_ok.contains("PASS wros-deployer deploy"), "{stdout_ok}");
    assert!(stderr_ok.contains("SEC_WARN_SIGNATURE_WAIVER"), "{stderr_ok}");
    assert!(
        stderr_ok.contains("SEC_WARN_DDS_PLAINTEXT_LOOPBACK"),
        "{stderr_ok}"
    );

    let audit_raw = fs::read_to_string(&audit_path).unwrap();
    assert!(audit_raw.contains("\"anti_ros1_ros2_bypass\": true"), "{audit_raw}");
    assert!(audit_raw.contains("\"dds_link_only\": true"), "{audit_raw}");
    assert!(audit_raw.contains("\"unassessed_count\": 0"), "{audit_raw}");
    assert!(audit_raw.contains("\"raw_uwvm_warning_absent\": true"), "{audit_raw}");
    assert!(audit_raw.contains("\"anti_bypass_verified\": true"), "{audit_raw}");
    assert!(audit_raw.contains("\"schema\": \"wros-deploy/2\""));
    assert!(audit_raw.contains("\"deployer_attestation_enforced\": false"));
    let first = audit_raw.lines().find(|line| line.contains("\"attempt_id\"")).unwrap();
    let rejected = Command::new(deployer)
        .arg("deploy").arg(&dep_path).arg("--audit-output").arg(&audit_path)
        .arg("--policy-root").arg(&pol_root).arg("--runtime").arg(&mock_rt)
        .args(["--yes", "--max-risk", "3", "--allow-unsigned"])
        .arg(format!("talker={wasm_sha}")).output().unwrap();
    assert!(!rejected.status.success());
    let failed = fs::read_to_string(&audit_path).unwrap();
    assert!(failed.contains("\"status\": \"FAIL\"") && failed.contains("RISK GATE BLOCKED"), "{failed}");
    assert!(!failed.contains(first) && !failed.contains("\"PASS\""));
    let invalid = Command::new(deployer)
        .arg("deploy").arg(&dep_path).arg("--audit-output").arg(&audit_path)
        .arg("--invalid-parameter").output().unwrap();
    assert!(!invalid.status.success());
    let parsing = fs::read_to_string(&audit_path).unwrap();
    assert!(parsing.contains("\"stage\": \"arguments\"") && parsing.contains("\"status\": \"FAIL\""));
    assert_ne!(parsing,failed);

    // A changed rights file fails the offline lock before approval can run.
    let command = || {
        let mut cmd = Command::new(deployer);
        cmd.arg("deploy").arg(&dep_path)
           .arg("--policy-root").arg(&pol_root)
           .arg("--runtime").arg(&mock_rt)
           .args(["--max-risk","8","--allow-unsigned"])
           .arg(format!("talker={wasm_sha}"));
        cmd
    };
    let preview = command().arg("--print-approval").output().unwrap();
    assert!(preview.status.success(), "{}", String::from_utf8_lossy(&preview.stderr));
    let stdout = String::from_utf8(preview.stdout).unwrap();
    let pin = stdout.lines().find_map(|s| s.strip_prefix("APPROVAL ")).unwrap();
    let rights = dep_path.with_file_name("talker.recs.xml");
    let reduced = fs::read_to_string(&rights).unwrap().replace("access=\"allow\"", "access=\"deny\"");
    fs::remove_file(&rights).unwrap();
    workspace.write("bundle/talker.recs.xml", reduced.as_bytes(), 0o444);
    let stale = command().args(["--confirm-manifest", pin])
        .arg("--audit-output").arg(&audit_path).output().unwrap();
    assert!(!stale.status.success());
    let reason = fs::read_to_string(&audit_path).unwrap();
    assert!(reason.contains("E_BUNDLE_INCOMPLETE") && reason.contains("\"stage\": \"preflight\""), "{reason}");

    // Restore the locked bundle and change only the external signing policy.
    // Its new digest must invalidate the original approval independently.
    fs::remove_file(&rights).unwrap();
    workspace.write("bundle/talker.recs.xml", &recs, 0o444);
    fs::remove_file(pol_root.join("talker.pol")).unwrap();
    workspace.write("trust/talker.pol", b"{ }", 0o444);
    let drift = command().args(["--confirm-manifest", pin])
        .arg("--audit-output").arg(&audit_path).output().unwrap();
    assert!(!drift.status.success());
    let reason = fs::read_to_string(&audit_path).unwrap();
    assert!(reason.contains("confirmation mismatch") && reason.contains("\"stage\": \"approval\""), "{reason}");

    let other = workspace.write("keep.json", b"unrelated file", 0o600);
    let reject = command().arg("--yes").arg("--audit-output").arg(&other).output().unwrap();
    assert!(!reject.status.success());
    assert_eq!(fs::read(&other).unwrap(), b"unrelated file");
}
