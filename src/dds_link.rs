//! Passive external DDS network linking and anti-ROS1/ROS2-bypass enforcement.
//!
//! `wros-deployer` permits connecting reviewed WROS VMs strictly to an
//! externally managed DDS network via UDPv4 (`udp-loopback` or `udp-unicast`)
//! or pre-connected RTPS pipes (`rtps-pipe`). Self-controlled deployment,
//! launching, or proxying of legacy ROS1 (`roscore`, `tcpros`, `xmlrpc`,
//! `roslaunch`) or legacy ROS2 host stacks (`ros2-daemon`, `ros1_bridge`,
//! `rmw_host`) and shared-memory DDS bypasses (`/dev/shm`, `shm`, `iceoryx`)
//! are unconditionally refused.

use crate::manifest::Result;
use sha2::{Digest, Sha256};
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::time::{Duration, Instant};

pub const LEGACY_ROS_BYPASS_REFUSED: &str =
    "ANTI-BYPASS BLOCKED: self-controlled deployment or management of legacy ROS1/ROS2 stacks is forbidden (10/10 high risk); wros-deployer only supports linking to an external DDS network via <dds-link>";

pub const SHM_DDS_BYPASS_REFUSED: &str =
    "SECURITY BLOCKED: shared-memory DDS transport is forbidden (no RAMDisk / /dev/shm allowed); use udp-loopback, udp-unicast or rtps-pipe";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DdsTransport {
    UdpLoopback,
    UdpUnicast,
    RtpsPipe,
}

impl DdsTransport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UdpLoopback => "udp-loopback",
            Self::UdpUnicast => "udp-unicast",
            Self::RtpsPipe => "rtps-pipe",
        }
    }

    pub fn parse(value: &str) -> Result<Self> {
        let lower = value.to_ascii_lowercase();
        match lower.as_str() {
            "udp-loopback" => Ok(Self::UdpLoopback),
            "udp-unicast" => Ok(Self::UdpUnicast),
            "rtps-pipe" => Ok(Self::RtpsPipe),
            "tcpros" | "udpros" | "xmlrpc" | "ros1" | "ros1-master" | "ros2" | "ros2-daemon"
            | "roslaunch" | "ros1-bridge" | "ros-bridge" => Err(LEGACY_ROS_BYPASS_REFUSED.into()),
            "shm" | "iceoryx" | "fastdds-shm" | "posix-shm" | "shared-memory" => {
                Err(SHM_DDS_BYPASS_REFUSED.into())
            }
            _ => Err(format!(
                "unsupported DDS link transport {value:?}; expected udp-loopback, udp-unicast or rtps-pipe"
            )),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DdsSecurityMode {
    PlaintextLoopback,
    DdsSecurity {
        governance_sha256: String,
        permissions_sha256: String,
    },
}

impl DdsSecurityMode {
    pub fn label(&self) -> &'static str {
        match self {
            Self::PlaintextLoopback => "plaintext-loopback",
            Self::DdsSecurity { .. } => "dds-security",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DdsLink {
    pub id: String,
    pub vm: String,
    pub domain_id: u16,
    pub transport: DdsTransport,
    pub peer: SocketAddrV4,
    pub security: DdsSecurityMode,
    pub max_datagram_bytes: u32,
    pub rate_limit_hz: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RtpsPacketInfo {
    pub version_major: u8,
    pub version_minor: u8,
    pub guid_prefix: [u8; 12],
    pub submessages: usize,
    pub has_data: bool,
    pub cdr_payload: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DdsExchangeReceipt {
    pub link_id: String,
    pub domain_id: u16,
    pub local_addr: String,
    pub peer_addr: String,
    pub transport: &'static str,
    pub security_mode: &'static str,
    pub tx_bytes: usize,
    pub rx_bytes: usize,
    pub tx_sha256: String,
    pub rx_sha256: String,
    pub peer_guid_prefix_hex: String,
    pub cdr_reply_payload: Vec<u8>,
    pub anti_bypass_verified: bool,
}

pub fn is_forbidden_legacy_tag(tag: &str) -> bool {
    matches!(
        tag,
        "ros1"
            | "ros2"
            | "roscore"
            | "rosmaster"
            | "roslaunch"
            | "rosrun"
            | "ros2-launch"
            | "ros2-run"
            | "ros2-daemon"
            | "ros1-bridge"
            | "ros-bridge"
            | "ros-gateway"
            | "rmw-host"
    )
}

pub fn is_forbidden_legacy_attr(attr_name: &str) -> bool {
    matches!(
        attr_name,
        "ros1-master-uri"
            | "master-uri"
            | "ros-distro"
            | "launch-file"
            | "roslaunch"
            | "ros2-launch"
            | "spawn-daemon"
            | "rmw-implementation"
            | "ros1-bridge"
    )
}

pub fn legacy_cli_flag_request(arg: &str) -> bool {
    let name = arg.split('=').next().unwrap_or(arg);
    name.starts_with("--ros1-")
        || name.starts_with("--ros2-")
        || matches!(
            name,
            "--roscore"
                | "--roslaunch"
                | "--ros2-launch"
                | "--ros1-bridge"
                | "--ros-gateway"
                | "--master-uri"
                | "--ros1-master-uri"
        )
}

fn contains_legacy_ros_token(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    let stem = lower
        .rsplit('/')
        .next()
        .unwrap_or(&lower)
        .trim_end_matches(".elf")
        .trim_end_matches(".so");
    matches!(
        stem,
        "roscore"
            | "rosmaster"
            | "roslaunch"
            | "rosrun"
            | "rosout"
            | "ros2"
            | "ros2_daemon"
            | "ros1_bridge"
            | "ros1-bridge"
            | "parameter_bridge"
            | "dynamic_bridge"
            | "component_container"
            | "component_container_mt"
            | "component_container_isolated"
            | "libroscpp"
            | "librclcpp"
            | "rmw_fastrtps_cpp"
            | "rmw_cyclonedds_cpp"
    ) || stem.starts_with("ros1_")
        || stem.starts_with("ros1-")
        || stem.starts_with("ros2_")
        || stem.starts_with("ros2-")
        || stem.starts_with("roscore")
        || stem.starts_with("roslaunch")
}

pub fn check_driver_not_legacy_ros(id: &str, file: &Path, hardware_id: &str) -> Result<()> {
    let file_name = file.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if contains_legacy_ros_token(id)
        || contains_legacy_ros_token(file_name)
        || contains_legacy_ros_token(hardware_id)
    {
        return Err(LEGACY_ROS_BYPASS_REFUSED.into());
    }
    Ok(())
}

pub fn valid_hex_sha256(value: &str) -> bool {
    value.len() == 64
        && value.bytes().any(|b| b != b'0')
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn parse_peer_addr(raw: &str, transport: DdsTransport) -> Result<SocketAddrV4> {
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("rosrpc://")
        || lower.starts_with("tcpros://")
        || lower.starts_with("xmlrpc://")
    {
        return Err(LEGACY_ROS_BYPASS_REFUSED.into());
    }
    if lower.contains("://") {
        return Err("DDS link peer must be host:port IPv4 address without a URI scheme".into());
    }
    let addr: SocketAddrV4 = raw
        .parse()
        .map_err(|_| format!("invalid IPv4 socket address for DDS peer: {raw:?}"))?;
    let ip = *addr.ip();
    if addr.port() == 0 || ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() {
        return Err(format!(
            "SECURITY BLOCKED: wildcard, broadcast or multicast DDS peer {raw:?} is forbidden; pin an explicit unicast endpoint"
        ));
    }
    if transport == DdsTransport::UdpLoopback && ip != Ipv4Addr::LOCALHOST {
        return Err(format!(
            "udp-loopback requires loopback address 127.0.0.1, got {ip}"
        ));
    }
    Ok(addr)
}

pub fn build_rtps_data_packet(
    guid_prefix: [u8; 12],
    writer_id: [u8; 4],
    reader_id: [u8; 4],
    seq: u64,
    cdr_payload: &[u8],
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64 + cdr_payload.len());
    // RTPS v2.5 header (20 bytes)
    pkt.extend_from_slice(b"RTPS");
    pkt.extend_from_slice(&[2, 5, 0x01, 0x0f]);
    pkt.extend_from_slice(&guid_prefix);

    // Submessage 1: INFO_TS (0x09), flags=0x01 (little-endian), len=8
    pkt.push(0x09);
    pkt.push(0x01);
    pkt.extend_from_slice(&8u16.to_le_bytes());
    pkt.extend_from_slice(&1700000000u32.to_le_bytes());
    pkt.extend_from_slice(&0u32.to_le_bytes());

    // SerializedPayload with CDR_LE encapsulation [0x00, 0x01, 0x00, 0x00]
    let pad = (4 - (cdr_payload.len() % 4)) % 4;
    let body_len = 20 + 4 + cdr_payload.len() + pad;
    pkt.push(0x15); // DATA
    pkt.push(0x05); // Endianness (LE) + DataFlag
    pkt.extend_from_slice(&(body_len as u16).to_le_bytes());
    pkt.extend_from_slice(&[0x00, 0x00]); // extraFlags
    pkt.extend_from_slice(&16u16.to_le_bytes()); // octetsToInlineQos
    pkt.extend_from_slice(&reader_id);
    pkt.extend_from_slice(&writer_id);
    pkt.extend_from_slice(&((seq >> 32) as i32).to_le_bytes());
    pkt.extend_from_slice(&(seq as u32).to_le_bytes());
    // Encapsulation kind CDR_LE
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x00]);
    pkt.extend_from_slice(cdr_payload);
    pkt.resize(pkt.len() + pad, 0);
    pkt
}

pub fn validate_rtps_packet(frame: &[u8], max_bytes: usize) -> Result<RtpsPacketInfo> {
    if frame.is_empty() || frame.len() > max_bytes {
        return Err(format!(
            "RTPS frame length {} exceeds allowed bound (1..={max_bytes})",
            frame.len()
        ));
    }
    if frame.starts_with(b"POST ")
        || frame.starts_with(b"GET ")
        || frame.starts_with(b"HTTP/")
        || frame.windows(8).any(|w| w == b"callerid")
        || frame.windows(9).any(|w| w == b"tcp_nodel")
    {
        return Err(LEGACY_ROS_BYPASS_REFUSED.into());
    }
    if frame.len() < 20 || &frame[0..4] != b"RTPS" || frame[4] != 2 {
        return Err("invalid DDS/RTPS wire frame: expected RTPS v2.x magic header".into());
    }
    let mut guid_prefix = [0u8; 12];
    guid_prefix.copy_from_slice(&frame[8..20]);

    let mut pos = 20usize;
    let mut submessages = 0usize;
    let mut has_data = false;
    let mut cdr_payload = Vec::new();
    while pos < frame.len() {
        if frame.len() - pos < 4 {
            return Err("truncated RTPS submessage header".into());
        }
        let id = frame[pos];
        let flags = frame[pos + 1];
        let little_endian = (flags & 0x01) != 0;
        let len_bytes = [frame[pos + 2], frame[pos + 3]];
        let next_off = if little_endian {
            u16::from_le_bytes(len_bytes)
        } else {
            u16::from_be_bytes(len_bytes)
        } as usize;
        let payload_start = pos + 4;
        let sub_end = if next_off == 0 {
            frame.len()
        } else {
            payload_start
                .checked_add(next_off)
                .ok_or("RTPS submessage length overflow")?
        };
        if sub_end > frame.len() {
            return Err("truncated RTPS submessage body".into());
        }
        if !matches!(
            id,
            0x01 | 0x06 | 0x07 | 0x08 | 0x09 | 0x0c | 0x0d | 0x0e | 0x0f | 0x15 | 0x16
        ) {
            return Err(format!("unknown RTPS submessage ID 0x{id:02x}"));
        }
        if id == 0x15 && (flags & 0x04) != 0 {
            // DATA submessage with SerializedData present
            let body = &frame[payload_start..sub_end];
            if body.len() < 24 {
                return Err("truncated RTPS DATA submessage".into());
            }
            let octets_to_inline_qos = if little_endian {
                u16::from_le_bytes([body[2], body[3]])
            } else {
                u16::from_be_bytes([body[2], body[3]])
            } as usize;
            let mut cursor = 4usize
                .checked_add(octets_to_inline_qos)
                .ok_or("RTPS DATA offset overflow")?;
            if (flags & 0x02) != 0 {
                // InlineQoS parameter list terminated by PID_SENTINEL (0x0001)
                while cursor + 4 <= body.len() {
                    let pid = if little_endian {
                        u16::from_le_bytes([body[cursor], body[cursor + 1]])
                    } else {
                        u16::from_be_bytes([body[cursor], body[cursor + 1]])
                    };
                    let plen = if little_endian {
                        u16::from_le_bytes([body[cursor + 2], body[cursor + 3]])
                    } else {
                        u16::from_be_bytes([body[cursor + 2], body[cursor + 3]])
                    } as usize;
                    cursor = cursor
                        .checked_add(4 + plen)
                        .ok_or("RTPS inline QoS overflow")?;
                    if pid == 0x0001 {
                        break;
                    }
                }
            }
            if cursor + 4 <= body.len() {
                let encap = &body[cursor..cursor + 4];
                if !matches!(encap, [0x00, 0x01, _, _] | [0x00, 0x00, _, _]) {
                    return Err("unsupported RTPS CDR encapsulation scheme".into());
                }
                has_data = true;
                cdr_payload = body[cursor + 4..].to_vec();
            }
        }
        submessages += 1;
        pos = sub_end;
    }
    if submessages == 0 {
        return Err("RTPS frame contains zero valid submessages".into());
    }
    Ok(RtpsPacketInfo {
        version_major: frame[4],
        version_minor: frame[5],
        guid_prefix,
        submessages,
        has_data,
        cdr_payload,
    })
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

pub fn exchange_over_link(
    link: &DdsLink,
    cdr_request: &[u8],
    timeout: impl Into<Option<Duration>>,
) -> Result<DdsExchangeReceipt> {
    if !matches!(link.transport, DdsTransport::UdpLoopback | DdsTransport::UdpUnicast) {
        return Err(format!(
            "live UDP exchange requested on non-UDP link {:?}",
            link.id
        ));
    }
    let bind_ip = if link.peer.ip().is_loopback() {
        Ipv4Addr::LOCALHOST
    } else {
        Ipv4Addr::UNSPECIFIED
    };
    let sock = UdpSocket::bind(SocketAddrV4::new(bind_ip, 0))
        .map_err(|e| format!("DDS UDP bind failed: {e}"))?;
    sock.set_nonblocking(true)
        .map_err(|e| format!("DDS UDP nonblocking failed: {e}"))?;
    sock.connect(link.peer)
        .map_err(|e| format!("DDS UDP connect to {} failed: {e}", link.peer))?;
    let local_addr = sock
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "unknown".into());

    let prefix = [
        0x57,
        0x52,
        0x4f,
        0x53, // "WROS"
        (link.domain_id & 0xff) as u8,
        ((link.domain_id >> 8) & 0xff) as u8,
        0x00,
        0x01,
        0x24,
        0x62,
        0x4c,
        0x7c,
    ];
    let packet = build_rtps_data_packet(
        prefix,
        [0x00, 0x00, 0x01, 0x03],
        [0x00, 0x00, 0x01, 0x04],
        1,
        cdr_request,
    );
    if packet.len() > link.max_datagram_bytes as usize {
        return Err(format!(
            "RTPS request {} bytes exceeds link max-datagram-bytes {}",
            packet.len(),
            link.max_datagram_bytes
        ));
    }
    let sent = sock
        .send(&packet)
        .map_err(|e| format!("DDS UDP send failed: {e}"))?;
    if sent != packet.len() {
        return Err("short UDP datagram write on DDS link".into());
    }

    let mut buf = vec![0u8; link.max_datagram_bytes as usize + 1];
    let deadline = timeout.into().map(|duration| {
        Instant::now().checked_add(duration).ok_or("DDS duration overflow")
    }).transpose()?;
    let rx_len = loop {
        let now = Instant::now();
        if crate::supervisor::stopping() { return Err("DDS exchange cancelled".into()); }
        if deadline.is_some_and(|end| now >= end) {
            return Err(format!(
                "timed out waiting for external DDS peer {} on domain {}",
                link.peer, link.domain_id
            ));
        }
        let rem_ms = deadline.map_or(50, |end| {
            end.saturating_duration_since(now).as_millis().clamp(1, 50) as i32
        });
        let mut pfd = libc::pollfd {
            fd: sock.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("poll on DDS link failed: {err}"));
        }
        if rc == 0 {
            continue;
        }
        if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
            return Err(format!(
                "external DDS peer {} unreachable or rejected UDP datagram",
                link.peer
            ));
        }
        match sock.recv(&mut buf) {
            Ok(n) => break n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(format!("DDS UDP recv from {} failed: {e}", link.peer)),
        }
    };
    let rx_slice = &buf[..rx_len];
    let info = validate_rtps_packet(rx_slice, link.max_datagram_bytes as usize)?;
    if !info.has_data {
        return Err("external DDS reply lacked an RTPS DATA CDR payload".into());
    }
    let peer_guid_prefix_hex = info
        .guid_prefix
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    Ok(DdsExchangeReceipt {
        link_id: link.id.clone(),
        domain_id: link.domain_id,
        local_addr,
        peer_addr: link.peer.to_string(),
        transport: link.transport.as_str(),
        security_mode: link.security.label(),
        tx_bytes: packet.len(),
        rx_bytes: rx_len,
        tx_sha256: sha256_hex(&packet),
        rx_sha256: sha256_hex(rx_slice),
        peer_guid_prefix_hex,
        cdr_reply_payload: info.cdr_payload,
        anti_bypass_verified: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_all_legacy_ros1_ros2_and_shm_bypasses() {
        for transport in ["tcpros", "udpros", "xmlrpc", "ros1", "ros2-daemon", "ros1-bridge"] {
            assert_eq!(
                DdsTransport::parse(transport).unwrap_err(),
                LEGACY_ROS_BYPASS_REFUSED
            );
        }
        for transport in ["shm", "iceoryx", "fastdds-shm", "posix-shm"] {
            assert_eq!(
                DdsTransport::parse(transport).unwrap_err(),
                SHM_DDS_BYPASS_REFUSED
            );
        }
        for raw_peer in [
            "http://127.0.0.1:11311",
            "rosrpc://127.0.0.1:41234",
            "tcpros://127.0.0.1:41234",
        ] {
            assert_eq!(
                parse_peer_addr(raw_peer, DdsTransport::UdpLoopback).unwrap_err(),
                LEGACY_ROS_BYPASS_REFUSED
            );
        }
        for bin in [
            "roscore",
            "roslaunch",
            "/usr/bin/ros2",
            "lib/ros1_bridge.so",
            "component_container_mt",
        ] {
            assert_eq!(
                check_driver_not_legacy_ros("drv", Path::new(bin), "hw").unwrap_err(),
                LEGACY_ROS_BYPASS_REFUSED
            );
        }
        for flag in [
            "--ros1-global-enable",
            "--ros2-single-grant=foo",
            "--roscore",
            "--roslaunch",
            "--ros1-bridge",
        ] {
            assert!(legacy_cli_flag_request(flag), "{flag}");
        }
    }

    #[test]
    fn validates_rtps_25_and_rejects_tcpros_wire_frames() {
        let pkt = build_rtps_data_packet(
            [1; 12],
            [0, 0, 1, 3],
            [0, 0, 1, 4],
            42,
            b"\x04\x00\x00\x00hi\x00\x00",
        );
        let parsed = validate_rtps_packet(&pkt, 4096).unwrap();
        assert_eq!((parsed.version_major, parsed.version_minor), (2, 5));
        assert_eq!(parsed.submessages, 2);
        assert!(parsed.has_data);
        assert!(parsed.cdr_payload.starts_with(b"\x04\x00\x00\x00hi"));

        let tcpros = b"\x20\x00\x00\x00\x14\x00\x00\x00callerid=/rostopic_1";
        assert_eq!(
            validate_rtps_packet(tcpros, 4096).unwrap_err(),
            LEGACY_ROS_BYPASS_REFUSED
        );
        let xmlrpc = b"POST /RPC2 HTTP/1.1\r\nContent-Length: 120\r\n\r\n";
        assert_eq!(
            validate_rtps_packet(xmlrpc, 4096).unwrap_err(),
            LEGACY_ROS_BYPASS_REFUSED
        );
    }
}
