#!/usr/bin/env python3
"""Exercise one signed read-only provider and two signed VM clients in a disposable Linux guest."""
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET

from qemu_supervisor import build_review_terminal, digest, pack
from support.offline_lock import write_lock
from vendor_unitree_qemu import (CLOCK_INTERFACES, DRIVER_INTERFACES, certificate_authority,
                                 run, sign_controller, stage_binary, stage_libraries)

TESTS = Path(__file__).resolve().parent
SUPPORT = TESTS / "support"


def binaries(args, root):
    bundle = root / "bundle"
    wasm = args.output / "reader.wasm"
    elf = args.output / "sensor"
    run(["wat2wasm", SUPPORT / "shared_reader.wat", "-o", wasm])
    ssl = args.openssl_root
    tls = (["-isystem", ssl / "include", ssl / "libssl.a", ssl / "libcrypto.a"] if ssl
           else ["-lssl", "-lcrypto"])
    run([args.cxx, "-std=c++23", "-O2", "-pthread", "-DUWVM_ROS_ATTACHMENT_OPENSSL",
         "-I", args.vm_source / "src", "-isystem", args.vm_source / "third-parties/fast_io/include",
         SUPPORT / "shared_sensor.cpp", *tls, "-ldl", "-o", elf])
    stage_libraries(root / "sandboxes/sensor", elf, ())
    with tempfile.TemporaryDirectory(dir=args.output) as private:
        scratch = Path(private)
        authority = certificate_authority(args.vm_source, scratch / "authority", "sensor")
        sign_controller(args.cosign, scratch, authority, wasm, bundle / "reader.wasm")
        run([args.sign_file, "sha384", authority["key"], authority["certificate"], elf, bundle / "sensor"])
        for role in ("root", "certificate"):
            path = root / "trust" / (role + ".pem")
            shutil.copyfile(authority[role], path)
            path.chmod(0o644)
    for source, name in [(args.vm, "uwvm2-ros"), (args.cosign, "cosign"),
                         (args.deployer, "wros-deployer"), (args.busybox, "busybox")]:
        stage_binary(root, source, name)
    build_review_terminal(root)
    for app in ("sh", "cat", "chmod", "chown", "grep", "mkdir", "mount", "poweroff", "sleep", "tail"):
        (root / "bin" / app).symlink_to("busybox")
    shutil.copyfile(TESTS / "qemu_shared_driver_guest.sh", root / "init")
    (root / "init").chmod(0o755)


def deployments(bundle):
    rights = ET.Element("recommendations")
    for name in (*DRIVER_INTERFACES, *CLOCK_INTERFACES):
        ET.SubElement(rights, "interface", name=name, expose="allow")
    for name in CLOCK_INTERFACES:
        ET.SubElement(rights, "local-resource", type="clock.steady", alias="steady", operation=name, access="allow")
    ET.ElementTree(rights).write(bundle / "no-read.xml")
    ET.SubElement(rights, "driver-resource", alias="sensor", operation="buffer.read", access="allow")
    ET.ElementTree(rights).write(bundle / "rights.xml")
    (bundle / "sensor.contract").write_bytes(
        b"virtual monotonic sensor v1, buffer.read, u64le request [1,0,16], result [tick_ns, source_pid]\n")
    for target in ("owner", "denied", "stale", "exclusive"):
        xml = ET.Element("deployment", id=target)
        roles = ("one",) if target == "exclusive" else ("one", "two")
        base = 24100 if target == "owner" else 24200
        files = ["reader.wasm", "sensor", "sensor.contract"]
        for index, vm in enumerate(roles, 1):
            permissions = "no-read.xml" if target == "denied" and vm == "two" else "rights.xml"
            files.append(permissions)
            identity = str(base + index)
            ET.SubElement(xml, "vm", id=vm, module="reader.wasm", policy="admission.policy",
                          engine="interpreter", sha256=digest(bundle / "reader.wasm"), recommendations=permissions,
                          uid=identity, gid=identity, pids="16",
                          **{"vm-policy": identity + ".policy", "memory-bytes": "536870912"})
        driver = ET.SubElement(xml, "driver", id="sensor", file="sensor", kind="executable",
                               sha256=digest(bundle / "sensor"), **{"vendor-version": "1",
                               "hardware-id": "virtual-tick", "elf-signer": "certificate.pem"})
        ET.SubElement(driver, "attachment", vm="one", alias="sensor", sandbox="sensor", pids="8",
                      uid=str(base + 3), gid=str(base + 3), **{"contract-sha256": digest(bundle / "sensor.contract"),
                      "memory-bytes": "134217728", "cpu-micros": "100000", "request-millis": "180000",
                      "request-bytes": "24", "response-bytes": "24"})
        path = bundle / (target + ".xml")
        ET.ElementTree(xml).write(path)
        write_lock(path, files)
        if target != "exclusive":
            lock = path.with_suffix(".lock")
            entries = ET.parse(lock)
            for vm in roles:
                ET.SubElement(entries.getroot(), "shared-driver", driver="sensor", vm=vm,
                              **{"contract-id": "other" if target == "denied" else "sample",
                                 "fencing-generation": "6" if target == "stale" else "7"})
            entries.write(lock)
            bound = ET.parse(path)
            bound.getroot().find("lockfile").attrib.update(sha256=digest(lock), size=str(lock.stat().st_size))
            bound.write(path)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("vm", "vm-source", "cosign", "deployer", "sign-file", "kernel", "bios",
                 "firmware-directory", "output"):
        parser.add_argument("--" + name, type=lambda s: Path(s).resolve(), required=True)
    parser.add_argument("--qemu", required=True, type=lambda s: Path(s).absolute())
    parser.add_argument("--accelerator", choices=("tcg", "kvm"), default="tcg")
    parser.add_argument("--busybox", type=Path, default=Path("/bin/busybox"))
    parser.add_argument("--cxx", default="c++")
    parser.add_argument("--openssl-root", type=Path)
    args = parser.parse_args()
    if not args.output.is_relative_to(TESTS.parent / ".tmp"):
        parser.error("choose a new test directory in the deployer's .tmp")
    os.umask(0o077)
    args.output.mkdir(parents=True)
    for key in ("TMPDIR", "TMP", "TEMP"):
        os.environ[key] = str(args.output)
    root = args.output / "root"
    for name in ("bin", "proc", "sys", "dev", "tmp", "run", "bundle", "trust", "sandboxes/sensor/proc"):
        (root / name).mkdir(parents=True)
    binaries(args, root)
    deployments(root / "bundle")
    initramfs = args.output / "guest.cpio.gz"
    pack(root, initramfs)
    cpu = (["-accel", "kvm", "-cpu", "host"] if args.accelerator == "kvm"
           else ["-accel", "tcg,thread=multi", "-cpu", "max"])
    command = [args.qemu, "-nodefaults", "-machine", "q35", *cpu, "-m", "4096", "-smp", "4",
               "-display", "none", "-serial", "stdio", "-monitor", "none", "-nic", "none", "-no-reboot",
               "-bios", args.bios, "-L", args.firmware_directory, "-kernel", args.kernel, "-initrd", initramfs,
               "-append", "console=ttyS0 quiet panic=-1 rdinit=/init cgroup_no_v1=all"]
    log = args.output / "guest.log"
    with log.open("xb") as out:
        subprocess.run(command, stdout=out, stderr=subprocess.STDOUT, timeout=480, check=True)
    evidence = log.read_text(errors="replace").splitlines()
    if "SHARED_SENSOR_COMPLETE" not in evidence or any("SHARED_SENSOR_FAILED" in row for row in evidence):
        raise RuntimeError(f"shared driver guest did not complete, inspect {log}")
    samples = re.findall(r"SAMPLE peer=(\d+) seq=1 source=(\d+) tick=(\d+)", "\n".join(evidence))
    if len(samples) != 8:
        raise RuntimeError(f"missing first samples in {log}")
    for one, two in zip(samples[::2], samples[1::2]):
        if one[0] == two[0] or one[1:] != two[1:]:
            raise RuntimeError(f"two clients did not receive the same sensor sample in {log}")
    for case in ("conflicts", "release", "disconnect", "last-disconnect", "reacquire"):
        marker = f"CASE shared-driver-{case} PASS"
        if evidence.count(marker) != 1:
            raise RuntimeError(f"missing or duplicate {marker} in {log}")
        print(marker)


if __name__ == "__main__":
    main()
