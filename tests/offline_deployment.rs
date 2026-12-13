use std::fs::{self, File};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use wros_deployer::fast_sha256::sha256_hex;
use wros_deployer::manifest::{
    bundle::{Bundle, Kind},
    deployment, Result,
};
use wros_deployer::state::deployment::Transaction;

const WASM: &[u8] = b"\0asm\x01\0\0\0";

struct Fixture(PathBuf);

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn pin(kind: &str, file: &str, bytes: &[u8]) -> String {
    format!(
        r#"<{kind} file="{file}" size="{}" sha256="{}"/>"#,
        bytes.len(),
        sha256_hex(bytes)
    )
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "offline-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        for dir in ["bundle", "policies"] {
            fs::create_dir(root.join(dir)).unwrap();
        }
        fs::write(root.join("policies/main.pol"), b"{}").unwrap();
        fs::write(root.join("bundle/main.wasm"), WASM).unwrap();
        fs::write(root.join("bundle/proof"), b"proof").unwrap();
        fs::write(root.join("bundle/roots"), b"roots").unwrap();
        let f = Self(root);
        f.runtime("#!/bin/sh\nexit 0\n");
        f.release("cell", 4, None);
        f
    }

    fn runtime(&self, script: &str) {
        let path = self.0.join("runtime");
        fs::write(&path, script).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn release(&self, target: &str, security: u64, shared: Option<(u64, u64)>) -> String {
        let mut entries = pin("object", "main.wasm", WASM)
            + &pin("signature", "proof", b"proof")
            + &pin("trust", "roots", b"roots");
        let vm = |id: &str| {
            format!(
                r#"<vm id="{id}" engine="interpreter" module="main.wasm" sha256="{}" policy="main.pol" memory-bytes="67108864" pids="8"/>"#,
                sha256_hex(WASM)
            )
        };
        let mut body = vm("a");
        if let Some((a, b)) = shared {
            fs::write(self.0.join("bundle/device"), b"device").unwrap();
            body += &vm("b");
            body += &format!(
                r#"<driver id="sensor" file="device" sha256="{}" vendor-version="1" hardware-id="bus" kind="executable"/>"#,
                sha256_hex(b"device")
            );
            entries += &pin("object", "device", b"device");
            for (vm, generation) in [("a", a), ("b", b)] {
                entries += &format!(
                    r#"<shared-driver driver="sensor" contract-id="shared" vm="{vm}" fencing-generation="{generation}"/>"#
                );
            }
        }
        self.write_release(target, security, &body, &entries)
    }

    fn write_release(&self, target: &str, security: u64, body: &str, entries: &str) -> String {
        let lock = format!(r#"<lock version="1">{entries}</lock>"#);
        fs::write(self.0.join("bundle/release.lock"), &lock).unwrap();
        let xml = format!(
            r#"<deployment id="{target}"><lockfile file="release.lock" sha256="{}" size="{}" security-generation="{security}"/>{body}</deployment>"#,
            sha256_hex(lock.as_bytes()),
            lock.len()
        );
        fs::write(self.0.join("bundle/deployment.xml"), &xml).unwrap();
        sha256_hex(xml.as_bytes())
    }

    fn deploy(&self) -> Output {
        Command::new(env!("CARGO_BIN_EXE_wros-deployer"))
            .arg("deploy")
            .arg(self.0.join("bundle/deployment.xml"))
            .arg("--policy-root")
            .arg(self.0.join("policies"))
            .arg("--runtime")
            .arg(self.0.join("runtime"))
            .args(["--yes", "--allow-unsigned", &format!("a={}", sha256_hex(WASM))])
            .output()
            .unwrap()
    }

    fn error(&self, expected: &str) {
        let output = self.deploy();
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            stderr.lines().last().unwrap(),
            format!("wros-deployer: {expected}"),
            "{stderr}"
        );
    }

    fn state(&self, key: &str) -> String {
        fs::read_to_string(self.0.join(format!("policies/.wros-deployments/{key}.xml"))).unwrap()
    }

    fn transact(&self, action: impl FnOnce(&mut Transaction) -> Result<()>) -> Result<()> {
        let root = self.0.join("bundle");
        let dir = File::open(&root).unwrap();
        let mut documents = Bundle::new(&dir);
        let entry = Path::new("deployment.xml");
        let graph = documents.expand(entry, Kind::Deployment)?;
        let plan = deployment(&graph.xml)?;
        let mut tx = Transaction::plan(&self.0.join("policies"), &root, &plan, &graph.digest)?;
        let result = tx
            .prepare(&mut documents, entry, &plan)
            .and_then(|_| action(&mut tx));
        tx.finish(result)
    }
}

#[test]
fn missing_corrupt_aliased_or_unlocked_inputs_fail_before_execution() {
    let f = Fixture::new();
    for name in ["main.wasm", "proof", "roots", "release.lock", "deployment.xml"] {
        let file = f.0.join("bundle").join(name);
        let bytes = fs::read(&file).unwrap();
        fs::remove_file(&file).unwrap();
        f.error("E_BUNDLE_INCOMPLETE");
        fs::write(&file, &bytes[..bytes.len() - 1]).unwrap();
        f.error("E_BUNDLE_INCOMPLETE");
        fs::write(&file, vec![b'x'; bytes.len()]).unwrap();
        f.error("E_BUNDLE_INCOMPLETE");
        fs::write(file, bytes).unwrap();
    }
    let path = f.0.join("bundle/main.wasm");
    let external = f.0.join("outside");
    fs::rename(&path, &external).unwrap();
    symlink(&external, &path).unwrap();
    f.error("E_BUNDLE_INCOMPLETE");
    fs::remove_file(&path).unwrap();
    fs::rename(external, path).unwrap();
    let vm = format!(
        r#"<vm id="a" module="main.wasm" sha256="{}" policy="main.pol" memory-bytes="65536" pids="4"/>"#,
        sha256_hex(WASM)
    );
    for entries in [
        String::new(),
        pin("object", "main.wasm", WASM).replace("size=\"8\"", "size=\"9\""),
        pin("object", "main.wasm", WASM) + &pin("trust", "../outside", WASM),
        pin("object", "main.wasm", WASM) + &pin("signature", "https://invalid/proof", b"proof"),
    ] {
        f.write_release("cell", 4, &vm, &entries);
        f.error("E_BUNDLE_INCOMPLETE");
    }
    fs::write(
        f.0.join("bundle/deployment.xml"),
        format!(r#"<deployment id="cell">{vm}</deployment>"#),
    )
    .unwrap();
    f.error("E_BUNDLE_INCOMPLETE");
}

#[test]
fn admission_requires_the_whole_xml_graph_and_protected_trust() {
    let f = Fixture::new();
    let body = format!(
        r#"<vm id="a" engine="interpreter" module="main.wasm" module-id="demo" sha256="{}" recommendations="rights.xml" policy="main.pol" memory-bytes="67108864" pids="8"/>"#,
        sha256_hex(WASM)
    );
    let rights = br#"<recommendations><include file="common.xml"/></recommendations>"#;
    let common = b"<recommendations/>";
    fs::write(f.0.join("bundle/rights.xml"), rights).unwrap();
    fs::write(f.0.join("bundle/common.xml"), common).unwrap();
    let entries = pin("object", "main.wasm", WASM) + &pin("object", "rights.xml", rights);
    f.write_release("cell", 4, &body, &entries);
    f.error("E_BUNDLE_INCOMPLETE");
    let entries = entries + &pin("object", "common.xml", common) + &pin("signature", "proof", b"proof");
    f.write_release("cell", 4, &body, &entries);
    let signature = f.0.join("policies/detached");
    let policy = f.0.join("policies/main.pol");
    fs::write(
        &policy,
        format!(
            "module_detached=demo|{}|{}\n",
            sha256_hex(b"proof"),
            signature.display()
        ),
    )
    .unwrap();
    f.error("E_BUNDLE_INCOMPLETE");
    fs::write(&signature, b"other").unwrap();
    f.error("E_BUNDLE_INCOMPLETE");
    fs::write(&signature, b"proof").unwrap();
    assert_eq!(
        f.transact(|tx| {
            fs::write(f.0.join("bundle/common.xml"), b"<recommendations />").unwrap();
            tx.activate()
        })
        .unwrap_err(),
        "E_BUNDLE_INCOMPLETE"
    );
    fs::write(f.0.join("bundle/common.xml"), common).unwrap();
    fs::remove_file(policy).unwrap();
    f.error("E_BUNDLE_INCOMPLETE");
}

#[test]
fn cli_commits_only_after_observation_and_recovers_each_failed_stage() {
    let f = Fixture::new();
    let first = f.release("cell", 4, None);
    let output = f.deploy();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let state = f.state("target-cell");
    let doc = roxmltree::Document::parse(&state).unwrap();
    let stages = doc
        .descendants()
        .filter(|n| n.has_tag_name("transition"))
        .map(|n| {
            assert_eq!(n.attribute("bundle_digest"), Some(first.as_str()));
            assert_eq!(n.attribute("outcome"), Some("success"));
            assert!(n.attribute("timestamp_ms").unwrap().parse::<u64>().unwrap() > 0);
            n.attribute("stage").unwrap()
        })
        .collect::<Vec<_>>();
    assert_eq!(
        stages,
        ["plan", "prepare", "validate", "activate", "observe", "commit"]
    );
    f.release("cell", 3, None);
    f.error("E_SECURITY_ROLLBACK");
    for (stage, script) in [
        ("validate", None),
        ("activate", Some("#!/no/such/runtime\n")),
        ("observe", Some("#!/bin/sh\nexit 7\n")),
    ] {
        if let Some(script) = script {
            f.release("cell", 9, None);
            f.runtime(script);
            assert!(!f.deploy().status.success());
        }
        let state = f.state("target-cell");
        let doc = roxmltree::Document::parse(&state).unwrap();
        assert_eq!(doc.root_element().attribute("active_generation"), Some("1"));
        assert_eq!(doc.root_element().attribute("committed_generation"), Some("1"));
        let receipt = doc.descendants().find(|n| n.has_tag_name("recovery")).unwrap();
        assert_eq!(receipt.attribute("restored_bundle_digest"), Some(first.as_str()));
        assert_eq!(receipt.attribute("failed_stage"), Some(stage));
        assert_eq!(
            receipt.prev_sibling_element().unwrap().attribute("stage"),
            Some("recover")
        );
    }
    f.runtime("#!/bin/sh\nexit 0\n");
    f.release("cell", 4, None);
    assert!(
        f.deploy().status.success(),
        "failed attempt must not raise security floor"
    );
    assert!(f.state("target-cell").contains("committed_generation=\"2\""));
    f.release("cell", 9, None);
    assert!(f.deploy().status.success());
    f.release("cell", 4, None);
    f.error("E_SECURITY_ROLLBACK");
    f.release("other", 1, None);
    assert!(f.deploy().status.success());
}

#[test]
fn contract_fences_cover_all_vms_and_survive_recovery_and_target_changes() {
    let f = Fixture::new();
    f.release("cell", 5, Some((10, 10)));
    f.transact(|tx| {
        tx.activate()?;
        for vm in ["a", "b"] {
            tx.check_attach(vm, "shared", 10)?;
            assert_eq!(
                tx.check_attach(vm, "shared", 9).unwrap_err(),
                "E_FENCING_STALE_GENERATION"
            );
        }
        assert!(tx.check_attach("unlisted", "shared", 10).is_err());
        f.release("other", 1, Some((9, 9)));
        f.error("E_FENCING_STALE_GENERATION");
        tx.observe()
    })
    .unwrap();
    f.release("cell", 6, Some((11, 11)));
    assert_eq!(
        f.transact(|tx| {
            tx.activate()?;
            Err("provider failed".into())
        })
        .unwrap_err(),
        "provider failed"
    );
    for pair in [(10, 10), (11, 10)] {
        f.release("other", 1, Some(pair));
        assert_eq!(
            f.transact(|_| panic!("stale client admitted")).unwrap_err(),
            "E_FENCING_STALE_GENERATION"
        );
    }
    f.release("other", 1, Some((11, 11)));
    f.transact(|tx| {
        tx.activate()?;
        tx.observe()
    })
    .unwrap();
    fs::remove_file(f.0.join("policies/.wros-deployments/contract-shared.xml")).unwrap();
    assert!(f.transact(|_| panic!("lost fence admitted")).is_err());
}

#[test]
fn changed_material_and_interrupted_activation_cannot_replace_committed_point() {
    let f = Fixture::new();
    f.transact(|tx| {
        tx.activate()?;
        tx.observe()
    })
    .unwrap();
    assert_eq!(
        f.transact(|tx| {
            fs::write(f.0.join("bundle/proof"), b"other").unwrap();
            tx.activate()
        })
        .unwrap_err(),
        "E_BUNDLE_INCOMPLETE"
    );
    fs::write(f.0.join("bundle/proof"), b"proof").unwrap();
    f.release("cell", 8, None);
    let root = f.0.join("bundle");
    let dir = File::open(&root).unwrap();
    let mut documents = Bundle::new(&dir);
    let entry = Path::new("deployment.xml");
    let graph = documents.expand(entry, Kind::Deployment).unwrap();
    let plan = deployment(&graph.xml).unwrap();
    let mut tx = Transaction::plan(&f.0.join("policies"), &root, &plan, &graph.digest).unwrap();
    tx.prepare(&mut documents, entry, &plan).unwrap();
    tx.activate().unwrap();
    tx.observe().unwrap();
    assert!(f.state("target-cell").contains("active_generation=\"2\""));
    assert!(Transaction::plan(&f.0.join("policies"), &root, &plan, &graph.digest).is_err());
    drop(tx); // No completion hook, as after loss of the manager process.
    f.release("cell", 4, None);
    f.transact(|tx| {
        tx.activate()?;
        tx.observe()
    })
    .unwrap();
    let prior = f.state("receipt-cell-3");
    assert!(prior.contains("reason=\"interrupted\""));
    assert!(prior.contains("restored_generation=\"1\""));
    assert!(
        f.transact(|tx| tx.activate()).is_err(),
        "must not skip observation"
    );
    assert!(f.state("target-cell").contains("committed_generation=\"2\""));
    fs::write(
        f.0.join("policies/.wros-deployments/target-cell.xml"),
        b"truncated",
    )
    .unwrap();
    assert!(f.transact(|_| panic!("corrupt state accepted")).is_err());
}
