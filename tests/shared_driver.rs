//! Lock membership and budgets only. Real signed VM traffic is exercised by
//! qemu_shared_driver.py under Linux with the production launch boundary.
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use wros_deployer::fast_sha256::sha256_hex;
use wros_deployer::manifest::{bundle::{Bundle, Kind}, deployment, Deployment, Result};
use wros_deployer::state::deployment::Transaction;

struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) { fs::remove_dir_all(&self.0).unwrap(); }
}

impl Fixture {
    fn new() -> Self {
        let parent = std::env::var_os("WROS_TEST_DIRECTORY").map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".tmp"));
        fs::create_dir_all(&parent).unwrap();
        let root = parent.canonicalize().unwrap().join(format!("shared-driver-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        fs::create_dir(root.join("trust")).unwrap();
        fs::write(root.join("trust/app.policy"), b"{}").unwrap();
        Self(root)
    }

    fn prepare(&self, target: &str, extra: &str, provider: u64, generation: u64) -> Result<(Deployment, Transaction)> {
        let root = self.0.join(target);
        fs::create_dir(&root).unwrap();
        let mut objects = String::new();
        for (file, bytes) in [("app.wasm", b"\0asm\x01\0\0\0".as_slice()),
            ("reader", b"reader"), ("contract", b"contract")] {
            fs::write(root.join(file), bytes).unwrap();
            objects += &format!(r#"<object file="{file}" size="{}" sha256="{}"/>"#, bytes.len(), sha256_hex(bytes));
        }
        for vm in ["one", "two"] {
            objects += &format!(r#"<shared-driver driver="sensor" contract-id="read" vm="{vm}" fencing-generation="{generation}"/>"#);
        }
        let lock = format!(r#"<lock version="1">{objects}</lock>"#);
        fs::write(root.join("release.lock"), &lock).unwrap();
        let xml = format!(r#"<deployment id="{target}">
            <lockfile file="release.lock" size="{}" sha256="{}" security-generation="1"/>
            <vm id="one" module="app.wasm" policy="app.policy" sha256="{app}" memory-bytes="67108864" pids="8"/>
            <vm id="two" module="app.wasm" policy="app.policy" sha256="{app}" memory-bytes="67108864" pids="8" {extra}/>
            <vm id="three" module="app.wasm" policy="app.policy" sha256="{app}" memory-bytes="67108864" pids="8"/>
            <driver id="sensor" file="reader" sha256="{}" vendor-version="1" hardware-id="bus" kind="executable">
                <attachment vm="one" alias="state" sandbox="sensor" uid="20201" gid="20201"
                    memory-bytes="{provider}" pids="8" cpu-micros="100000" contract-sha256="{}"/>
            </driver></deployment>"#, lock.len(), sha256_hex(lock.as_bytes()), sha256_hex(b"reader"),
            sha256_hex(b"contract"), app=sha256_hex(b"\0asm\x01\0\0\0"));
        let entry = Path::new("deployment.xml");
        fs::write(root.join(entry), xml).unwrap();
        let dir = File::open(&root).unwrap();
        let mut documents = Bundle::new(&dir);
        let graph = documents.expand(entry, Kind::Deployment)?;
        let mut plan = deployment(&graph.xml)?;
        let mut tx = Transaction::plan(&self.0.join("trust"), &root, &plan, &graph.digest)?;
        tx.prepare(&mut documents, entry, &plan)?;
        tx.bind_driver_readers(&mut plan)?;
        Ok((plan, tx))
    }
}

#[test]
fn shared_readers_require_individual_budgets_and_the_active_contract() {
    let f = Fixture::new();
    let memory = 67108864;
    for (id, attr, provider) in [("smallclient", r#"driver-budget-bytes="1""#, memory),
                                ("smallprovider", "", 400000)] {
        assert!(f.prepare(id, attr, provider, 7).err().unwrap().contains("attachment message buffers"));
    }
    let (plan, mut owner) = f.prepare("owner", "", memory, 7).unwrap();
    let attachment = plan.drivers[0].attachment.as_ref().unwrap();
    assert_eq!(attachment.clients().collect::<Vec<_>>(), ["one", "two"]);
    assert!(!attachment.serves("three"));
    owner.activate().unwrap();
    owner.observe().unwrap();
    assert_eq!(f.prepare("stale", "", memory, 6).err().unwrap(), "E_FENCING_STALE_GENERATION");
    assert!(f.prepare("conflict", "", memory, 7).err().unwrap().contains("busy"));
    assert!(owner.check_attach("three", "read", 7).is_err());
    owner.check_attach("two", "read", 7).unwrap();
    owner.finish(Ok(())).unwrap();
    let (_, mut next) = f.prepare("next", "", memory, 8).unwrap();
    next.activate().unwrap();
    next.observe().unwrap();
    next.finish(Ok(())).unwrap();
}
