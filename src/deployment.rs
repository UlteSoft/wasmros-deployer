//! Deployment generations are independent of the supervisor's per-process
//! retry counters. A target lock spans admission through drain. Contract locks
//! span the same interval, including every provider bootstrap.
use super::{open_at, open_directory, private, publish};
use crate::fast_sha256::sha256_hex;
use crate::manifest::{
    bundle::Bundle,
    offline::{self, Closure},
    Deployment, Result,
};
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fmt::Write;
use std::fs::{DirBuilder, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const E_SECURITY_ROLLBACK: &str = "E_SECURITY_ROLLBACK";
pub const E_FENCING_STALE_GENERATION: &str = "E_FENCING_STALE_GENERATION";
const INVALID: &str = "invalid durable deployment state";
const STAGES: [&str; 6] = ["plan", "prepare", "validate", "activate", "observe", "commit"];

fn timestamp() -> Result<u64> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?;
    elapsed
        .as_millis()
        .try_into()
        .map_err(|_| "invalid timestamp".into())
}

fn lock(dir: &File, key: &str) -> Result<File> {
    let name = CString::new(format!("{key}.lock")).map_err(|_| INVALID)?;
    let fd = open_at(dir, &name, libc::O_RDWR | libc::O_CREAT).map_err(|e| e.to_string())?;
    private(&fd, false)?;
    if unsafe { libc::flock(fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(format!(
            "host identity or device is busy: deployment resource {key}"
        ));
    }
    // An initialized lock must never outlive its high-water record. A lost
    // snapshot is not a first deployment, even after a process restart.
    if fd.metadata().map_err(|e| e.to_string())?.len() != 0 && read(dir, key)?.is_none() {
        return Err(INVALID.into());
    }
    Ok(fd)
}

fn initialized(lock: &File) -> Result<()> {
    if lock.metadata().map_err(|e| e.to_string())?.len() == 0 {
        lock.set_len(1)
            .and_then(|_| lock.sync_all())
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn save(dir: &File, key: &str, xml: &str) -> Result<()> {
    let name = CString::new(format!("{key}.xml")).map_err(|_| INVALID)?;
    let record = format!("{xml}\n<!--{}-->\n", sha256_hex(xml.as_bytes()));
    publish(dir, &name, record.as_bytes())
}

fn read(dir: &File, key: &str) -> Result<Option<String>> {
    let name = CString::new(format!("{key}.xml")).map_err(|_| INVALID)?;
    let file = match open_at(dir, &name, libc::O_RDONLY) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    private(&file, false)?;
    let value = crate::manifest::xml_contents(file)?;
    let (xml, tail) = value.rsplit_once("\n<!--").ok_or(INVALID)?;
    if tail.strip_suffix("-->\n") != Some(&sha256_hex(xml.as_bytes())) {
        return Err(INVALID.into());
    }
    Ok(Some(xml.into()))
}

fn number(node: roxmltree::Node, field: &str) -> Result<u64> {
    node.attribute(field)
        .and_then(|v| v.parse().ok())
        .ok_or(INVALID.into())
}

#[derive(Clone, Default)]
struct Generation {
    generation: u64,
    digest: String,
    security: u64,
}

impl Generation {
    fn read(node: roxmltree::Node) -> Result<Self> {
        let generation = number(node, "generation")?;
        let security = number(node, "security_generation")?;
        let digest = node.attribute("bundle_digest").ok_or(INVALID)?.to_owned();
        let valid = if generation == 0 {
            digest.is_empty() && security == 0
        } else {
            crate::dds_link::valid_hex_sha256(&digest)
        };
        if !valid {
            return Err(INVALID.into());
        }
        Ok(Self {
            generation,
            digest,
            security,
        })
    }
}

struct Record {
    target: String,
    attempt: u64,
    previous: Generation,
    candidate: Generation,
    times: Vec<u64>,
    recovery: Option<(u64, String)>,
}

impl Record {
    fn stage(&self) -> &'static str {
        STAGES[self.times.len() - 1]
    }

    fn committed(&self) -> &Generation {
        if self.stage() == "commit" {
            &self.candidate
        } else {
            &self.previous
        }
    }

    fn encode(&self) -> String {
        let active = if self.recovery.is_none() && matches!(self.stage(), "activate" | "observe" | "commit") {
            &self.candidate
        } else {
            &self.previous
        };
        let mut xml = format!(
            r#"<deployment-state version="1" target="{}" attempt="{}" active_generation="{}" committed_generation="{}" security_generation="{}">"#,
            self.target,
            self.attempt,
            active.generation,
            self.committed().generation,
            self.committed().security
        );
        for (name, g) in [("previous", &self.previous), ("candidate", &self.candidate)] {
            write!(
                xml,
                r#"<{name} generation="{}" bundle_digest="{}" security_generation="{}"/>"#,
                g.generation, g.digest, g.security
            )
            .unwrap();
        }
        for (i, &time) in self.times.iter().enumerate() {
            let outcome = if i + 1 < self.times.len() || self.stage() == "commit" {
                "success"
            } else if self.recovery.is_some() {
                "failed"
            } else {
                "pending"
            };
            write!(
                xml,
                r#"<transition stage="{}" timestamp_ms="{time}" bundle_digest="{}" outcome="{outcome}"/>"#,
                STAGES[i], self.candidate.digest
            )
            .unwrap();
        }
        if let Some((time, reason)) = &self.recovery {
            write!(xml, r#"<transition stage="recover" timestamp_ms="{time}" bundle_digest="{}" outcome="success"/><recovery failed_stage="{}" reason="{reason}" restored_generation="{}" restored_bundle_digest="{}"/>"#,
                self.candidate.digest,self.stage(),self.previous.generation,self.previous.digest).unwrap();
        }
        xml.push_str("</deployment-state>");
        xml
    }

    fn decode(target: &str, xml: &str) -> Result<Self> {
        let doc = roxmltree::Document::parse(xml).map_err(|_| INVALID)?;
        let root = doc.root_element();
        let mut children = root.children().filter(roxmltree::Node::is_element);
        let previous = Generation::read(children.next().ok_or(INVALID)?)?;
        let candidate = Generation::read(children.next().ok_or(INVALID)?)?;
        let mut times = vec![];
        let mut recovery = None;
        while let Some(node) = children.next() {
            let time = number(node, "timestamp_ms")?;
            if node.attribute("stage") == Some("recover") {
                let reason = children
                    .next()
                    .and_then(|n| n.attribute("reason"))
                    .ok_or(INVALID)?;
                recovery = Some((time, reason.to_owned()));
                break;
            }
            times.push(time);
        }
        if times.is_empty()
            || times.len() > STAGES.len()
            || previous.generation.checked_add(1) != Some(candidate.generation)
            || times.len() == STAGES.len() && (recovery.is_some() || candidate.security < previous.security)
        {
            return Err(INVALID.into());
        }
        let record = Self {
            target: target.into(),
            attempt: number(root, "attempt")?,
            previous,
            candidate,
            times,
            recovery,
        };
        // Reject unknown fields, out-of-order transitions and inconsistent
        // pointers using the same canonical schema that publishes them.
        if record.encode() != xml {
            return Err(INVALID.into());
        }
        Ok(record)
    }
}

fn fence(dir: &File, contract: &str) -> Result<Option<u64>> {
    let Some(xml) = read(dir, &format!("contract-{contract}"))? else {
        return Ok(None);
    };
    let doc = roxmltree::Document::parse(&xml).map_err(|_| INVALID)?;
    let root = doc.root_element();
    if !root.has_tag_name("fence")
        || root.attribute("version") != Some("1")
        || root.attribute("contract_id") != Some(contract)
    {
        return Err(INVALID.into());
    }
    Ok(Some(number(root, "fencing_generation")?))
}

pub struct Transaction {
    policies: PathBuf,
    bundle: PathBuf,
    dir: File,
    key: String,
    _owner: File,
    leases: BTreeMap<String, (File, u64)>,
    record: Record,
    closure: Option<Closure>,
}

impl Transaction {
    /// The policy store defines the local deployment domain. Changing the
    /// restart/approval directory never resets the target's security floor.
    pub fn plan(policies: &Path, bundle: &Path, plan: &Deployment, digest: &str) -> Result<Self> {
        let security = plan
            .lockfile
            .as_ref()
            .ok_or(offline::E_BUNDLE_INCOMPLETE)?
            .security_generation;
        if !crate::manifest::id(&plan.id) || !crate::dds_link::valid_hex_sha256(digest) {
            return Err(INVALID.into());
        }
        let root = crate::verification::protected(policies, bundle, true).map_err(offline::incomplete)?;
        let path = root.join(".wros-deployments");
        match DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => File::open(&root)
                .and_then(|f| f.sync_all())
                .map_err(|e| e.to_string())?,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e.to_string()),
        }
        let dir = open_directory(&crate::verification::protected(&path, bundle, true)?)?;
        let key = format!("target-{}", plan.id);
        let owner = lock(&dir, &key)?;
        let (attempt, previous) = if let Some(xml) = read(&dir, &key)? {
            let mut prior = Record::decode(&plan.id, &xml)?;
            if prior.stage() != "commit" && prior.recovery.is_none() {
                prior.recovery = Some((timestamp()?, "interrupted".into()));
                save(&dir, &key, &prior.encode())?;
            }
            save(
                &dir,
                &format!("receipt-{}-{}", plan.id, prior.attempt),
                &prior.encode(),
            )?;
            (
                prior.attempt.checked_add(1).ok_or(INVALID)?,
                prior.committed().clone(),
            )
        } else {
            (1, Generation::default())
        };
        let candidate = Generation {
            generation: previous.generation.checked_add(1).ok_or(INVALID)?,
            digest: digest.into(),
            security,
        };
        let record = Record {
            target: plan.id.clone(),
            attempt,
            previous,
            candidate,
            times: vec![timestamp()?],
            recovery: None,
        };
        save(&dir, &key, &record.encode())?;
        initialized(&owner)?;
        Ok(Self {
            policies: root,
            bundle: bundle.into(),
            dir,
            key,
            _owner: owner,
            record,
            leases: BTreeMap::new(),
            closure: None,
        })
    }

    fn advance(&mut self, stage: &str) -> Result<()> {
        if STAGES.get(self.record.times.len()) != Some(&stage) || self.record.recovery.is_some() {
            return Err("invalid deployment transition".into());
        }
        self.record.times.push(timestamp()?);
        if let Err(error) = save(&self.dir, &self.key, &self.record.encode()) {
            self.record.times.pop();
            return Err(error);
        }
        Ok(())
    }

    pub fn prepare(&mut self, documents: &mut Bundle<'_>, manifest: &Path, plan: &Deployment) -> Result<()> {
        self.advance("prepare")?;
        if plan.id != self.record.target
            || plan.lockfile.as_ref().map(|l| l.security_generation) != Some(self.record.candidate.security)
        {
            return Err(offline::E_BUNDLE_INCOMPLETE.into());
        }
        let mut closure = Closure::prepare(documents, manifest, plan)?;
        self.advance("validate")?;
        closure
            .pin_trust(plan, &self.policies, &self.bundle)
            .map_err(offline::incomplete)?;
        if self.record.candidate.security < self.record.previous.security {
            return Err(E_SECURITY_ROLLBACK.into());
        }
        for client in &closure.clients {
            let contract = &client.contract_id;
            let generation = client.fencing_generation;
            if let Some((_, expected)) = self.leases.get(contract) {
                if *expected != generation {
                    return Err(E_FENCING_STALE_GENERATION.into());
                }
                continue;
            }
            // A stale VM must get the same rejection while the current
            // coordinator still owns the contract. Recheck under the lease.
            if fence(&self.dir, contract)?.is_some_and(|active| generation < active) {
                return Err(E_FENCING_STALE_GENERATION.into());
            }
            let lease = lock(&self.dir, &format!("contract-{contract}"))?;
            if fence(&self.dir, contract)?.is_some_and(|active| generation < active) {
                return Err(E_FENCING_STALE_GENERATION.into());
            }
            self.leases.insert(contract.clone(), (lease, generation));
        }
        self.closure = Some(closure);
        Ok(())
    }

    pub fn bind_driver_readers(&self, plan: &mut Deployment) -> Result<()> {
        if plan.id != self.record.target {
            return Err(INVALID.into());
        }
        plan.bind_driver_readers(self.closure.as_ref().ok_or(INVALID)?)
    }

    pub(crate) fn revalidate(&self) -> Result<()> {
        self.closure.as_ref().ok_or(INVALID)?.revalidate()
    }

    pub fn activate(&mut self) -> Result<()> {
        self.revalidate()?;
        self.advance("activate")?;
        // Publish fences before handing out any capability. Even if the
        // candidate fails, an already issued generation must never go stale
        // and then become effective again through application rollback.
        for (contract, (lease, generation)) in &self.leases {
            if fence(&self.dir, contract)?.is_some_and(|active| *generation < active) {
                return Err(E_FENCING_STALE_GENERATION.into());
            }
            save(
                &self.dir,
                &format!("contract-{contract}"),
                &format!(
                    r#"<fence version="1" contract_id="{contract}" fencing_generation="{generation}"/>"#
                ),
            )?;
            initialized(lease)?;
        }
        Ok(())
    }

    pub(crate) fn check_activation(&self, target: &str) -> Result<()> {
        if self.record.stage() != "activate" || self.record.target != target {
            return Err("deployment has not acquired activation authority".into());
        }
        Ok(())
    }

    pub fn check_attach(&self, vm: &str, contract: &str, generation: u64) -> Result<()> {
        if !crate::manifest::id(contract) {
            return Err(INVALID.into());
        }
        let active = fence(&self.dir, contract)?;
        if active.is_some_and(|active| generation < active) {
            return Err(E_FENCING_STALE_GENERATION.into());
        }
        if !matches!(self.record.stage(), "activate" | "observe")
            || !self
                .closure
                .as_ref()
                .ok_or(INVALID)?
                .clients
                .iter()
                .any(|c| c.vm == vm && c.contract_id == contract && c.fencing_generation == generation)
            || active != Some(generation)
        {
            return Err("unapproved shared-driver client or fence".into());
        }
        Ok(())
    }

    pub(crate) fn check_driver(&self, driver: &crate::manifest::DriverArtifact, vm: &str) -> Result<()> {
        let attachment = driver.attachment.as_ref().ok_or("missing driver attachment")?;
        if !attachment.serves(vm) {
            return Err("driver client not approved".into());
        }
        let clients = &self.closure.as_ref().ok_or(INVALID)?.clients;
        if let Some(client) = clients.iter().find(|c| c.driver == driver.id && c.vm == vm) {
            self.check_attach(vm, &client.contract_id, client.fencing_generation)?;
        } else if attachment.shared() || clients.iter().any(|c| c.driver == driver.id) {
            return Err("driver client not approved".into());
        }
        Ok(())
    }

    pub fn observe(&mut self) -> Result<()> {
        self.advance("observe")
    }

    /// Resume can legitimately select no VM. This consumes no deployment
    /// generation and must never commit the unstarted candidate.
    pub fn not_started(mut self) -> Result<()> {
        if self.record.stage() != "validate" || self.closure.is_none() {
            return Err("invalid deployment cancellation".into());
        }
        self.record.recovery = Some((timestamp()?, "not_started".into()));
        save(&self.dir, &self.key, &self.record.encode())
    }

    /// Route every early return, including errors from admission and child
    /// supervision, through the same durable completion path.
    pub fn execute<T>(operation: impl FnOnce(&mut Option<Self>) -> Result<T>) -> Result<T> {
        let mut transaction = None;
        let result = operation(&mut transaction);
        match transaction {
            Some(tx) => tx.finish(result),
            None => result,
        }
    }

    pub fn finish<T>(mut self, result: Result<T>) -> Result<T> {
        if result.is_ok() && self.record.stage() == "observe" {
            self.advance("commit")?;
            return result;
        }
        let error = result
            .err()
            .unwrap_or_else(|| "deployment ended before observation".into());
        let reason = match error.as_str() {
            E_SECURITY_ROLLBACK | E_FENCING_STALE_GENERATION | offline::E_BUNDLE_INCOMPLETE => error.clone(),
            _ => format!("failure-{}", sha256_hex(error.as_bytes())),
        };
        self.record.recovery = Some((timestamp()?, reason));
        save(&self.dir, &self.key, &self.record.encode()).map_err(|e| {
            format!("deployment recovery could not be persisted: {e}, original error: {error}")
        })?;
        Err(error)
    }
}
