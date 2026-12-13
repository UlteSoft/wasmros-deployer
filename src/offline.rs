//! The submitted XML pins its lockfile. Object paths are resolved through the
//! same directory descriptor as the XML, never a cache, URL or search path.
use super::{
    attr, attributes,
    bundle::{Bundle, Kind},
    document, id, local_file, path, Deployment, Node, Result,
};
use crate::fast_sha256::{sha256_hex, FastSha256};
use crate::verification;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

pub const E_BUNDLE_INCOMPLETE: &str = "E_BUNDLE_INCOMPLETE";

pub fn incomplete(reason: impl std::fmt::Display) -> String {
    eprintln!("Offline bundle: {reason}");
    E_BUNDLE_INCOMPLETE.into()
}

/// Canonicalize only the parent. Resolving the last component here would
/// allow a manifest symlink to silently select a different bundle root.
pub fn manifest_path(input: &Path) -> Result<PathBuf> {
    let absolute = std::path::absolute(input).map_err(incomplete)?;
    let root = absolute
        .parent()
        .ok_or(E_BUNDLE_INCOMPLETE)?
        .canonicalize()
        .map_err(incomplete)?;
    Ok(root.join(absolute.file_name().ok_or(E_BUNDLE_INCOMPLETE)?))
}

#[derive(Clone, Debug)]
struct Object {
    size: u64,
    sha256: String,
}

fn number(node: Node, name: &str) -> Result<u64> {
    let raw = attr(node, name)?;
    if !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid {name}"));
    }
    raw.parse().map_err(|_| format!("invalid {name}"))
}

impl Object {
    fn parse(node: Node) -> Result<(PathBuf, Self)> {
        let file = path(attr(node, "file")?)?;
        let size = number(node, "size")?;
        let sha256 = attr(node, "sha256")?;
        if !crate::dds_link::valid_hex_sha256(sha256) || size > 1 << 34 {
            return Err(format!("invalid object pin for {file:?}"));
        }
        Ok((
            file,
            Self {
                size,
                sha256: sha256.into(),
            },
        ))
    }

    fn matches(&self, bytes: &[u8]) -> bool {
        bytes.len() as u64 == self.size && sha256_hex(bytes) == self.sha256
    }

    fn verify(&self, directory: &std::fs::File, file: &Path, buffer: &mut [u8]) -> Result<()> {
        let source = local_file(directory, file)?;
        if source.metadata().map_err(|e| e.to_string())?.len() != self.size {
            return Err("size mismatch".into());
        }
        // Submitted files may be truncated concurrently. Stream a bounded
        // number of bytes instead of faulting on a truncated mmap.
        let mut source = source.take(self.size + 1);
        let mut hash = FastSha256::new();
        loop {
            let count = source.read(buffer).map_err(|e| e.to_string())?;
            if count == 0 {
                break;
            }
            hash.update(&buffer[..count]);
        }
        if source.limit() != 1 || hash.finalize_hex() != self.sha256 {
            return Err("size or digest mismatch".into());
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct Lockfile {
    file: PathBuf,
    pin: Object,
    pub security_generation: u64,
}

impl Lockfile {
    pub(super) fn parse(node: Node) -> Result<Self> {
        attributes(
            node,
            "lockfile",
            &["file", "size", "sha256", "security-generation"],
        )?;
        if node.children().any(|n| n.is_element()) {
            return Err("expected a lockfile reference".into());
        }
        let (file, pin) = Object::parse(node)?;
        Ok(Self {
            file,
            pin,
            security_generation: number(node, "security-generation")?,
        })
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Client {
    pub driver: String,
    pub vm: String,
    pub contract_id: String,
    pub fencing_generation: u64,
}

pub struct Closure {
    directory: std::fs::File,
    objects: BTreeMap<PathBuf, Object>,
    pub(crate) clients: Vec<Client>,
    protected: BTreeMap<PathBuf, String>,
}

impl Closure {
    pub fn prepare(documents: &mut Bundle<'_>, manifest: &Path, plan: &Deployment) -> Result<Self> {
        Self::read(documents, manifest, plan).map_err(incomplete)
    }

    fn read(documents: &mut Bundle<'_>, manifest: &Path, plan: &Deployment) -> Result<Self> {
        let lock = plan.lockfile.as_ref().ok_or("missing lockfile reference")?;
        for vm in &plan.processes {
            if let Some(name) = &vm.recommendations {
                documents.expand(name, Kind::Recommendations)?;
            }
        }
        if documents.documents.contains_key(&lock.file) || !documents.documents.contains_key(manifest) {
            return Err("invalid lockfile or manifest path".into());
        }
        let text = documents.load(&lock.file)?;
        if !lock.pin.matches(text.as_bytes()) {
            return Err(format!("lockfile differs from {}", lock.pin.sha256));
        }
        let doc = document(text)?;
        let root = doc.root_element();
        attributes(root, "lock", &["version"])?;
        if attr(root, "version")? != "1" {
            return Err("unknown lock version".into());
        }
        let mut objects = BTreeMap::new();
        let mut clients = Vec::<Client>::new();
        let mut total = 0;
        for node in root.children().filter(Node::is_element) {
            if node.children().any(|n| n.is_element()) {
                return Err("expected leaf lock entries".into());
            }
            let kind = node.tag_name().name();
            if kind == "shared-driver" {
                attributes(node, kind, &["driver", "vm", "contract-id", "fencing-generation"])?;
                let driver = attr(node, "driver")?;
                let vm = attr(node, "vm")?;
                let contract_id = attr(node, "contract-id")?;
                if !id(contract_id)
                    || !plan.drivers.iter().any(|d| d.id == driver)
                    || !plan.processes.iter().any(|p| p.id == vm)
                    || clients
                        .iter()
                        .any(|c| c.driver == driver && (c.vm == vm || c.contract_id != contract_id))
                {
                    return Err("invalid shared driver membership".into());
                }
                clients.push(Client {
                    driver: driver.into(),
                    vm: vm.into(),
                    contract_id: contract_id.into(),
                    fencing_generation: number(node, "fencing-generation")?,
                });
                continue;
            }
            if !matches!(kind, "object" | "signature" | "trust") {
                return Err("unknown lock entry".into());
            }
            attributes(node, kind, &["file", "size", "sha256"])?;
            let (file, pin) = Object::parse(node)?;
            total += pin.size;
            if total > 1 << 38
                || objects.len() >= 1024
                || file == manifest
                || file == lock.file
                || (kind != "object" && pin.size == 0)
                || objects.insert(file, pin).is_some()
            {
                return Err("duplicate or invalid object, or lock budget exceeded".into());
            }
        }
        for (name, bytes) in &documents.documents {
            if name != manifest
                && name != &lock.file
                && !objects.get(name).is_some_and(|o| o.matches(bytes.as_bytes()))
            {
                return Err(format!("unlocked or mismatched XML input {name:?}"));
            }
        }
        let require = |path: &Path, digest: &str| -> Result<()> {
            if objects.get(path).is_none_or(|pin| pin.sha256 != digest) {
                return Err(format!("missing lock entry for {path:?} at {digest}"));
            }
            Ok(())
        };
        for vm in &plan.processes {
            require(&vm.module, &vm.digest)?;
            for lib in &vm.libraries.ordered {
                require(&lib.module, &lib.digest)?;
            }
        }
        for driver in &plan.drivers {
            require(&driver.file, &driver.digest)?;
            if let Some(attachment) = &driver.attachment {
                let digest = crate::fast_sha256::encode_hex(&attachment.socket_contract);
                if !objects.values().any(|o| o.sha256 == digest) {
                    return Err(format!("missing driver contract {digest}"));
                }
                if clients.iter().any(|c| c.driver == driver.id)
                    && !clients
                        .iter()
                        .any(|c| c.driver == driver.id && c.vm == attachment.vm)
                {
                    return Err("missing shared driver client".into());
                }
            }
        }
        for link in &plan.dds_links {
            if let crate::dds_link::DdsSecurityMode::DdsSecurity {
                governance_sha256,
                permissions_sha256,
            } = &link.security
            {
                for digest in [governance_sha256, permissions_sha256] {
                    if !objects.values().any(|o| o.sha256 == *digest) {
                        return Err(format!("missing DDS security material {digest}"));
                    }
                }
            }
        }
        // Retain the entry and lock pins as well. Activation must re-open the
        // same root, even if the caller later replaces its XML review object.
        let entry = documents.documents[manifest].as_bytes();
        objects.insert(
            manifest.into(),
            Object {
                size: entry.len() as u64,
                sha256: sha256_hex(entry),
            },
        );
        objects.insert(lock.file.clone(), lock.pin.clone());
        let directory = documents.directory.try_clone().map_err(|e| e.to_string())?;
        let closure = Self {
            directory,
            objects,
            clients,
            protected: BTreeMap::new(),
        };
        closure.verify()?;
        Ok(closure)
    }

    // Authority comes from the independently protected store. Pin it for this
    // review too, without accepting a submitted file as a replacement root.
    pub(crate) fn pin_trust(&mut self, plan: &Deployment, policies: &Path, root: &Path) -> Result<()> {
        for vm in &plan.processes {
            let main = std::iter::once((&vm.policy, vm.vm_policy.as_ref(), vm.module_id.as_deref()));
            let libraries = vm
                .libraries
                .ordered
                .iter()
                .map(|lib| (&lib.policy, Some(&lib.vm_policy), Some(lib.module_id.as_str())));
            for (primary, secondary, module) in main.chain(libraries) {
                for name in std::iter::once(primary).chain(secondary) {
                    let file = verification::policy(policies, name, root)?;
                    let text = super::xml_contents(super::open_regular(&file, super::MAX_XML)?)?;
                    if text.lines().any(|line| line.starts_with("trust_root=")) {
                        let ca = verification::policy_trust_root(&file, root)?;
                        self.protected.insert(ca.clone(), protected_digest(&ca)?);
                    }
                    for (attachment, digest) in verification::detached_policy_bindings(&file, module)? {
                        if !self.objects.values().any(|pin| pin.sha256 == digest)
                            || protected_digest(&verification::protected(&attachment, root, false)?)?
                                != digest
                        {
                            return Err(format!("missing or mismatched detached signature {digest}"));
                        }
                        self.protected.insert(attachment, digest);
                    }
                    self.protected.insert(file, sha256_hex(text.as_bytes()));
                }
            }
        }
        for signer in plan.drivers.iter().filter_map(|d| d.elf_signer.as_ref()) {
            let file = verification::policy(policies, signer, root)?;
            self.protected.insert(file.clone(), protected_digest(&file)?);
        }
        Ok(())
    }

    pub(crate) fn revalidate(&self) -> Result<()> {
        self.verify().map_err(incomplete)
    }

    fn verify(&self) -> Result<()> {
        let mut buffer = vec![0; 64 * 1024];
        for (file, pin) in &self.objects {
            pin.verify(&self.directory, file, &mut buffer)
                .map_err(|e| format!("{file:?} ({}): {e}", pin.sha256))?;
        }
        for (file, digest) in &self.protected {
            if protected_digest(file)? != *digest {
                return Err(format!("protected trust material changed: {file:?}"));
            }
        }
        Ok(())
    }
}

fn protected_digest(file: &Path) -> Result<String> {
    let file = verification::protected_path(file, false)?;
    super::sha256(super::open_regular(&file, 16 * 1024 * 1024)?)
}
