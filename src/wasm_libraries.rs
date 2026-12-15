//! Closed, per-VM Wasm dependency graphs. Names resolve only to submitted images.
use super::{attr, attributes, path, Result};
use roxmltree::Node;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::PathBuf;

pub const MAX_LIBRARIES: usize = 32;
pub const MAX_IMAGE_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct Library {
    pub namespace: String,
    pub module_id: String,
    pub module: PathBuf,
    pub digest: String,
    pub policy: PathBuf,
    pub vm_policy: PathBuf,
    pub requires: BTreeSet<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Libraries {
    pub requires: BTreeSet<String>,
    /// Providers precede consumers. This also fixes the private guest filenames.
    pub ordered: Vec<Library>,
}

pub fn identifier(value: &str) -> bool {
    (1..=255).contains(&value.len())
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

pub(crate) fn host_namespace(name: &str) -> bool {
    name == "wasi"
        || name.starts_with("wasi_")
        || name.starts_with("wasi:")
        || name.starts_with("uwvm_")
        || name.starts_with("uwvm:")
        || matches!(name, "wros_deployer" | "wros.deployer")
        || name.starts_with("wros:")
}

fn edge(node: Node, requires: &mut BTreeSet<String>) -> Result<()> {
    attributes(node, "requires", &["module"])?;
    let name = attr(node, "module")?;
    if node.children().any(|child| child.is_element())
        || !identifier(name)
        || host_namespace(name)
        || !requires.insert(name.to_owned())
        || requires.len() > MAX_LIBRARIES
    {
        return Err("invalid, reserved or duplicate Wasm dependency edge".into());
    }
    Ok(())
}

impl Libraries {
    pub(super) fn parse(vm: Node, main_name: &str, main_image: &std::path::Path) -> Result<Self> {
        let mut graph = Self::default();
        let mut pending = BTreeMap::new();
        let mut ids = BTreeSet::new();
        let mut paths = BTreeSet::from([main_image.to_owned()]);
        for node in vm.children().filter(Node::is_element) {
            if node.tag_name().name() == "requires" {
                edge(node, &mut graph.requires)?;
                continue;
            }
            attributes(
                node,
                "library",
                &[
                    "module-id",
                    "namespace",
                    "module",
                    "sha256",
                    "policy",
                    "vm-policy",
                ],
            )?;
            let namespace = attr(node, "namespace")?;
            let module_id = attr(node, "module-id")?;
            let digest = attr(node, "sha256")?;
            let module = path(attr(node, "module")?)?;
            if pending.len() >= MAX_LIBRARIES
                || !identifier(namespace)
                || namespace.starts_with('-')
                || host_namespace(namespace)
                || namespace == main_name
                || !identifier(module_id)
                || !ids.insert(module_id)
                || !paths.insert(module.clone())
                || digest.len() != 64
                || !digest
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            {
                return Err(
                    "invalid or conflicting Wasm library identity, namespace, path or digest"
                        .into(),
                );
            }
            let mut requires = BTreeSet::new();
            for child in node.children().filter(Node::is_element) {
                edge(child, &mut requires)?;
            }
            let lib = Library {
                namespace: namespace.into(),
                module_id: module_id.into(),
                module,
                digest: digest.into(),
                policy: path(attr(node, "policy")?)?,
                vm_policy: path(attr(node, "vm-policy")?)?,
                requires,
            };
            if pending.insert(namespace.to_owned(), lib).is_some() {
                return Err("duplicate Wasm library namespace".into());
            }
        }
        fn visit(
            name: &str,
            all: &mut BTreeMap<String, Library>,
            active: &mut BTreeSet<String>,
            done: &mut BTreeSet<String>,
            ordered: &mut Vec<Library>,
        ) -> Result<()> {
            if done.contains(name) {
                return Ok(());
            }
            if !active.insert(name.to_owned()) {
                return Err(format!("cyclic Wasm library dependency at {name:?}"));
            }
            let lib = all
                .remove(name)
                .ok_or_else(|| format!("undeclared Wasm library {name:?}"))?;
            for dep in &lib.requires {
                visit(dep, all, active, done, ordered)?;
            }
            active.remove(name);
            done.insert(name.to_owned());
            ordered.push(lib);
            Ok(())
        }
        let mut active = BTreeSet::new();
        let mut done = BTreeSet::new();
        for name in &graph.requires {
            visit(
                name,
                &mut pending,
                &mut active,
                &mut done,
                &mut graph.ordered,
            )?;
        }
        if !pending.is_empty() {
            return Err("unreachable Wasm library declaration".into());
        }
        Ok(graph)
    }
}

pub fn image_path(index: usize) -> String {
    format!("/wros-images/wros-library-{index}.wasm")
}

/// Check the byte budget against the same immutable files that will be linked.
pub fn image_budget(main: &File, libraries: &[crate::verification::FrozenFile]) -> Result<()> {
    if libraries.len() > MAX_LIBRARIES {
        return Err("too many Wasm libraries".into());
    }
    let mut total = main.metadata().map_err(|e| e.to_string())?.len();
    for image in libraries {
        total = total
            .checked_add(image.0.metadata().map_err(|e| e.to_string())?.len())
            .ok_or("Wasm library image budget overflow")?;
    }
    if total > MAX_IMAGE_BYTES {
        return Err("main image and Wasm libraries exceed 256 MiB".into());
    }
    Ok(())
}

/// wasmparser validates standard limits, static links and the entire code body.
/// The VM additionally validates the original ADM/MTE bytes. Only project local
/// memory declarations, never imports, code, signatures, or the admitted file.
#[cfg(feature = "recovery-preflight")]
fn link_view(bytes: &[u8]) -> Result<(std::borrow::Cow<'_, [u8]>, BTreeMap<u32, bool>)> {
    use std::borrow::Cow;
    use wasmparser::BinaryReader;
    fn leb(out: &mut Vec<u8>, mut n: usize) {
        while n >= 128 {
            out.push((n as u8 & 127) | 128);
            n >>= 7;
        }
        out.push(n as u8);
    }
    let invalid = |e: wasmparser::BinaryReaderError| format!("invalid memory section: {e}");
    if !bytes.starts_with(b"\0asm\x01\0\0\0") {
        return Err("library graphs require WebAssembly core modules".into());
    }
    let mut tagged = BTreeMap::new();
    let mut sections = BinaryReader::new(&bytes[8..], 8);
    while !sections.eof() {
        let id = sections.read_u8().map_err(invalid)?;
        let start = sections.original_position() as usize;
        let size = sections.read_var_u32().map_err(invalid)? as usize;
        let body = sections.read_bytes(size).map_err(invalid)?;
        if id != 5 {
            continue;
        }
        let mut rd = BinaryReader::new(body, 0);
        let count = rd.read_var_u32().map_err(invalid)?;
        let mut standard = Vec::new();
        let mut from = 0;
        for index in 0..count {
            let at = rd.original_position() as usize;
            let flags = rd.read_u8().map_err(invalid)?;
            if flags & !63 != 0 {
                return Err("unknown memory limits flags".into());
            }
            let width = if flags & 4 == 0 { 32 } else { 64 };
            let ignored = if flags & 16 != 0 {
                let n = rd.read_u8().map_err(invalid)?;
                if n == 0 || n >= width {
                    return Err("invalid ADM width".into());
                }
                standard.extend_from_slice(&body[from..at]);
                standard.push(flags & 15);
                from = rd.original_position() as usize;
                n
            } else {
                0
            };
            if flags & 32 != 0 && ignored < 4 {
                return Err("MTE requires at least four metadata bits".into());
            }
            if flags & 32 != 0 {
                tagged.insert(index, width == 64);
            }
            let mut limit = || {
                if width == 64 {
                    rd.read_var_u64().map_err(invalid)
                } else {
                    rd.read_var_u32().map(u64::from).map_err(invalid)
                }
            };
            let min = limit()?;
            let max = if flags & 1 != 0 { limit()? } else { min };
            let page = if flags & 8 != 0 {
                rd.read_var_u32().map_err(invalid)?
            } else {
                16
            };
            if !matches!(page, 0 | 16) || (u128::from(max) << page) > (1u128 << (width - ignored)) {
                return Err("memory limits exceed the effective address width".into());
            }
        }
        if !rd.eof() {
            return Err("trailing bytes in memory section".into());
        }
        if from != 0 {
            standard.extend_from_slice(&body[from..]);
            let mut view = Vec::with_capacity(bytes.len());
            view.extend_from_slice(&bytes[..start]);
            leb(&mut view, standard.len());
            view.extend_from_slice(&standard);
            view.extend_from_slice(&bytes[sections.original_position() as usize..]);
            return Ok((Cow::Owned(view), tagged));
        }
        break;
    }
    Ok((Cow::Borrowed(bytes), tagged))
}

/// Type-check v1 linear WasmMTE operations against the memory selected by the
/// immediate. Only the validator stack is affected. No executable code is
/// rewritten. Keep this table in sync with extension/memtag/{instruction,encoding}.h.
#[cfg(feature = "recovery-preflight")]
fn validate_module(
    bytes: &[u8],
    features: wasmparser::WasmFeatures,
) -> Result<wasmparser::types::Types> {
    use wasmparser::{FuncValidatorAllocations, Operator, Parser, ValidPayload, Validator};
    let (view, tagged) = link_view(bytes)?;
    let mut validator = Validator::new_with_features(features);
    let invalid =
        |e: wasmparser::BinaryReaderError| format!("unsupported Wasm library graph module: {e}");
    if tagged.is_empty() {
        return validator.validate_all(&view).map_err(invalid);
    }

    let mut parser = Parser::new(0);
    parser.set_features(features);
    let mut allocations = FuncValidatorAllocations::default();
    for payload in parser.parse_all(&view) {
        match validator
            .payload(&payload.map_err(invalid)?)
            .map_err(invalid)?
        {
            ValidPayload::Func(to_validate, body) => {
                let mut check = to_validate.into_validator(allocations);
                let mut reader = body.get_binary_reader();
                check.read_locals(&mut reader).map_err(invalid)?;
                reader.set_features(features);
                while !reader.eof() {
                    let offset = reader.original_position();
                    // Peek only at an instruction boundary. Bytes in constants,
                    // immediates, custom and data sections never take this path.
                    if view.get(offset as usize) != Some(&0xff) {
                        reader
                            .visit_operator(&mut check.visitor(offset))
                            .map_err(invalid)?
                            .map_err(invalid)?;
                        continue;
                    }
                    reader.read_u8().map_err(invalid)?;
                    let word = reader.read_var_u32().map_err(invalid)?;
                    let (inputs, result) = match word {
                        0x0101_0020 | 0x0101_0023 | 0x0101_0024 => (0, true),
                        0x0101_0021 | 0x0101_0027 | 0x0101_0028 | 0x0101_002d => (1, true),
                        0x0101_0022
                        | 0x0101_0025
                        | 0x0101_0026
                        | 0x0101_0029
                        | 0x0101_002a
                        | 0x0101_002e
                        | 0x0101_002f
                        | 0x0101_0040..=0x0101_0044 => (2, true),
                        0x0101_002b | 0x0101_002c => (2, false),
                        0x0101_0036 => (3, true),
                        0x0101_0037 | 0x0101_0038 => (4, true),
                        _ => {
                            return Err(format!(
                                "unknown or reserved WasmMTE instruction {word:#x}"
                            ))
                        }
                    };
                    let index = reader.read_var_u32().map_err(invalid)?;
                    let wide = *tagged.get(&index).ok_or_else(|| {
                        format!("WasmMTE requires a local tagged memory at index {index}")
                    })?;
                    // eqz consumes one operand of exactly the selected width.
                    // Drop its temporary result, preserving polymorphic stacks.
                    for _ in 0..inputs {
                        let typed = if wide {
                            Operator::I64Eqz
                        } else {
                            Operator::I32Eqz
                        };
                        check.op(offset, &typed).map_err(invalid)?;
                        check.op(offset, &Operator::Drop).map_err(invalid)?;
                    }
                    if result {
                        let value = if wide {
                            Operator::I64Const { value: 0 }
                        } else {
                            Operator::I32Const { value: 0 }
                        };
                        check.op(offset, &value).map_err(invalid)?;
                    }
                }
                reader
                    .finish_expression(&check.visitor(reader.original_position()))
                    .map_err(invalid)?;
                allocations = check.into_allocations();
            }
            ValidPayload::End(types) => return Ok(types),
            ValidPayload::Ok => (),
            _ => return Err("Wasm core module required".into()),
        }
    }
    Err("incomplete Wasm core module".into())
}

#[cfg(feature = "recovery-preflight")]
pub fn link(
    main: &File,
    graph: &Libraries,
    libraries: &[crate::verification::FrozenFile],
) -> Result<()> {
    use std::os::unix::fs::FileExt;
    use wasmparser::{types::EntityType, FuncType, ValType, WasmFeatures};

    type Exports = BTreeMap<String, FuncType>;
    fn assess(
        image: &File,
        requires: &BTreeSet<String>,
        main: bool,
        providers: &BTreeMap<&str, Exports>,
    ) -> Result<Exports> {
        let size = image.metadata().map_err(|e| e.to_string())?.len();
        let mut bytes = vec![0; usize::try_from(size).map_err(|_| "Wasm image too large")?];
        image
            .read_exact_at(&mut bytes, 0)
            .map_err(|e| e.to_string())?;
        // The library boundary is still scalar-only. Private shared memory
        // in the main guest is independent of the library ABI.
        let mut features = (WasmFeatures::default() | WasmFeatures::CUSTOM_PAGE_SIZES)
            - WasmFeatures::SHARED_EVERYTHING_THREADS;
        features.set(WasmFeatures::THREADS, main);
        let types = validate_module(&bytes, features)?;
        let module = types.as_ref();
        let scalar_fn = |entity| {
            let EntityType::Func(id) = entity else {
                return None;
            };
            let ty = types[id].unwrap_func();
            (ty.params().len() + ty.results().len() <= 256
                && ty.params().iter().chain(ty.results()).all(|v| {
                    matches!(v, ValType::I32 | ValType::I64 | ValType::F32 | ValType::F64)
                }))
            .then_some(ty)
        };
        let mut seen = BTreeSet::new();
        let mut name_bytes = 0;
        let mut fields = BTreeSet::new();
        for (i, (namespace, field, entity)) in module
            .core_imports()
            .ok_or("expected core imports")?
            .enumerate()
        {
            name_bytes += namespace.len() + field.len();
            if i >= 2048 || name_bytes > 65536 {
                return Err("Wasm library import inventory exceeds budget".into());
            }
            crate::guest_imports::check_host_import(namespace, field)?;
            if host_namespace(namespace) {
                if !main {
                    return Err(format!(
                        "Wasm library host import {namespace:?}.{field:?} is denied"
                    ));
                }
                // Existing per-main review covers the host interfaces it can actually configure.
                let supported_platform =
                    crate::agibot::find_extra_by_namespace(namespace).is_some();
                if (!supported_platform
                    && !matches!(
                        namespace,
                        "wasi_snapshot_preview1"
                            | "wasi_unstable"
                            | "uwvm_ros_v2"
                            | "uwvm_ros1_v1"
                            | "uwvm_ros2_v1"
                            | crate::agibot::NAMESPACE
                            | crate::agibot::AGILEX_NAMESPACE
                            | crate::agibot::BOOSTER_NAMESPACE
                            | crate::agibot::BOSTON_DYNAMICS_NAMESPACE
                            | crate::agibot::CLEARPATH_NAMESPACE
                            | crate::agibot::DEEP_ROBOTICS_NAMESPACE
                            | crate::agibot::DOBOT_NAMESPACE
                            | crate::agibot::DOOSAN_NAMESPACE
                            | crate::agibot::ELEPHANT_NAMESPACE
                            | crate::agibot::FANUC_NAMESPACE
                            | crate::agibot::FLEXIV_NAMESPACE
                            | crate::agibot::FOURIER_NAMESPACE
                            | crate::agibot::FRANKA_NAMESPACE
                            | crate::agibot::HELLO_ROBOT_NAMESPACE
                            | crate::agibot::KINOVA_NAMESPACE
                            | crate::agibot::KUKA_NAMESPACE
                    ))
                    || !matches!(entity, EntityType::Func(_))
                {
                    return Err(format!(
                        "unsupported host import {namespace:?}.{field:?} in Wasm library graph"
                    ));
                }
                continue;
            }
            let problem = |reason: &str| {
                format!("unapproved or incompatible Wasm function import {namespace:?}.{field:?}: {reason}")
            };
            if !fields.insert((namespace, field)) {
                return Err(problem(
                    "duplicate function import in the scalar library graph",
                ));
            }
            if !requires.contains(namespace) {
                return Err(problem(
                    "calling module is missing its direct requires edge",
                ));
            }
            let exports = providers
                .get(namespace)
                .ok_or_else(|| problem("no submitted provider for this namespace"))?;
            let requested = scalar_fn(entity)
                .ok_or_else(|| problem("requested import is outside the scalar function ABI"))?;
            let offered = exports
                .get(field)
                .ok_or_else(|| problem("provider has no scalar function export with this name"))?;
            if requested != offered {
                return Err(problem(
                    "provider export has a different function signature",
                ));
            }
            seen.insert(namespace.to_owned());
        }
        if &seen != requires {
            return Err("Wasm dependency declarations differ from actual static imports".into());
        }
        let mut exports = Exports::new();
        if !main {
            for (i, (field, entity)) in module
                .core_exports()
                .ok_or("expected core exports")?
                .enumerate()
            {
                name_bytes += field.len();
                if i >= 2048 || name_bytes > 65536 {
                    return Err("Wasm library export inventory exceeds budget".into());
                }
                if let Some(ty) = scalar_fn(entity) {
                    exports.insert(field.to_owned(), ty.clone());
                }
            }
        }
        Ok(exports)
    }
    if graph.ordered.len() != libraries.len() {
        return Err("incomplete Wasm library image set".into());
    }
    image_budget(main, libraries)?;
    let mut providers = BTreeMap::new();
    for (lib, file) in graph.ordered.iter().zip(libraries) {
        let exports = assess(&file.0, &lib.requires, false, &providers)
            .map_err(|e| format!("Wasm library {:?}: {e}", lib.namespace))?;
        providers.insert(lib.namespace.as_str(), exports);
    }
    assess(main, &graph.requires, true, &providers)?;
    Ok(())
}

#[cfg(not(feature = "recovery-preflight"))]
pub fn link(_: &File, _: &Libraries, _: &[crate::verification::FrozenFile]) -> Result<()> {
    Err("Wasm library graphs require the core Wasm validator in this build".into())
}

#[cfg(all(test, feature = "recovery-preflight"))]
mod memory_tests {
    use super::link_view;
    use wasmparser::{Validator, WasmFeatures};

    fn module(declarations: &[u8]) -> Vec<u8> {
        let mut m = b"\0asm\x01\0\0\0\x05".to_vec();
        m.push(declarations.len().try_into().unwrap());
        m.extend_from_slice(declarations);
        // An unrelated custom section must survive a change in section size.
        m.extend_from_slice(b"\0\x03\x02ok");
        m
    }

    #[test]
    fn only_local_adm_limits_are_projected_for_type_checking() {
        let standard = module(&[2, 0, 1, 15, 1, 2, 0]);
        let tagged = module(&[2, 0, 1, 63, 16, 1, 2, 0]);
        let (view, memories) = link_view(&tagged).unwrap();
        assert_eq!(memories.get(&1), Some(&true));
        assert_eq!(view.as_ref(), standard);
        assert_eq!(link_view(&standard).unwrap().0.as_ptr(), standard.as_ptr());
        Validator::new_with_features(WasmFeatures::default() | WasmFeatures::CUSTOM_PAGE_SIZES)
            .validate_all(&view)
            .unwrap();
        assert_eq!(tagged, module(&[2, 0, 1, 63, 16, 1, 2, 0]));
    }

    #[test]
    fn invalid_tag_width_page_size_and_truncation_are_rejected() {
        for declaration in [
            &[1, 16, 0, 1][..],
            &[1, 16, 32, 1],
            &[1, 20, 64, 0],
            &[1, 32, 1],
            &[1, 48, 3, 0],
            &[1, 16, 17, 1],
            &[1, 8, 1, 3],
            &[1, 20, 16],
            &[1, 64, 0],
            &[1, 0, 1, 0],
        ] {
            assert!(link_view(&module(declaration)).is_err(), "{declaration:?}");
        }
    }

    #[test]
    fn mte_operands_use_the_selected_memory_width_and_domain() {
        fn check(code: &[u8]) -> bool {
            let mut wasm = b"\0asm\x01\0\0\0\x01\x04\x01\x60\0\0\x03\x02\x01\0".to_vec();
            // memory 0 is ordinary wasm32 and 1 is a tagged wasm64.
            wasm.extend_from_slice(&[5, 6, 2, 0, 1, 52, 16, 1]);
            let len = code.len() as u8;
            wasm.extend_from_slice(&[10, 4 + len, 1, 2 + len, 0]);
            wasm.extend_from_slice(code);
            wasm.push(0x0b);
            super::validate_module(&wasm, WasmFeatures::default()).is_ok()
        }
        // memtag.extract i64 -> i64, followed by drop.
        let code = [0x42, 0, 0xff, 0xa1, 0x80, 0x84, 8, 1, 0x1a];
        assert!(check(&code));
        for (at, bad) in [
            (0, 0x41),
            (3, 0xb3),
            (5, 0x88),
            (6, 0x10),
            (7, 0),
            (7, 2),
            (8, 1),
        ] {
            let mut wrong = code;
            wrong[at] = bad;
            assert!(!check(&wrong), "{wrong:?}");
        }
        assert!(!check(&code[..6]));
        assert!(check(&[0x41, 0xff, 0x00, 0x1a]));
        // Rust auto-vectorizes even the read-only site example.
        let mut vector = vec![0xfd, 0x0c]; // v128.const
        vector.extend_from_slice(&[0xff; 16]);
        vector.push(0x1a);
        assert!(check(&vector));
    }
}
