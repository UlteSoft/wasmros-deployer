//! Local preflight and operator review for one fixed bundle.
use manifest::{bundle::{Bundle, Kind}, deployment, local_file, recommendations, sha256, Result};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use wros_deployer::{driver as native, driver_trust::DriverTrust, guest_imports, manifest, receipt, service, state, supervisor, verdict::Signature, verification};
use wros_deployer::{manifest::offline, state::deployment::Transaction};

mod review;
mod wasm_library_admission;
#[cfg(feature = "scenario-isolated")]
mod scenario_authorization;

/// Bind every automatic invocation to the exact reviewed configuration and
/// executable/trust-policy bytes. Resume verifies the locked recommendation
/// files but takes the permission map from the protected approval.
fn binding(
    deployment_digest: &str,
    manifest: &std::path::Path,
    plan: &manifest::Deployment,
    options: &BTreeMap<String, std::path::PathBuf>,
    root: &std::path::Path,
) -> Result<String> {
    let mut h = Sha256::new();
    let mut add = |value: &[u8]| {
        h.update((value.len() as u64).to_le_bytes());
        h.update(value);
    };
    add(b"wros reviewed local cold start with operator assessment v2");
    add(deployment_digest.as_bytes());
    add(manifest.as_os_str().as_encoded_bytes());
    for name in ["--runtime", "--cosign"] {
        let file =
            verification::protected(options.get(name).ok_or("missing executable")?, root, false)?;
        add(file.as_os_str().as_encoded_bytes());
        add(sha256(std::fs::File::open(file).map_err(|e| e.to_string())?)?.as_bytes());
    }
    add(sha256(std::fs::File::open("/proc/self/exe").map_err(|e| e.to_string())?)?.as_bytes());
    for name in ["--cgroup-parent", "--policy-root", "--state-directory"] {
        let Some(p) = options.get(name) else {
            if name == "--state-directory" {
                add(b"no durable approval");
                continue;
            }
            return Err("missing deployment path".into());
        };
        if name == "--cgroup-parent" && options.contains_key("--supervisor-cgroup") {
            // The independently managed service does not exist during initial
            // authorization. Bind its exact future name; resume opens and
            // validates the actual cgroup and current membership before spawn.
            service::root_path(p)?;
        } else {
            let real = p.canonicalize().map_err(|e| e.to_string())?;
            if !p.is_absolute() || &real != p {
                return Err("durable deployment paths must be canonical and absolute".into());
            }
        }
        add(p.as_os_str().as_encoded_bytes());
    }
    add(if options.contains_key("--supervisor-cgroup") {
        b"managed service"
    } else {
        b"external workload parent"
    });
    let mut library_trust = std::collections::BTreeSet::new();
    for vm in &plan.processes {
        for name in std::iter::once(&vm.policy).chain(vm.vm_policy.iter())
            .chain(vm.libraries.ordered.iter().flat_map(|lib| [&lib.policy, &lib.vm_policy])) {
            let p = verification::policy(&options["--policy-root"], name, root)?;
            if !vm.libraries.ordered.is_empty() {
                library_trust.insert(verification::policy_trust_root(&p, root)?);
            }
            add(p.as_os_str().as_encoded_bytes());
            add(sha256(std::fs::File::open(p).map_err(|e| e.to_string())?)?.as_bytes());
        }
    }
    for trust_root in library_trust {
        add(b"WSEA library graph trusted CA");
        add(trust_root.as_os_str().as_encoded_bytes());
        add(sha256(std::fs::File::open(trust_root).map_err(|e| e.to_string())?)?.as_bytes());
    }
    if !plan.drivers.is_empty() {
        let verifier = verification::protected(options.get("--elf-verifier").ok_or("missing ELF verifier")?, root, false)?;
        add(verifier.as_os_str().as_encoded_bytes());
        add(sha256(std::fs::File::open(verifier).map_err(|e| e.to_string())?)?.as_bytes());
        let driver_root = verification::protected(options.get("--driver-root").ok_or("missing driver root")?, root, true)?;
        add(driver_root.as_os_str().as_encoded_bytes());
        for driver in &plan.drivers {
            let name = driver.elf_signer.as_ref().ok_or("missing ELF signer policy")?;
            let signer = verification::policy(&options["--policy-root"], name, root)?;
            add(signer.as_os_str().as_encoded_bytes());
            add(sha256(std::fs::File::open(signer).map_err(|e| e.to_string())?)?.as_bytes());
        }
    }
    for (name, path) in options.iter().filter(|(name, _)| name.starts_with("--driver-trust:")) {
        let id = name.strip_prefix("--driver-trust:").unwrap();
        let driver = plan.drivers.iter().find(|driver| driver.id == id).ok_or("driver trust policy names an absent driver")?;
        DriverTrust::load(path, Some(root), &driver.digest)?;
        let policy = verification::protected(path, root, false)?;
        add(b"unsigned driver trust policy");
        add(id.as_bytes());
        add(policy.as_os_str().as_encoded_bytes());
        add(sha256(std::fs::File::open(policy).map_err(|e| e.to_string())?)?.as_bytes());
    }
    Ok(format!("{:x}", h.finalize()))
}

fn require_driver_authority(vm: &str, alias: &str, grant: &str, rights: &BTreeMap<String, bool>) -> Result<()> {
    let allowed_imports = ["capability.open", "driver.connect", "driver.submit", "driver.result", "driver.disconnect"];
    if rights.get(grant) != Some(&true)
        || allowed_imports.iter().any(|name| rights.get(*name) != Some(&true))
        || manifest::reviewed_grants(rights)?.contains_key(alias)
    {
        return Err(format!("VM {vm:?} requires separate reviewed driver permission and IPC imports for {alias:?}"));
    }
    Ok(())
}

fn run(receipt_out: &mut Option<receipt::Receipt>) -> Result<()> {
    Transaction::execute(|tx| dispatch(receipt_out, tx))
}

fn dispatch(receipt_out: &mut Option<receipt::Receipt>, transaction: &mut Option<Transaction>) -> Result<()> {
    let usage = "usage: wros-deployer inspect-recovery MODULE.wasm\n       wros-deployer verify-driver-trust POLICY DRIVER_SHA256\n       wros-deployer status --state-directory DIRECTORY\n       wros-deployer deploy DEPLOYMENT.xml --policy-root DIRECTORY --runtime EXECUTABLE (--yes | --confirm-manifest ID=SHA256) [--max-risk 0..10] [--allow-unsigned ITEM=SHA256 | --allow-invalid-signature ITEM=SHA256] [--elf-verifier EXECUTABLE] [--runtime-elf-signer CERT.pem] [--require-signed] [--allow-unsigned-elf ID=SHA256 | --allow-invalid-elf-signature ID=SHA256] [--confirm-security-warnings] [--cosign EXECUTABLE --scratch-directory DIRECTORY] [--dds-exchange-payload HEX] [--dds-timeout-ms MS] [--audit-output FILE.json]\n       wros-deployer plan|review|verify|authorize|service|run|resume DEPLOYMENT.xml --policy-root DIRECTORY [--risk-report none|0..10 for plan/review/verify/authorize/run/resume] [--accept-recommendations-through-risk --risk-accept-threshold default|0..10 for review/authorize/run] [--cosign EXECUTABLE --scratch-directory DIRECTORY for verify/authorize/service/run/resume] [--allow-unsigned ITEM=SHA256 | --allow-invalid-signature ITEM=SHA256 for verify/authorize/run; ITEM is VM or VM/LIBRARY_NAMESPACE] [--elf-verifier EXECUTABLE for verify/run with drivers] [--allow-unsigned-elf ID=SHA256 | --allow-invalid-elf-signature ID=SHA256 | --driver-trust ID=POLICY for verify/run] [--driver-root DIRECTORY for run with drivers] [--runtime EXECUTABLE optionally for plan/review/verify build checks] [--runtime EXECUTABLE (--cgroup-parent DIRECTORY | --supervisor-cgroup DIRECTORY) for authorize/service/run/resume] [--state-directory DIRECTORY required for authorize/service/resume and managed run]";
    let mut args = std::env::args().skip(1);
    let requested_action = args.next().ok_or(usage)?;
    if requested_action == "scenario-driver-lease-probe" {
        #[cfg(feature = "scenario-isolated")]
        {
            let hardware = args.next().ok_or("missing simulation virtual hardware")?;
            if args.next().is_some() { return Err("unexpected simulation lease probe arguments".into()); }
            print!("{}", wros_deployer::scenario_driver_leases::probe(&hardware)?);
            return Ok(());
        }
        #[cfg(not(feature = "scenario-isolated"))]
        return Err("simulation entry is absent from this deployer build".into());
    }
    let scenario_preview = requested_action == "scenario-plan";
    let simulation = requested_action == "scenario-run" || scenario_preview;
    if simulation && !cfg!(feature = "scenario-isolated") { return Err("simulation entry is absent from this deployer build".into()); }
    let action = if scenario_preview { "verify".to_string() } else if simulation { "run".to_string() } else { requested_action };
    if action == "deploy" {
        return wros_deployer::one_click::cli_deploy(args);
    }
    if action == "verify-driver-trust" {
        let policy = args.next().ok_or("expected a protected driver trust policy and driver SHA-256")?;
        let digest = args.next().ok_or("expected a protected driver trust policy and driver SHA-256")?;
        if args.next().is_some() { return Err("unexpected driver trust verification argument".into()); }
        DriverTrust::load(std::path::Path::new(&policy), None, &digest)?;
        println!("VALID-DRIVER-TRUST-ATTESTATION");
        return Ok(());
    }
    if action == "receipt-schema" {
        if args.next().is_some() { return Err(usage.into()); }
        print!("{}", include_str!("../protocol/deployment-observation-v1.schema.json"));
        return Ok(());
    }
    if action == "status" {
        if args.next().as_deref() != Some("--state-directory") {
            return Err(usage.into());
        }
        let path = args.next().ok_or(usage)?;
        if args.next().is_some() {
            return Err(usage.into());
        }
        let status = state::status(std::path::Path::new(&path))?;
        let boot = if status.current_boot { "current" } else { "previous" };
        println!("INFO Recorded deployment state from the {boot} boot. Process liveness is unverified.");
        for instance in status.instances {
            println!(
                "INFO Recorded VM {:?} generation {}, phase {}, restarts {}",
                instance.id, instance.generation, instance.phase, instance.restarts
            );
        }
        return Ok(());
    }
    #[cfg(feature = "recovery-preflight")]
    if action == "inspect-recovery" {
        let module = args.next().ok_or(usage)?;
        if args.next().is_some() {
            return Err(usage.into());
        }
        let report = wros_deployer::recovery_module::inspect_file(std::path::Path::new(&module))
            .map_err(|e| e.to_string())?;
        println!("Recovery candidate SHA-256 {}", report.sha256);
        println!(
            "Entry {} function {}. Private memory {} to {} pages. Static instructions {}.",
            report.entry,
            report.function,
            report.initial_pages,
            report.maximum_pages,
            report.instructions
        );
        println!("Host imports 0. Read-only preflight. Deployment and recovery authority require separate approval.");
        return Ok(());
    }
    if !matches!(
        action.as_str(),
        "plan" | "review" | "verify" | "authorize" | "service" | "run" | "resume"
    ) {
        return Err(usage.into());
    }
    let _signals = if matches!(action.as_str(), "authorize" | "run" | "resume") {
        Some(supervisor::Signals::install()?)
    } else {
        None
    };
    let executing = matches!(action.as_str(), "run" | "resume");
    let manifest = offline::manifest_path(std::path::Path::new(&args.next().ok_or(usage)?))?;
    let mut options = BTreeMap::new();
    let mut accept_through_risk = false;
    let mut accept_threshold = None;
    let mut risk_report = None;
    let mut exceptions = BTreeMap::new();
    let mut elf_exceptions = BTreeMap::new();
    let mut receipt_fd = None;
    let mut receipt_operation = None;
    let mut receipt_bundle = None;
    let mut receipt_policy = None;
    let mut receipt_modules = Vec::new();
    let mut receipt_policy_preview = false;
    let mut scenario_options = BTreeMap::new();
    while let Some(key) = args.next() {
        if manifest::native_preload_request(&key) {
            return Err(manifest::NATIVE_PRELOAD_REFUSED.into());
        } else if simulation && matches!(key.as_str(), "--scenario-permit-fd" | "--scenario-run-id" | "--scenario-attempt-id" |
            "--scenario-generation" | "--scenario-job-sha256" | "--scenario-plan-sha256" | "--scenario-closure-sha256" | "--scenario-witness-fd" |
            "--scenario-rig" | "--scenario-case" | "--scenario-image-sha256" | "--scenario-production-permissions-sha256" | "--scenario-candidate-sha256" | "--scenario-dds") {
            let value = args.next().ok_or("missing simulation option")?;
            if scenario_options.insert(key, value).is_some() { return Err("duplicate simulation option".into()); }
        } else if action == "authorize" && key == "--receipt-policy-preview" {
            if receipt_policy_preview { return Err("duplicate receipt policy preview".into()); }
            receipt_policy_preview = true;
        } else if matches!(action.as_str(), "authorize" | "run") && key == "--receipt-module" {
            if receipt_modules.len() >= 8 { return Err("too many receipt modules".into()); }
            receipt_modules.push(receipt::parse_module(&args.next().ok_or("missing receipt module")?)?);
        } else if matches!(action.as_str(), "authorize" | "run") && matches!(key.as_str(), "--receipt-fd" | "--receipt-operation" | "--receipt-bundle-digest" | "--receipt-policy-digest") {
            let value = args.next().ok_or("missing receipt option")?;
            match key.as_str() {
                "--receipt-fd" if receipt_fd.is_none() => receipt_fd = Some(value.parse::<i32>().map_err(|_| "invalid receipt descriptor")?),
                "--receipt-operation" if receipt_operation.is_none() => receipt_operation = Some(value),
                "--receipt-bundle-digest" if receipt_bundle.is_none() => receipt_bundle = Some(value),
                "--receipt-policy-digest" if receipt_policy.is_none() => receipt_policy = Some(value),
                _ => return Err("duplicate receipt option".into()),
            }
        } else if wros_deployer::dds_link::legacy_cli_flag_request(&key) {
            return Err(wros_deployer::dds_link::LEGACY_ROS_BYPASS_REFUSED.into());
        } else if action != "service" && (key == "--risk-report" || key.starts_with("--risk-report=")) {
            if risk_report.is_some() {
                return Err("duplicate --risk-report option".into());
            }
            let value = match key.strip_prefix("--risk-report=") {
                Some(value) => value.into(),
                None => args.next().ok_or("missing --risk-report value")?,
            };
            risk_report = Some(review::RiskReport::parse(&value)?);
        } else if matches!(action.as_str(), "review" | "authorize" | "run")
            && key == "--accept-recommendations-through-risk"
        {
            if accept_through_risk {
                return Err("duplicate --accept-recommendations-through-risk".into());
            }
            accept_through_risk = true;
        } else if matches!(action.as_str(), "review" | "authorize" | "run")
            && (key == "--risk-accept-threshold" || key.starts_with("--risk-accept-threshold="))
        {
            if accept_threshold.is_some() {
                return Err("duplicate --risk-accept-threshold".into());
            }
            let value = match key.strip_prefix("--risk-accept-threshold=") {
                Some(value) => value.into(),
                None => args.next().ok_or("missing --risk-accept-threshold value")?,
            };
            accept_threshold = Some(review::acceptance_threshold(&value)?);
        } else if matches!(action.as_str(), "verify" | "authorize" | "run")
            && matches!(
                key.as_str(),
                "--allow-unsigned" | "--allow-invalid-signature"
            )
        {
            let value = args.next().ok_or(usage)?;
            let (id, digest) = value.split_once('=').ok_or(usage)?;
            let kind = if key == "--allow-unsigned" {
                Signature::Unsigned
            } else {
                Signature::Invalid
            };
            if exceptions
                .insert(id.to_owned(), (digest.to_owned(), kind))
                .is_some()
            {
                return Err("duplicate signature exception for one Wasm image".into());
            }
        } else if matches!(action.as_str(), "verify" | "run")
            && matches!(key.as_str(), "--allow-unsigned-elf" | "--allow-invalid-elf-signature")
        {
            let value = args.next().ok_or(usage)?;
            let (id, digest) = value.split_once('=').ok_or(usage)?;
            let kind = if key == "--allow-unsigned-elf" {
                Signature::Unsigned
            } else {
                Signature::Invalid
            };
            if elf_exceptions
                .insert(id.to_owned(), (digest.to_owned(), kind))
                .is_some()
            {
                return Err("duplicate signature exception for one ELF driver".into());
            }
        } else if matches!(action.as_str(), "verify" | "run") && key == "--driver-trust" {
            let value = args.next().ok_or("missing driver trust policy")?;
            let (id, path) = value.split_once('=').ok_or("invalid driver trust policy")?;
            if !manifest::libraries::identifier(id) || path.is_empty() ||
                options.insert(format!("--driver-trust:{id}"), std::path::PathBuf::from(path)).is_some() {
                return Err("invalid or duplicate driver trust policy".into());
            }
        } else if key == "--policy-root" || key == "--runtime"
            || matches!(action.as_str(), "verify" | "run") && key == "--elf-verifier"
            || (action == "run" || scenario_preview) && key == "--driver-root"
            || matches!(
                action.as_str(),
                "verify" | "authorize" | "service" | "run" | "resume"
            ) && matches!(key.as_str(), "--cosign" | "--scratch-directory")
            || (scenario_preview || matches!(action.as_str(), "authorize" | "service" | "run" | "resume"))
                && matches!(
                    key.as_str(),
                    "--cgroup-parent" | "--supervisor-cgroup" | "--state-directory"
                )
        {
            let value = args.next().ok_or(usage)?;
            if options
                .insert(key, std::path::PathBuf::from(value))
                .is_some()
            {
                return Err(usage.into());
            }
        } else {
            return Err(usage.into());
        }
    }
    #[cfg(feature = "scenario-isolated")]
    let mut scenario_scope = if simulation && !scenario_preview { Some(scenario_authorization::Scope::new(&scenario_options)?) } else { None };
    let rig_simulation = simulation && scenario_options.contains_key("--scenario-rig");
    let crash_simulation = rig_simulation && scenario_options.get("--scenario-case").is_some_and(|value| value == "wasm-crash-isolation");
    #[cfg(feature = "scenario-isolated")]
    let mut scenario_completion: Option<scenario_authorization::Completion> = None;
    #[cfg(feature = "scenario-isolated")]
    let mut prepared_dds: Option<supervisor::PreparedDds> = None;
    if simulation && (!exceptions.is_empty() || !elf_exceptions.is_empty() || options.keys().any(|key| key.starts_with("--driver-trust:")) || accept_through_risk || accept_threshold.is_some() ||
        options.contains_key("--state-directory") || options.contains_key("--supervisor-cgroup")) {
        return Err("simulation does not accept signature exceptions, durable approvals or automatic restart".into());
    }
    if scenario_preview && (scenario_options.keys().any(|key| !matches!(key.as_str(), "--scenario-rig" | "--scenario-case" | "--scenario-dds")) ||
        !rig_simulation || !scenario_options.get("--scenario-rig").is_some_and(|value| std::path::Path::new(value).is_absolute()) ||
        !matches!(scenario_options.get("--scenario-dds").map(String::as_str), None | Some("true") | Some("false"))) {
        return Err("scenario-plan requires an official rig, case and valid DDS option".into());
    }
    #[cfg(feature = "scenario-isolated")]
    if scenario_preview {
        scenario_authorization::validate_rig_profile(scenario_options.get("--scenario-case").ok_or("missing simulation case")?,
            scenario_options.get("--scenario-dds").is_some_and(|value| value == "true"))?;
    }
    if receipt_policy_preview && (receipt_fd.is_some() || receipt_operation.is_some() || receipt_bundle.is_some() || receipt_policy.is_some() || !receipt_modules.is_empty()) {
        return Err("policy preview cannot issue a deployment receipt".into());
    }
    if receipt_fd.is_some() || receipt_operation.is_some() || receipt_bundle.is_some() || receipt_policy.is_some() || !receipt_modules.is_empty() {
        *receipt_out = Some(receipt::Receipt::new(receipt_fd.ok_or("missing receipt descriptor")?,
            receipt_operation.as_deref().ok_or("missing receipt operation")?, receipt_bundle.as_deref().ok_or("missing receipt bundle digest")?,
            receipt_policy.as_deref().ok_or("missing receipt policy digest")?, receipt_modules)?);
    }
    if accept_through_risk != accept_threshold.is_some() {
        return Err("use --accept-recommendations-through-risk together with --risk-accept-threshold default|0..10".into());
    }
    let risk_report = risk_report.unwrap_or_default();
    if let Some(root) = options.get("--supervisor-cgroup") {
        let parent = service::root_path(root)?.join("workloads");
        if options.insert("--cgroup-parent".into(), parent).is_some() {
            return Err("--supervisor-cgroup and --cgroup-parent are mutually exclusive".into());
        }
        if !options.contains_key("--state-directory") {
            return Err("managed execution requires durable approval".into());
        }
    }
    let policies = options.get("--policy-root").ok_or(usage)?;
    let verifier = if matches!(
        action.as_str(),
        "verify" | "authorize" | "service" | "run" | "resume"
    ) {
        Some((
            options.get("--cosign").ok_or(usage)?,
            options.get("--scratch-directory").ok_or(usage)?,
        ))
    } else {
        None
    };
    let root = manifest.parent().ok_or("deployment directory missing")?;
    let bundle_error = |e: String| if executing { offline::incomplete(e) } else { e };
    let bundle = manifest::pin_directory(root).map_err(bundle_error)?;
    let manifest_name = std::path::Path::new(manifest.file_name().ok_or("deployment file name missing")?);
    let mut documents = Bundle::new(&bundle);
    let graph = documents.expand(manifest_name, Kind::Deployment).map_err(bundle_error)?;
    let mut plan = deployment(&graph.xml).map_err(bundle_error)?;
    let mut journal = options
        .get("--state-directory")
        .map(|p| state::Journal::open(p, root))
        .transpose()?;
    if executing {
        let tx = transaction.insert(Transaction::plan(policies, root, &plan, &graph.digest)?);
        if let Err(error) = tx.prepare(&mut documents, manifest_name, &plan) {
            if action == "resume" && error == offline::E_BUNDLE_INCOMPLETE {
                eprintln!("no matching durable approval for incomplete deployment");
            }
            return Err(error);
        }
        tx.bind_driver_readers(&mut plan)?;
    } else if plan.lockfile.is_some() {
        let closure = offline::Closure::prepare(&mut documents, manifest_name, &plan)?;
        plan.bind_driver_readers(&closure)?;
    }
    if simulation && (plan.processes.len() != 1 || plan.supervisor.is_some() || !plan.dds_links.is_empty() ||
        plan.drivers.iter().filter_map(|driver| driver.attachment.as_ref()).any(|attachment| attachment.aimdk.is_some()) ||
        (!rig_simulation && !plan.drivers.is_empty()) ||
        plan.processes.iter().any(|vm| vm.libraries.ordered.len() > 7 || (!rig_simulation && (!vm.libraries.ordered.is_empty() || vm.recommendations.is_some())) || vm.boot_start || vm.crash_restart ||
            vm.module_id.is_none() || vm.engine != if crash_simulation { manifest::Engine::Aot } else { manifest::Engine::Interpreter })) {
        return Err("simulation deployment exceeds its approved profile".into());
    }
    if receipt_out.is_some() && (plan.processes.len() != 1 || !plan.drivers.is_empty() || plan.processes[0].libraries.ordered.len() > 7) {
        return Err("receipt handoff requires one VM, at most seven libraries and no native drivers".into());
    }
    if action == "service" {
        print!(
            "{}",
            service::unit(
                &plan,
                &manifest,
                &std::env::current_exe().map_err(|e| e.to_string())?,
                &options
            )?
        );
        return Ok(());
    }
    let authorizing = action == "authorize";
    let interactive = !simulation && matches!(action.as_str(), "review" | "authorize" | "run");
    if interactive {
        review::require_terminal()?;
    }
    let manifest_digest = graph.digest;
    let execution = if executing || authorizing {
        if plan.supervisor.is_some() && !options.contains_key("--supervisor-cgroup") {
            return Err(
                "supervisor XML budgets require --supervisor-cgroup; refusing to ignore them"
                    .into(),
            );
        }
        if !plan.drivers.is_empty()
            && (action != "run" || options.contains_key("--state-directory")
                || plan.processes.iter().any(|vm| vm.boot_start || vm.crash_restart))
        {
            return Err("native provider execution requires an explicit run without automatic restart".into());
        }
        if unsafe { libc::geteuid() } != 0 {
            return Err("run requires the privileged deployment supervisor".into());
        }
        Some((
            verification::protected(options.get("--runtime").ok_or(usage)?, root, false)?,
            options.get("--cgroup-parent").ok_or(usage)?,
        ))
    } else {
        None
    };
    let features = if let Some((runtime, _)) = &execution {
        let features = wros_deployer::runtime_features::Features::inspect(runtime, root)?;
        features.require_scene()?;
        Some(features)
    } else {
        None
    };
    if (action == "resume" || authorizing) && journal.is_none() {
        return Err("authorize/resume require a durable state directory".into());
    }
    let approved_binding = if executing || authorizing || scenario_preview {
        let value = binding(&manifest_digest, &manifest, &plan, &options, root).map_err(bundle_error)?;
        if let Some(j) = &journal {
            if j.existing() || action == "resume" {
                j.check(&value)?;
            }
        }
        Some(value)
    } else {
        None
    };
    if let Some(path) = options.get("--supervisor-cgroup") {
        let limits = service::budget(&plan)?;
        let m = plan.supervisor.as_ref().unwrap();
        println!("INFO Independent supervisor root {:?}; manager memory {} bytes, tasks {}, CPU {} microseconds per 100000, CPUs {}, NUMA nodes {}; workload memory {} bytes, tasks {}; service cap {} bytes and {} tasks, including 4 MiB and 4 control tasks. These caps do not reserve hardware or guarantee real-time response.", path,
            m.memory_bytes, m.pids, m.cpu_micros, m.cpus.as_ref().map(ToString::to_string).unwrap_or_else(|| "inherited".into()),
            m.memory_nodes.as_ref().map(ToString::to_string).unwrap_or_else(|| "inherited".into()),
            limits.workload_memory, limits.workload_tasks, limits.memory, limits.tasks);
        if executing {
            service::prepare(path, &plan)?;
        } else if authorizing {
            wros_deployer::cgroup::require_inactive(path)?;
        }
    }
    if action == "resume" {
        let j = journal.as_ref().unwrap();
        for vm in &plan.processes {
            if let Some(kind) = j.entry(&vm.id)?.waiver {
                exceptions.insert(vm.id.clone(), (vm.digest.clone(), kind));
            }
            for (name, kind) in &j.entry(&vm.id)?.library_waivers {
                let lib = vm.libraries.ordered.iter().find(|lib| &lib.namespace == name)
                    .ok_or("durable library exception targets an absent module")?;
                exceptions.insert(format!("{}/{}", vm.id, name), (lib.digest.clone(), *kind));
            }
        }
        println!("INFO Resuming only durable XML-authorized cold starts. The stored review is unchanged; no motion authority or running memory is restored.");
    }
    let mut approved = BTreeMap::new();
    let mut launches = Vec::new();
    for (id, (digest, _)) in &exceptions {
        if !plan
            .processes
            .iter()
            .any(|vm| (&vm.id == id && &vm.digest == digest)
                || vm.libraries.ordered.iter().any(|lib| id == &format!("{}/{}", vm.id, lib.namespace) && &lib.digest == digest))
        {
            return Err(format!(
                "signature exception does not match a submitted VM and digest or library and digest: {id:?}"
            ));
        }
    }
    if let Some(maximum) = accept_threshold {
        eprintln!("WARNING: adopting scored recommendations at or below {maximum}/10. Other recommendations require individual review. Initial deployment requires final confirmation.");
    }
    println!("deployment {:?}; manifest SHA256 {manifest_digest}", plan.id);
    println!("INFO Deployment configuration inputs {:?}", graph.inputs);
    review::show_deployment(&plan, risk_report);
    for (id, (digest, _)) in &elf_exceptions {
        if !plan
            .drivers
            .iter()
            .any(|driver| &driver.id == id && &driver.digest == digest)
        {
            return Err(format!(
                "ELF signature exception does not match a driver and digest: {id:?}"
            ));
        }
    }
    for name in options.keys().filter(|name| name.starts_with("--driver-trust:")) {
        let id = name.strip_prefix("--driver-trust:").unwrap();
        if !plan.drivers.iter().any(|driver| driver.id == id) { return Err("driver trust policy names an absent driver".into()); }
        if elf_exceptions.contains_key(id) { return Err("driver trust and signature waiver cannot be combined".into()); }
    }
    let mut native_launches = BTreeMap::new();
    for driver in &plan.drivers {
        let trust = options.get(&format!("--driver-trust:{}", driver.id))
            .map(|path| DriverTrust::load(path, Some(root), &driver.digest)).transpose()?;
        if let Some((_, kind)) = elf_exceptions.get(&driver.id) {
            review::show_signature_exception(*kind, &driver.id, risk_report);
        }
        if executing || scenario_preview {
            let elf = options.get("--elf-verifier").ok_or("run requires --elf-verifier for native drivers")?;
            let driver_root = options.get("--driver-root").ok_or("run requires --driver-root for native drivers")?;
            let attachment = driver.attachment.as_ref().ok_or("run needs an explicit driver attachment")?;
            // The first client in launch order starts the single provider.
            let vm = plan.processes.iter().find(|p| attachment.serves(&p.id))
                .ok_or("driver has no launch client")?.id.clone();
            if attachment.shared() {
                println!("INFO Shared read-only driver {:?} approved clients {:?}", driver.id, attachment.clients().collect::<Vec<_>>());
            }
            println!("INFO Driver {:?} for VM {:?}, alias {:?}, sandbox {:?}, UID/GID {:?}, memory {} bytes, tasks {}, CPU {} per 100000, request deadline budget {}ms, private network and read-only filesystem, operation {}.",
                     driver.id, vm, attachment.alias, attachment.sandbox, attachment.identity,
                     attachment.memory_bytes, attachment.pids, attachment.cpu_micros, attachment.request_millis, attachment.aimdk.map_or("buffer.read",|r|r.key));
            let exception = elf_exceptions.get(&driver.id).map(|(_, kind)| *kind);
            let trusted_unsigned = trust.is_some();
            let admitted = verification::NativeAdmission::prepare(elf, root, &bundle, policies, driver, exception, trust)
                .map_err(|error| bundle_error(format!("ELF driver {:?}: {error}", driver.id)))?;
            println!("INFO Driver {:?} preflight {:?} for SHA256 {}", driver.id, admitted.verdict(), driver.digest);
            if attachment.aimdk.is_some_and(|r| r.operation!="agibot.read") && admitted.verdict()!=Signature::Verified {
                return Err("this platform endpoint requires a verified driver".into());
            }
            if trusted_unsigned {
                println!("INFO Unsigned driver {:?} has a verified independent source and two-person trust attestation", driver.id);
            } else if admitted.verdict() != Signature::Verified {
                eprintln!("WARNING: {:?} ELF launch authorized by explicit exception for {:?} at SHA256 {}",
                          admitted.verdict(), driver.id, driver.digest);
            }
            native_launches.entry(vm).or_insert_with(Vec::new)
                .push(native::Launch::new(driver.clone(), admitted, driver_root, root)?);
            continue;
        } else if let Some((_, scratch)) = verifier {
            let elf = options
                .get("--elf-verifier")
                .ok_or("verify requires --elf-verifier for native drivers")?;
            let verdict = verification::verify_driver(elf, scratch, root, &bundle, policies, driver)
                .map_err(|error| format!("ELF driver {:?}: {error}", driver.id))?;
            if driver.attachment.as_ref().is_some_and(|a| a.shared()) && verdict != Signature::Verified {
                return Err("shared read-only drivers require a verified signature".into());
            }
            if let Some(trust) = &trust {
                if verdict != Signature::Unsigned { return Err("driver trust applies only to a confirmed unsigned image".into()); }
                trust.verify()?;
                println!("INFO Unsigned driver {:?} has a verified independent source and two-person trust attestation", driver.id);
            } else if verdict == Signature::Verified {
                println!("INFO ELF CMS signature verified for driver {:?}", driver.id);
            } else if elf_exceptions
                .get(&driver.id)
                .is_some_and(|(_, kind)| *kind == verdict)
            {
                eprintln!("WARNING: {:?} ELF admitted for preflight by explicit exception for {:?} at SHA256 {}", verdict, driver.id, driver.digest);
            } else {
                return Err(format!(
                    "{:?} ELF signature rejected for {:?}",
                    verdict, driver.id
                ));
            }
        } else if trust.is_some() {
            return Err("trusted unsigned driver requires an ELF verifier".into());
        } else if sha256(local_file(&bundle, &driver.file)?)? != driver.digest {
            return Err(format!("driver digest mismatch for {}", driver.id));
        }
        println!("INFO Local driver {:?}, vendor version {:?}, format {:?}, file {:?}, SHA256 {}, exclusive device {:?}, encrypted local attachment required.",
                 driver.id,driver.vendor_version,driver.kind,driver.file,driver.digest,driver.hardware_id);
    }
    let mut runtime_check = wros_deployer::runtime_features::Check {
        runtime: options.get("--runtime").map(|p| p.as_path()), bundle: root, features,
    };
    let mut prepared = Vec::with_capacity(plan.processes.len());
    let mut receipt_observed = Vec::new();
    for vm in &plan.processes {
        let module = root.join(&vm.module);
        let file = local_file(&bundle, &vm.module).map_err(bundle_error)?;
        let policy = verification::policy(policies, &vm.policy, root).map_err(bundle_error)?;
        let mut rights = if action == "resume" {
            journal.as_ref().unwrap().entry(&vm.id)?.rights.clone()
        } else {
            match &vm.recommendations {
                Some(p) => {
                    let policy_graph = documents.expand(p, Kind::Recommendations)?;
                    println!("INFO VM {:?} recommendation inputs {:?}, SHA256 {}", vm.id, policy_graph.inputs, policy_graph.digest);
                    recommendations(&policy_graph.xml)?
                }
                None => BTreeMap::new(),
            }
        };
        #[cfg(feature = "scenario-isolated")]
        {
            if executing || authorizing || scenario_preview {
                let isolated_dds = rig_simulation && scenario_options.get("--scenario-dds").map(String::as_str) == Some("true");
                manifest::validate_communication_scope(&rights, isolated_dds)?;
            }
            if simulation && rights.keys().any(|key| matches!(manifest::Permission::from_key(key),
                Some(manifest::Permission::SceneOperation { .. } | manifest::Permission::DdsOperation { .. }))) {
                return Err("external scene and DDS grants are outside the isolated simulation profile".into());
            }
            if rig_simulation {
                scenario_authorization::validate_communication(scenario_options.get("--scenario-case").ok_or("missing simulation case")?, &rights)?;
            }
        }
        if simulation && !rig_simulation {
            if !rights.is_empty() { return Err("simulation permission recommendations must be empty".into()); }
            rights.insert(manifest::HIDE_ABI.into(), true);
            rights.insert(manifest::HIDE_SELF_REPORT.into(), true);
        }
        if rig_simulation && (!rights.contains_key("abi") && !rights.contains_key(manifest::HIDE_ABI) ||
            !rights.contains_key(manifest::SELF_REPORT) && !rights.contains_key(manifest::HIDE_SELF_REPORT)) {
            return Err("simulation rig must explicitly decide the default interfaces".into());
        }
        println!("INFO VM {:?}, module {:?}, SHA256 {}, signature policy {:?}, VM policy {:?}, memory limit {} bytes, task limit {}",vm.id,vm.module,vm.digest,vm.policy,vm.vm_policy,vm.memory_bytes,vm.pids);
        println!("INFO VM {:?} execution engine {:?}", vm.id, vm.engine);
        if let Some(policy) = vm.aot_policy {
            println!("INFO VM {:?} AOT compilation policy {:?}", vm.id, policy);
        }
        println!("INFO VM kernel device policy: null read/write; zero/random/urandom read only; other device opens and all mknod denied. This grants no guest imports or paths.");
        println!("INFO Recommendations {:?}, cold start at boot {}, authorized crash restart {}. Motion requires fresh safety confirmation and operator approval.",vm.recommendations,vm.boot_start,vm.crash_restart);
        println!("INFO Guest identity {:?}, CPU budget {} microseconds per 100000 microseconds, at most {} crash restarts, restart delay {} milliseconds. New network, IPC, UTS, mount and cgroup namespaces; private read-only /tmp image; no core files; at most 256 open descriptors.",vm.identity,vm.cpu_micros,vm.restart_limit,vm.restart_delay_ms);
        println!("INFO Allowed CPUs {}, memory nodes {}. Unspecified sets inherit the delegated parent; placement is not exclusive core reservation or a real-time guarantee. CPU quota can delay execution.",
                 vm.cpus.as_ref().map(ToString::to_string).unwrap_or_else(|| "inherited".into()),
                 vm.memory_nodes.as_ref().map(ToString::to_string).unwrap_or_else(|| "inherited".into()));
        let mut secondary_verification = true;
        let mut admitted = None;
        let main_image;
        if let Some((exe, scratch)) = verifier {
            let admission = verification::admit_image(exe, scratch, root, file, &vm.digest, &policy, vm.module_id.as_deref());
            if (executing || authorizing) && supervisor::stopping() {
                if let Some(j) = &mut journal {
                    if j.existing() {
                        j.stop(false)?;
                    }
                }
                return Err("operator stop cancelled verification".into());
            }
            let admission = admission.map_err(bundle_error)?;
            let result = admission.signature;
            main_image = admission.module;
            if let Some((_, kind)) = exceptions.get(&vm.id) {
                eprintln!(
                    "WARNING: operator requested {:?} signature exception for VM {:?} at SHA256 {}",
                    kind, vm.id, vm.digest
                );
                review::show_signature_exception(*kind, &vm.id, risk_report);
            }
            if result == Signature::Verified {
                println!(
                    "INFO WSEA policy and signature verified for VM {:?}, SHA256 {}",
                    vm.id, vm.digest
                );
            } else if exceptions
                .get(&vm.id)
                .is_some_and(|(_, kind)| *kind == result)
            {
                secondary_verification = false;
                eprintln!("WARNING: {:?} module admitted by explicit exception; VM verification disabled for {:?} at SHA256 {}", result, vm.id, vm.digest);
            } else {
                return Err(bundle_error(format!("{:?} signature rejected for {:?}", result, vm.id)));
            }
        } else {
            main_image = verification::snapshot_for_review(file, &vm.digest)?;
        }
        let imports = guest_imports::inspect(&main_image.0).map_err(|e| format!("VM {:?}: {e}", vm.id))?;
        let imports = if interactive || verifier.is_some() { guest_imports::require_complete(imports)? } else { imports };
        if simulation && !rig_simulation && !matches!(&imports, guest_imports::ImportAssessment::Complete { imports } if imports.is_empty()) {
            return Err("simulation requires a fully assessed module with no imports".into());
        }
        review::show_imports(&vm.id, &imports, &vm.libraries.requires, risk_report);
        if receipt_out.is_some() { receipt_observed.push(receipt::Module { role: "main".into(), name: vm.id.clone(), sha256: receipt::hash_frozen(&main_image.0)? }); }
        let libraries = wasm_library_admission::prepare(vm, &main_image.0, &bundle, root, policies, verifier, executing || scenario_preview, receipt_out.is_some(),
            &exceptions, risk_report)?;
        if receipt_out.is_some() { receipt_observed.extend(libraries.observed.iter().cloned()); }
        if executing || scenario_preview { admitted = Some(verification::FrozenFile(supervisor::retained(main_image.0)?)); }
        let policy = if (executing || authorizing || scenario_preview || !vm.libraries.ordered.is_empty()) && secondary_verification {
            let secondary = verification::policy(
                policies,
                vm.vm_policy.as_ref().ok_or_else(|| bundle_error(
                    "signed run requires vm-policy with an independent VM-owned state directory".into(),
                ))?,
                root,
            ).map_err(bundle_error)?;
            verification::equivalent_vm_policy(&policy, &secondary).map_err(bundle_error)?;
            println!("INFO VM secondary verification policy {:?}; identical trust rules with a separate VM-owned rollback store",secondary);
            secondary
        } else {
            policy
        };
        review::show_rights(if action == "resume" { "durable approval" } else { "recommendations" }, &vm.id, &rights, risk_report);
        manifest::validate_dds_grants_against_links(&vm.id, &rights, &plan.dds_links)?;
        let assessment = runtime_check.assess(&imports, &vm.libraries.requires, &rights)?;
        if rights.is_empty() && action != "resume" {
            println!("INFO VM {:?} has no recommended decisions (recommendations file {:?}). Bound abi and permission.report need no manual exposure. For each hidden interface use its exact edit command.", vm.id, vm.recommendations);
            if assessment.blocked.is_empty() { println!("INFO VM {:?} needs no manual interface edits to link the declared imports.", vm.id); }
        }
        if action != "resume" { assessment.show(&vm.id, "recommendations"); }
        if interactive && assessment.immutable_blocker { assessment.ensure_linkable(&vm.id)?; }
        prepared.push((vm, module, policy, rights, imports, admitted, secondary_verification, libraries));
    }
    if let Some(receipt) = receipt_out.as_mut() {
        receipt.admitted(&plan.id, approved_binding.as_deref().ok_or("missing review binding")?, receipt_observed)?;
        if interactive {
            let mut proposed = Vec::new();
            for (vm, _, _, rights, _, _, _, _) in &prepared {
                let prior = if let Some(saved) = journal.as_ref().filter(|saved| saved.existing()) {
                    Some(&saved.entry(&vm.id)?.rights)
                } else { None };
                proposed.extend(rights.iter().map(|(permission, allowed)|
                    (vm.id.clone(), permission.clone(), *allowed, prior.and_then(|rows| rows.get(permission).copied()))));
            }
            receipt.permission_plan(proposed)?;
        }
        receipt.emit(if interactive { "awaiting_approval" } else { "verified" })?;
    }
    // No prompt may adopt an earlier VM before admission of its dependencies.
    let mut blocked_previews = Vec::new();
    for (vm, module, policy, mut rights, imports, admitted, secondary_verification, libraries) in prepared {
        if interactive {
            rights = review::approve(&vm.id, rights, risk_report, accept_threshold,
                |pending| runtime_check.assess(&imports, &vm.libraries.requires, pending))?;
            manifest::validate_dds_grants_against_links(&vm.id, &rights, &plan.dds_links)?;
            #[cfg(feature = "scenario-isolated")]
            if executing || authorizing { manifest::validate_communication_scope(&rights, false)?; }
            for driver in &plan.drivers {
                if let Some(a) = driver.attachment.as_ref().filter(|a| a.serves(&vm.id)) {
                    review::approve_payload(&driver.id, &vm.id, a.request_bytes, a.response_bytes, accept_threshold)?;
                }
            }
            review::show_rights("effective decisions", &vm.id, &rights, risk_report);
        }
        let effective = runtime_check.assess(&imports, &vm.libraries.requires, &rights)?;
        if interactive || action == "resume" { effective.show(&vm.id, "effective decisions"); }
        if let Err(problem) = effective.ensure_linkable(&vm.id) {
            if executing || authorizing || interactive { return Err(problem); }
            blocked_previews.push(problem);
        }
        let drivers = native_launches.remove(&vm.id).unwrap_or_default();
        if executing || authorizing || scenario_preview {
            for attachment in plan.drivers.iter().filter_map(|d| d.attachment.as_ref()).filter(|a| a.serves(&vm.id)) {
                require_driver_authority(&vm.id, &attachment.alias, &attachment.grant(), &rights)?;
            }
        }
        approved.insert(
            vm.id.clone(),
            if authorizing {
                state::Entry::for_service(
                    rights.clone(),
                    exceptions.get(&vm.id).map(|(_, kind)| *kind),
                )
            } else {
                state::Entry::reviewed(
                    rights.clone(),
                    exceptions.get(&vm.id).map(|(_, kind)| *kind),
                )
            },
        );
        approved.get_mut(&vm.id).unwrap().library_waivers = libraries.waivers;
        let module = if admitted.is_some() {
            std::path::PathBuf::from(supervisor::IMAGE_PATH)
        } else {
            module
        };
        let mut argv = vec![
            "--log-color".into(),
            "disable".into(),
            "--wasm-set-main-module-name".into(),
            vm.id.clone(),
            vm.engine.argument().into(),
            "--debug-permissions".into(),
            if crash_simulation { "limited" } else { "none" }.into(),
            "--debug-dump-force".into(),
            "none".into(),
            "--enable-warning".into(),
            "wros_deployer_managed".into(),
            "--runtime-memtag-mode".into(),
            "sync".into(),
            "--runtime-memtag-action".into(),
            "crash".into(),
            "--ros-scene-create".into(),
            vm.id.clone(),
            "--ros-scene-bind".into(),
            vm.id.clone(),
            vm.id.clone(),
        ];
        if crash_simulation { argv.extend(["--debug-fault-action".into(), "exit".into()]); }
        if let Some(policy) = vm.aot_policy {
            argv.extend(["--runtime-llvm-jit-policy".into(), policy.into()]);
        }
        if rights.is_empty() {
            println!("INFO VM {:?} has no reviewed interface or resource permissions.", vm.id);
        }
        for (alias, grant) in manifest::reviewed_grants(&rights)? {
            if grant.binding == "dds-link" {
                continue;
            }
            argv.extend(["--ros-scene-grant".into(), vm.id.clone(), alias.into(), grant.kind.into(),
                         grant.target.into(), grant.binding.into(), grant.operations.join(",")]);
        }
        // Plan the static routes even before the supervisor creates one-use channels.
        let routes = plan.drivers.iter().filter_map(|d| d.attachment.as_ref().map(|a| (d, a)))
            .filter(|(_, a)| a.serves(&vm.id) && rights.get(&a.grant()) == Some(&true))
            .collect::<Vec<_>>();
        use wros_deployer::agibot as platform;
        for (namespace, codec, version) in [
            (platform::NAMESPACE,platform::CODEC,&vm.aimdk_version),
            (platform::AGILEX_NAMESPACE,platform::AGILEX_CODEC,&vm.agilex_version),
            (platform::BOOSTER_NAMESPACE,platform::BOOSTER_CODEC,&vm.booster_version),
            (platform::BOSTON_DYNAMICS_NAMESPACE,platform::BOSTON_DYNAMICS_CODEC,&vm.boston_dynamics_version),
            (platform::CLEARPATH_NAMESPACE,platform::CLEARPATH_CODEC,&vm.clearpath_version),
            (platform::DEEP_ROBOTICS_NAMESPACE,platform::DEEP_ROBOTICS_CODEC,&vm.deep_robotics_version),
            (platform::DOBOT_NAMESPACE,platform::DOBOT_CODEC,&vm.dobot_version),
            (platform::DOOSAN_NAMESPACE,platform::DOOSAN_CODEC,&vm.doosan_version),
            (platform::ELEPHANT_NAMESPACE,platform::ELEPHANT_CODEC,&vm.elephant_version),
            (platform::FANUC_NAMESPACE,platform::FANUC_CODEC,&vm.fanuc_version),
            (platform::FLEXIV_NAMESPACE,platform::FLEXIV_CODEC,&vm.flexiv_version),
            (platform::FOURIER_NAMESPACE,platform::FOURIER_CODEC,&vm.fourier_version),
            (platform::FRANKA_NAMESPACE,platform::FRANKA_CODEC,&vm.franka_version),
            (platform::HELLO_ROBOT_NAMESPACE,platform::HELLO_ROBOT_CODEC,&vm.hello_robot_version),
            (platform::KINOVA_NAMESPACE,platform::KINOVA_CODEC,&vm.kinova_version),
            (platform::KUKA_NAMESPACE,platform::KUKA_CODEC,&vm.kuka_version)] {
            if let Some(version)=version {
                argv.extend(["--ros-scene".into(),vm.id.clone(),"platform_extension.version".into(),namespace.into(),version.clone()]);
            }
            if rights.get(codec)==Some(&true) || routes.iter().any(|(_,a)|a.aimdk.is_some_and(|r|r.namespace()==namespace)) {
                argv.extend(["--ros-scene".into(),vm.id.clone(),"platform_extension".into(),namespace.into(),"enable".into()]);
                if rights.get(codec)!=Some(&true) {
                    argv.extend(["--ros-scene".into(),vm.id.clone(),"platform_extension.codec".into(),namespace.into(),"deny".into()]);
                }
            }
        }
        for spec in platform::EXTRA_PLATFORMS {
            if let Some(version) = vm.extra_platform_versions.get(spec.id) {
                argv.extend(["--ros-scene".into(), vm.id.clone(), "platform_extension.version".into(), spec.namespace.into(), version.clone()]);
            }
            if rights.get(spec.codec) == Some(&true) || routes.iter().any(|(_, a)| a.aimdk.is_some_and(|r| r.namespace() == spec.namespace)) {
                argv.extend(["--ros-scene".into(), vm.id.clone(), "platform_extension".into(), spec.namespace.into(), "enable".into()]);
                if rights.get(spec.codec) != Some(&true) {
                    argv.extend(["--ros-scene".into(), vm.id.clone(), "platform_extension.codec".into(), spec.namespace.into(), "deny".into()]);
                }
            }
        }
        if !routes.is_empty() {
            argv.extend(["--ros-scene-driver-budget".into(), vm.id.clone(), routes.len().to_string(), vm.driver_budget_bytes.to_string()]);
            for (driver, route) in routes {
                argv.extend(["--ros-scene-grant".into(), vm.id.clone(), route.alias.clone(), "driver".into(),
                    driver.hardware_id.clone(), "registered-driver".into(), native::IMPORTS.join(",")]);
                if let Some(endpoint)=route.aimdk {
                    if !endpoint.selected_in(vm) {
                        return Err(format!("platform endpoint {} and the VM release disagree",endpoint.key));
                    }
                    argv.extend(["--ros-scene".into(),vm.id.clone(),"platform_extension.bind".into(),endpoint.namespace().into(),route.alias.clone()]);
                }
            }
        }
        let mut clock_policy = false;
        for (name, enabled) in rights {
            use manifest::Permission;
            let permission = Permission::from_key(&name).ok_or("unknown reviewed permission")?;
            if matches!(permission, Permission::ClockInterface(_) | Permission::ClockGrant(_)) && !clock_policy {
                argv.extend(["--wasip1-single-create".into(), vm.id.clone(),
                             "--wasip1-single-enable".into(), vm.id.clone()]);
                clock_policy = true;
            }
            let decision = if enabled { "allow" } else { "deny" };
            match permission {
                Permission::HideSelfReport | Permission::HideAbi => {
                    let interface = if permission == Permission::HideAbi { "abi" } else { manifest::SELF_REPORT };
                    println!("INFO VM {:?} ROSv2 interface {interface}: hidden", vm.id);
                    argv.extend(["--ros-scene-interface".into(), vm.id.clone(),
                                 interface.into(), "hidden".into()]);
                }
                Permission::RosInterface(name) => {
                    println!("INFO VM {:?} ROSv2 interface {}: {}", vm.id, name, decision);
                    argv.extend([
                        "--ros-scene-interface".into(), vm.id.clone(), name.into(), decision.into(),
                    ]);
                }
                Permission::LegacyRosAbi { host, interface } => {
                    println!("INFO VM {:?} deprecated legacy ABI version {interface}: {decision}; requires the separately compiled {host} module", vm.id);
                    for command in ["create", "enable", "interface"] {
                        argv.extend([format!("--{host}-single-{command}"), vm.id.clone()]);
                    }
                    argv.extend([interface.into(), decision.into()]);
                }
                Permission::ClockInterface(name) => {
                    println!("INFO VM {:?} WASIp1 clock interface {}: {}", vm.id, name, decision);
                    argv.extend(["--wasip1-single-interface".into(), vm.id.clone(), name.into(), decision.into()]);
                }
                Permission::ClockGrant(name) => {
                    println!("INFO VM {:?} WASIp1 clock read permission {}: {}", vm.id, name, decision);
                    let option = if enabled { "--wasip1-single-grant" } else { "--wasip1-single-deny" };
                    argv.extend([option.into(), vm.id.clone(), name.into()]);
                }
                Permission::Metadata { kind, alias, target, operation } => {
                    println!("INFO VM {:?} metadata grant {:?}, {} {:?}, operation {}: {}", vm.id, alias, kind, target, operation, decision);
                }
                Permission::SelfReport(selector) => {
                    println!("INFO VM {:?} report selector {:?}: {}", vm.id, selector,
                        if enabled { "no reduction for this selector" } else { "deny" });
                    if !enabled {
                        argv.extend(["--ros-scene".into(), vm.id.clone(), "permission.report".into(), selector.into(), "deny".into()]);
                    }
                }
                Permission::LocalOperation { kind, alias, operation } => {
                    println!("INFO VM {:?} local {} resource {:?} operation {}: {}", vm.id, kind, alias, operation, decision);
                }
                #[cfg(feature = "scenario-isolated")]
                Permission::Communication { kind, alias, operation } => {
                    println!("INFO VM {:?} communication {} resource {:?} operation {}: {}", vm.id, kind, alias, operation, decision);
                }
                Permission::SceneOperation { kind, alias, target, binding, operation } => {
                    println!("INFO VM {:?} scene {} resource {:?} ({}, {}) operation {}: {}", vm.id, kind, alias, target, binding, operation, decision);
                }
                Permission::DdsOperation { link, kind, alias, target, wire_type, operation } => {
                    println!("INFO VM {:?} DDS link {:?} {} {:?} ({}, {}) operation {}: {}", vm.id, link, kind, alias, target, wire_type, operation, decision);
                }
                Permission::DriverRead(alias) => {
                    println!("INFO VM {:?} native driver {:?} buffer.read: {}", vm.id, alias, decision);
                }
                Permission::BoosterCodec => println!("INFO VM {:?} Booster local wire conversion: {}",vm.id,decision),
                Permission::BostonDynamicsCodec => println!("INFO VM {:?} BostonDynamics local wire conversion: {}",vm.id,decision),
                Permission::ClearpathCodec => println!("INFO VM {:?} Clearpath local wire conversion: {}",vm.id,decision),
                Permission::DeepRoboticsCodec => println!("INFO VM {:?} DeepRobotics local wire conversion: {}",vm.id,decision),
                Permission::DobotCodec => println!("INFO VM {:?} Dobot local wire conversion: {}",vm.id,decision),
                Permission::DoosanCodec => println!("INFO VM {:?} Doosan local wire conversion: {}",vm.id,decision),
                Permission::ElephantCodec => println!("INFO VM {:?} Elephant local wire conversion: {}",vm.id,decision),
                Permission::FanucCodec => println!("INFO VM {:?} Fanuc local wire conversion: {}",vm.id,decision),
                Permission::FlexivCodec => println!("INFO VM {:?} Flexiv local wire conversion: {}",vm.id,decision),
                Permission::FourierCodec => println!("INFO VM {:?} Fourier local wire conversion: {}",vm.id,decision),
                Permission::FrankaCodec => println!("INFO VM {:?} Franka local wire conversion: {}",vm.id,decision),
                Permission::HelloRobotCodec => println!("INFO VM {:?} HelloRobot local wire conversion: {}",vm.id,decision),
                Permission::KinovaCodec => println!("INFO VM {:?} Kinova local wire conversion: {}",vm.id,decision),
                Permission::KukaCodec => println!("INFO VM {:?} Kuka local wire conversion: {}",vm.id,decision),
                Permission::PlatformCodec(spec) => println!("INFO VM {:?} {} local wire conversion: {}",vm.id,spec.id,decision),
                Permission::AgilexCodec => println!("INFO VM {:?} AgileX local wire conversion: {}",vm.id,decision),
                Permission::AimdkCodec => println!("INFO VM {:?} AgiBot local CDR conversion: {}",vm.id,decision),
                Permission::AimdkDriver(alias, route) => println!("INFO VM {:?} platform driver {:?} endpoint {}: {}",vm.id,alias,route,decision),
            }
        }
        if verifier.is_none() {
            println!(
                "Admission preview argv {:?}",
                [
                    "wasm",
                    "secure",
                    "verify",
                    module.to_str().ok_or("non-UTF8 module")?,
                    "--policy",
                    policy.to_str().ok_or("non-UTF8 policy")?
                ]
            );
        }
        if secondary_verification {
            argv.extend([
                "--secure".into(),
                if vm.module_id.is_some() { "named-module" } else { "module" }.into(),
                module.display().to_string(),
                policy.display().to_string(),
            ]);
            if let Some(id) = &vm.module_id { argv.push(id.clone()); }
        }
        argv.extend(libraries.argv);
        argv.extend(["--run".into(), module.display().to_string()]);
        println!("VM argv {:?}", argv);
        if let Some(module) = admitted {
            launches.push(supervisor::Launch {
                process: vm.clone(),
                module,
                libraries: libraries.images,
                arguments: argv,
                drivers,
            });
        }
    }
    if !blocked_previews.is_empty() { return Err(blocked_previews.join("\n")); }
    #[cfg(feature = "scenario-isolated")]
    if scenario_preview {
        if launches.len() != 1 { return Err("scenario-plan requires exactly one VM".into()); }
        let dds = scenario_options.get("--scenario-dds").is_some_and(|value| value == "true");
        if dds { supervisor::validate_simulation_dds_identities(&launches)?; }
        documents.revalidate()?;
        let current = binding(&manifest_digest, &manifest, &plan, &options, root)?;
        if Some(current.as_str()) != approved_binding.as_deref() { return Err("scenario review inputs changed".into()); }
        let launch = &launches[0];
        let rights = &approved.get(&launch.process.id).ok_or("missing reviewed simulation rights")?.rights;
        let case = scenario_options.get("--scenario-case").ok_or("missing simulation case")?;
        if dds { scenario_authorization::validate_communication(case, rights)?; }
        else if case == "deployment" { scenario_authorization::require_non_ros(launch, rights)?; }
        let (modules, drivers) = scenario_authorization::rig_facts(launch)?;
        let rig = scenario_options.get("--scenario-rig").ok_or("missing simulation rig")?;
        println!("SCENARIO_DEPLOYMENT_SHA256={manifest_digest}");
        println!("SCENARIO_RIG_SHA256={}", scenario_authorization::rig_digest(std::path::Path::new(rig), root)?);
        if dds { println!("SCENARIO_SROS_TEMPLATE_SHA256={}", scenario_authorization::template_digest(case, root)?); }
        println!("SCENARIO_REVIEW_BINDING_SHA256={current}");
        println!("SCENARIO_EFFECTIVE_POLICY_SHA256={}", receipt::policy_digest(&current, &approved));
        println!("SCENARIO_MODULE_FACTS_SHA256={modules}");
        println!("SCENARIO_DRIVER_FACTS_SHA256={drivers}");
        if dds { println!("SCENARIO_COMMUNICATION_GRANTS_SHA256={}", scenario_authorization::communication_grants_sha256(rights)?); }
        return Ok(());
    }
    if receipt_policy_preview {
        documents.revalidate()?;
        let current = binding(&manifest_digest, &manifest, &plan, &options, root)
            .map_err(|error| format!("could not revalidate the reviewed policy: {error}"))?;
        if Some(current.as_str()) != approved_binding.as_deref() { return Err("reviewed deployment changed during policy preview".into()); }
        println!("PLAN_POLICY_SHA256={}", receipt::policy_digest(&current, &approved));
        return Ok(());
    }
    if let Some(receipt) = receipt_out.as_mut() {
        receipt.effective_policy(receipt::policy_digest(approved_binding.as_deref().ok_or("missing review binding")?, &approved), &approved)?;
    }
    if let Some((runtime, parent)) = execution {
        if interactive {
            review::confirm_deployment(&action, &plan.id, &manifest_digest)?;
        }
        if supervisor::stopping() {
            if let Some(j) = journal.as_mut().filter(|j| j.existing()) {
                j.stop(false)?;
            }
            return Err("operator stop cancelled deployment before authorization".into());
        }
        documents.revalidate().map_err(bundle_error)?;
        let current_binding = binding(&manifest_digest, &manifest, &plan, &options, root)
            .map_err(|error| bundle_error(format!("could not revalidate the reviewed deployment before launch: {error}")))?;
        if Some(current_binding.as_str()) != approved_binding.as_deref() {
            return Err(bundle_error("reviewed executable, trust policy or deployment path changed before launch".into()));
        }
        #[cfg(feature = "scenario-isolated")]
        if simulation {
            let launch = launches.first().ok_or("missing sealed simulation module")?;
            let effective = receipt::policy_digest(&current_binding, &approved);
            let rights = &approved.get(&launch.process.id).ok_or("missing simulation effective permissions")?.rights;
            scenario_completion = Some(scenario_scope.take().ok_or("missing simulation authorization")?.authorize(root, &manifest_digest, &current_binding, launch, &effective, rights)?);
            documents.revalidate()?;
            scenario_completion.as_ref().unwrap().check_rig(root)?;
            prepared_dds = scenario_completion.as_ref().unwrap().prepare_dds(root)?;
            if binding(&manifest_digest, &manifest, &plan, &options, root)? != current_binding || supervisor::stopping() {
                return Err("simulation deployment changed during authorization".into());
            }
        }
        if authorizing {
            if !options.contains_key("--supervisor-cgroup") {
                wros_deployer::cgroup::require_inactive(parent)?;
            }
            if supervisor::stopping() {
                if let Some(j) = journal.as_mut().filter(|j| j.existing()) {
                    j.stop(false)?;
                }
                return Err("operator stop cancelled authorization".into());
            }
            journal.as_mut().unwrap().approve(
                approved_binding.unwrap(),
                state::boot_id()?,
                approved,
            )?;
            if let Some(receipt) = receipt_out.as_mut() { receipt.emit("approved")?; }
            println!("INFO Reviewed authority saved. No process was started. The independent supervisor may now invoke resume; changed configuration requires fresh review.");
            return Ok(());
        }
        // Exclude every competing manager before reclaim can signal a prior
        // tree or resume can consume its approval. Keep the full reviewed set
        // reserved even when only a subset has an automatic cold-start grant.
        #[cfg(feature = "scenario-isolated")]
        let identities = if prepared_dds.is_some() { supervisor::reserve_simulation_dds(parent, &plan.id, &launches)? }
            else { supervisor::reserve(parent, &plan.id, &launches)? };
        #[cfg(not(feature = "scenario-isolated"))]
        let identities = supervisor::reserve(parent, &plan.id, &launches)?;
        if let Some(j) = &mut journal {
            if j.existing() {
                let ids = launches
                    .iter()
                    .map(|l| l.process.id.as_str())
                    .collect::<Vec<_>>();
                wros_deployer::cgroup::Hierarchy::reclaim(parent, &plan.id, &ids)?;
            }
            if supervisor::stopping() {
                if j.existing() {
                    j.stop(false)?;
                }
                return Err("operator stop cancelled admission".into());
            }
            let boot = state::boot_id()?;
            if action == "resume" {
                let active = j.resume(
                    boot,
                    &launches.iter().map(|l| &l.process).collect::<Vec<_>>(),
                )?;
                launches.retain(|l| active.contains(&l.process.id));
                let delay = launches
                    .iter()
                    .map(|l| l.process.restart_delay_ms)
                    .max()
                    .unwrap_or(0);
                println!(
                    "INFO Automatic cold-start delay {} milliseconds, no motion authority",
                    delay
                );
                let until =
                    std::time::Instant::now() + std::time::Duration::from_millis(u64::from(delay));
                while std::time::Instant::now() < until {
                    if supervisor::stopping() {
                        j.stop(false)?;
                        return Err("operator stop cancelled automatic restart".into());
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            } else {
                j.approve(approved_binding.unwrap(), boot, approved)?;
            }
            if launches.is_empty() {
                println!(
                    "INFO No instance has an automatic cold-start grant for this state and boot."
                );
                if let Some(receipt) = receipt_out.as_mut() { receipt.emit("not_started")?; }
                return transaction.take().ok_or("missing deployment transaction")?.not_started();
            }
        }
        let tx = transaction.as_mut().ok_or("missing deployment transaction")?;
        tx.activate()?;
        println!("INFO Starting reviewed VM deployment with runtime {:?}, delegated cgroup {:?}. Boot registration is not performed by this command.",runtime,parent);
        if let Some(receipt) = receipt_out.as_mut() { receipt.emit("deploying")?; }
        #[cfg(feature = "scenario-isolated")]
        let supervised = if simulation {
            let completion = std::cell::RefCell::new(scenario_completion.as_mut().ok_or("missing simulation witness")?);
            let mut crash = |pid, record: &str| completion.borrow_mut().crash(pid, record);
            let mut dds_active = |worker: &supervisor::SimulationDdsObservation| completion.borrow_mut().dds_active(worker);
            let mut dds_terminal = |code, signal, reason: &str, operations: &[supervisor::SimulationDdsOperation]|
                completion.borrow_mut().dds_terminal(code, signal, reason, operations);
            let dds = prepared_dds.as_ref().map(|prepared| supervisor::SimulationDdsHooks { prepared, active: &mut dds_active, terminal: &mut dds_terminal });
            supervisor::run_reserved_simulation(&runtime, parent, &plan.id, &launches, journal.as_mut(), &identities, tx,
                receipt_out.as_mut(), &mut |pid| completion.borrow_mut().started(pid), &mut |driver| completion.borrow_mut().driver(driver),
                &mut || completion.borrow_mut().running(),
                if crash_simulation { Some(&mut crash) } else { None },
                &mut |events| completion.borrow_mut().cgroup_events(events), dds)
        } else {
            supervisor::run_reserved_observing(&runtime, parent, &plan.id, &launches, journal.as_mut(), &identities, receipt_out.as_mut(), tx)
        };
        #[cfg(not(feature = "scenario-isolated"))]
        let supervised = supervisor::run_reserved_observing(&runtime, parent, &plan.id, &launches, journal.as_mut(), &identities, receipt_out.as_mut(), tx);
        #[cfg(feature = "scenario-isolated")]
        let supervised = if let Some(completion) = scenario_completion.take() {
            let outcome = if supervised.is_err() { "failed" } else if supervisor::stopping() { "stopped" } else { "completed" };
            simulation_result(supervised, completion.finish(outcome))
        } else { supervised };
        supervised?;
        if let Some(receipt) = receipt_out.as_mut() { receipt.emit("stopped")?; }
    }
    Ok(())
}

#[cfg(feature = "scenario-isolated")]
fn simulation_result(supervised: Result<()>, witness: Result<()>) -> Result<()> {
    match (supervised, witness) {
        (Err(cause), Err(witness)) => Err(format!("{cause}; simulation witness unavailable: {witness}")),
        (Err(cause), Ok(())) => Err(cause),
        (Ok(()), result) => result,
    }
}

#[cfg(all(test, feature = "scenario-isolated"))]
mod simulation_result_tests {
    use super::{require_driver_authority, simulation_result};

    #[test]
    fn startup_failure_is_preserved_when_no_terminal_witness_can_be_written() {
        let error = simulation_result(Err("worker admission failed".into()), Err("witness sequence incomplete".into())).unwrap_err();
        assert!(error.contains("worker admission failed"));
        assert!(error.contains("witness sequence incomplete"));
        assert!(simulation_result(Ok(()), Err("witness sequence incomplete".into())).is_err());
    }

    #[test]
    fn sros_grants_do_not_replace_driver_authority_or_share_its_alias() {
        let mut rights = ["capability.open", "driver.connect", "driver.submit", "driver.result", "driver.disconnect",
            "driver/sensor/buffer.read", "communication/context/sros-context/context.open"]
            .into_iter().map(|key| (key.to_owned(), true)).collect();
        assert!(require_driver_authority("app", "sensor", "driver/sensor/buffer.read", &rights).is_ok());
        let platform_grant = wros_deployer::agibot::Route::find("1.1.0:read:/aima/hal/imu/chest/state").unwrap().grant("sensor");
        assert!(require_driver_authority("app", "sensor", &platform_grant, &rights).is_err());
        rights.insert(platform_grant.clone(), true);
        assert!(require_driver_authority("app", "sensor", &platform_grant, &rights).is_ok());
        rights.insert("driver/sensor/buffer.read".into(), false);
        assert!(require_driver_authority("app", "sensor", "driver/sensor/buffer.read", &rights).is_err());
        rights.insert("driver/sensor/buffer.read".into(), true);
        rights.insert("driver.connect".into(), false);
        assert!(require_driver_authority("app", "sensor", "driver/sensor/buffer.read", &rights).is_err());
        rights.insert("driver.connect".into(), true);
        rights.insert("communication/context/sensor/context.open".into(), true);
        assert!(require_driver_authority("app", "sensor", "driver/sensor/buffer.read", &rights).is_err());
    }
}

fn main() {
    let mut receipt = None;
    if let Err(e) = run(&mut receipt) {
        if let Some(receipt) = receipt.as_mut() {
            if receipt.fail_before_start().is_err() { eprintln!("wros-deployer: receipt delivery failed"); }
        }
        eprintln!("wros-deployer: {e}");
        std::process::exit(1)
    }
}
