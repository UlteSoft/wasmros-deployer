use std::fs::{self, File};
use std::path::PathBuf;
use wros_deployer::driver_trust::DriverTrust;
use wros_deployer::manifest::{sha256, DriverArtifact};
use wros_deployer::verdict::Signature;
use wros_deployer::verification::NativeAdmission;

#[test]
#[ignore = "requires an independently prepared attestation and real UWVM ELF verifier"]
fn real_native_unsigned_driver_requires_current_independent_trust() {
    let base = PathBuf::from(std::env::var_os("WROS_DRIVER_TRUST_FIXTURE").unwrap());
    let verifier = PathBuf::from(std::env::var_os("WROS_DRIVER_ELF_VERIFIER").unwrap());
    let bundle = base.join("bundle");
    let policies = base.join("policies");
    let policy = base.join("policy");
    let proof = base.join("proof");
    let directory = File::open(&bundle).unwrap();
    let digest = sha256(File::open(bundle.join("driver")).unwrap()).unwrap();
    let driver = DriverArtifact { id: "device".into(), file: "driver".into(), digest: digest.clone(),
        vendor_version: "fixture".into(), kind: "executable".into(), hardware_id: "fixture".into(),
        elf_signer: Some("vendor.pem".into()), attachment: None };
    assert!(NativeAdmission::prepare(&verifier, &bundle, &directory, &policies, &driver, None, None).is_err());
    let trust = DriverTrust::load(&policy, Some(&bundle), &digest).unwrap();
    let admission = NativeAdmission::prepare(&verifier, &bundle, &directory, &policies, &driver, None, Some(trust.clone())).unwrap();
    assert_eq!(admission.verdict(), Signature::Unsigned);
    let before = fs::read(&proof).unwrap();
    fs::write(&proof, b"changed").unwrap();
    assert!(NativeAdmission::prepare(&verifier, &bundle, &directory, &policies, &driver, None, Some(trust)).is_err());
    fs::write(&proof, before).unwrap();
}
