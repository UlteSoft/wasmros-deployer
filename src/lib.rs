pub mod attachment;
pub mod agibot;
pub mod audit;
pub mod cgroup;
pub mod containment;
pub mod dds_link;
pub mod devices;
pub mod driver;
pub mod fast_sha256;
pub mod guest_imports;
pub mod import_permissions;
pub mod manifest;
pub mod one_click;
pub mod scene_routes;
pub mod ownership;
pub mod placement;
pub mod policy_audit;
pub mod recovery;
pub mod runtime_features;
#[cfg(feature = "recovery-preflight")]
pub mod recovery_module;
pub mod service;
pub mod state;
pub mod supervisor;
pub mod verdict;
pub mod verification;
mod workload_fs;

// A fork duplicates the other libtest threads' live flock descriptors until
// its child exits. Keep tests that fork or verify final-close semantics apart.
#[cfg(test)]
pub(crate) static FORK_AND_LOCK_TEST: std::sync::Mutex<()> = std::sync::Mutex::new(());
