pub mod attachment;
pub mod agibot;
pub mod audit;
pub mod cgroup;
pub mod containment;
pub mod dds_link;
pub mod devices;
pub mod driver;
pub mod driver_trust;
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
pub mod receipt;
pub mod runtime_features;
#[cfg(feature = "recovery-preflight")]
pub mod recovery_module;
pub mod service;
pub mod state;
pub mod supervisor;
pub mod guest_observation;
#[cfg(feature = "scenario-isolated")]
pub mod simulation_dds;
#[cfg(feature = "scenario-isolated")]
pub mod scenario_crash;
#[cfg(feature = "scenario-isolated")]
pub mod scenario_driver_leases;
#[cfg(feature = "scenario-isolated")]
mod scenario_network;
#[cfg(feature = "scenario-isolated")]
mod scenario_operations;
#[cfg(feature = "scenario-isolated")]
mod scenario_profile;
#[cfg(feature = "scenario-isolated")]
mod scenario_scene;
#[cfg(feature = "scenario-isolated")]
mod scenario_session;
#[cfg(feature = "scenario-isolated")]
mod scenario_worker;
pub mod verdict;
pub mod verification;
mod workload_fs;

// A fork duplicates the other libtest threads' live flock descriptors until
// its child exits. Keep tests that fork or verify final-close semantics apart.
#[cfg(test)]
pub(crate) static FORK_AND_LOCK_TEST: std::sync::Mutex<()> = std::sync::Mutex::new(());
