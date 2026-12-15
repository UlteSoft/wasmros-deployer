# Read-only robot_state deployment

Use the matching SDK, runtime, provider and deployer. Assign distinct unprivileged identities to the VM, driver and source. Audit the robot inventory ID, exact versioned route, frame budget and read operation. Before approval, pin the [offline lockfile](configuration-dependencies.md#offline-activation) for the signed module, driver and permissions in the entry XML. Review resource controls, the signing policy and a fresh approval digest before commissioning. The signed observer must produce a protected final receipt, verified driver delivery and a successful process exit. Monitor alert delivery separately. See the [operator guide](README.md) and [Chinese deployment example](../zh/robot-state.md).

## Command startup

Inspect the actual Wasm before signing. The SDK checkout contains src/qualification/bindings/robot_state_session_build.py. Its check command verifies the seven observer imports and reports the signing capability mask, startup imports and suggested rights. Approval stays with the operator.

- Each wasip1-startup names an exact import, including the _wasm64 suffix where present. Explicit denial permits static linkage and generates a warning. Review each denial individually.
- Each wasip1-grant must correspond to an enabled operation. Review stdout and stderr separately. The VM does not inherit the host environment. Clock interfaces and sources require independent decisions.
- R and ECL project extraction requires the extra private-workspace grant and matching file interfaces. Only the supervisor creates /scratch inside a new disk root for each generation. It blocks execution, device access and privilege elevation. TMPDIR and HOME point to /scratch and TZ is UTC. Monitor capacity and configure site disk quotas. Check for remnants after a hard shutdown. Never reuse a printed VM command outside supervision.
- No arbitrary host path, stdin read, network or symlink creation permission is available through this policy.

Use --expect-startup-deny only for reviewed denials matching both rights.xml and the receipt. Review a new approval digest after changing any artifact, policy or manifest.

## Repeated approved observations

The SDK supplies `platform/robot_state/unattended.py` and an operator guide in `UNATTENDED.zh.md`. Independently approve the deployment and service plan, enroll once with `enable`, then start `run`. Each cycle uses a full supervised deployment. Give each service its own persistent journal and private disk scratch directory. A plan specifies the polling delay, receipt retention and cold-start authority. Review interrupted work and quarantine remnants before resolving an incident. The deploy command still performs a single deployment.

With `UMask=0077` the deployer grants only traversal to the assigned group on the new attested VM cgroup directory, owned by root with mode 0710. The VM checks its memory and swap quotas through a read-only mount. Permissions on the parent and control files stay unchanged. Obtain a fresh approval after upgrading.
