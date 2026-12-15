# 关节状态只读部署

适用于 `uwvm_ros_v2.platform_extension.robot_state.v1`。每条连接只有一个固定版本和一个读取操作。现场授权机器人网关、MuJoCo 或 Digit LLAPI 的持有进程在驱动沙箱外运行。现场服务拥有的网络和设备权限不会传入 Wasm 或原生驱动。

## 采样期限和退出

部署器默认不设置会话到期时间，也不为省略 `request-millis` 的附件注入请求期限。只读采样可在现有协议中传 `INT64_MAX`，表示等待数据或取消。该值属于带符号纳秒时间戳的保留值，不能与当前时刻相加。普通截止时间必须晚于当前单调时钟。显式提供 `request-millis` 时，其值为正整数，换算成纳秒必须可表示。超过预算的请求会被拒绝。

旧清单已经写入的 `request-millis="120000"` 仍具有约束力。升级时请重新生成并审核清单、权限和签名。只读无期限轮询本身不需要 `clock.steady`。启动握手继续校验凭据、对端进程存活、描述符和绑定，并响应主管取消。权限撤销、对端退出、主动停止以及设备联锁依然生效。禁止把只读无期限值用于运动或需要联锁的指令。

测试工具独立限制子进程运行时间，系统 QEMU 测试的 90 秒等待只在 `tests/support/attachment_provisioner.rs`。交互运行使用 `wros-deployer run`，审批后的一次只读作业可用下文的 `deploy`。验收时须核对驱动实际收到的头部截止时间、断连清理和错误路由拒绝结果，同时保留适用于设备的命令时效和停机策略。

## 准备

1. 核对 SDK 中的 `platform/robot_state/models.json` 和 `routes.json`。准备匹配该架构的 VM、`tools/ros_scene/robot_state_driver.cpp` 编译产物、WROS 部署器、Wasm 验签程序和受信任的 ELF 签名证书。
2. 为 VM、驱动和来源分别分配非 root UID。为各 VM 和驱动独立保留运行资源。来源进程不得与任何 VM 或驱动共用 UID。来源与部署器必须共享单调时钟命名空间。
3. 按[本地部署指南](README.md)配置独立的策略根目录。准备 `admission.policy`、`vm.policy` 和 `publisher.pem`。样例授权的模块 ID 是 `main`。VM 的回退保护目录由 VM 身份独占，权限 0700。验证和运行工作目录由部署器独占，权限 0700，使用普通磁盘文件系统。信任根、策略、工作目录及驱动根不属于提交包。
4. 受保护的驱动根下准备 `driver/`，包含对应架构的动态加载器、库及空 `proc/`。原生驱动在独立的 cgroup、命名空间和受限系统调用环境中执行。它只使用已交付的连接。生产部署按现场安全要求单独隔离来源服务。
5. 在驱动根的 `robot-state-peers/` 下，以合约 SHA-256 的小写十六进制为唯一文件名，绑定 Unix 流套接字。推荐由管理进程先绑定并把 FD 传给已降权的来源服务，再由来源身份调用 listen。SDK 支持 `python3 -m robot_state.peer --bound-fd 3 --peer-uid 0 ...`。此处 0 表示发起连接的部署器为 root。已经以 root 身份 listen 的套接字不符合非 root 来源要求。

## 生成并审查

把签名后的文件放在同一新目录下，文件名为 `guest.wasm` 和 `provider`。以下仅演示已授权的离线仿真。SDK 的 `platform` 目录在 PYTHONPATH 中。

现场负责人需为 VM 和驱动分别指定内存、进程和 CPU 配额。生成工具不再填入测试环境的配额。Python 调用也必须提供 `vm_memory_bytes`、`vm_pids`、`vm_cpu_micros` 以及对应的 `driver_*` 参数。下面的示例使用现场环境变量。设备独立的看门狗、命令有效期和操作员取消仍然生效。

```sh
python3 -m robot_state.deployment --profile "$SITE_PROFILE" --bundle "$BUNDLE" \
  --hardware-id "$HARDWARE_ID" --vm-uid "$VM_UID" --driver-uid "$DRIVER_UID" --site-uid "$SITE_UID" \
  --vm-memory-bytes "$VM_BYTES" --vm-pids "$VM_PIDS" --vm-cpu-micros "$VM_CPU_US" \
  --driver-memory-bytes "$DRIVER_BYTES" --driver-pids "$DRIVER_PIDS" --driver-cpu-micros "$DRIVER_CPU_US"
```

审批前，按[离线激活](configuration-dependencies.md#离线激活)在入口 XML 中固定锁文件，覆盖签名后的模块、驱动和权限文件。核对文件和摘要后审查建议权限。VM 的 `robot-state-version` 必须与 `robot-state-route` 的版本完全一致。允许的操作仅为该版本的 `:read:/state`，别名为 `joint-state`。只有实际导入本地稳态时钟的程序才需要 `--steady-clock`。禁止通配路由、变更机型后沿用旧摘要或将现场发布者视作厂商授权证明。

```sh
wros-deployer run "$BUNDLE/deployment.xml" \
  --policy-root "$POLICIES" --runtime "$VM_BINARY" --cosign "$COSIGN" \
  --scratch-directory "$PRIVATE_DISK" --elf-verifier "$VM_BINARY" \
  --driver-root "$DRIVER_ROOT" --cgroup-parent "$DELEGATED_GROUP"
```

使用 `run` 时现场管理员需交互审查，运行前需有合法的委派资源和独立服务。VM 在私有挂载命名空间中使用新的磁盘目录和只读根，主模块及库位于 `/wros-images`。本路径拒绝 tmpfs、ramfs、系统临时目录和共享内存目录。VM 的回退保护存储仍为单独挂载。来源 UID 不符、方向不符、摘要不匹配、过期请求、非法数值或超限帧均应中止读取。退出后由管理进程回收工作树并关闭来源连接。

## 可选接口与结束条件

原 75 条只读合约保留原摘要。新增四条 `-site-full` 和一条 `agility-digit-observation` 后，切换配置必须同时更新清单、精确路由、权限及对应站点。WRJ1 与 WDO1 仍使用单一 `robot_state.read`，无法请求发布、控制或命令权限。WDO1 的返回帧至少需要 873 字节（含结果码）。

对导入 `wire.encode` 或 `wire.decode` 的模块，使用 SDK 的 `--wire-codec` 生成 `robot_state.codec` 建议。对主动创建和读取单调时钟的模块，另用 `--steady-clock` 申请本地时钟。均须独立审查。未授予编解码器权限时，这两个导入保持隐藏。

原生驱动在完整发送一条只读观测后，可依据内核对已绑定进程的退出通知结束等待。未完成的分帧传输、身份错误及校验失败仍按失败处理。此路径只用于只读状态流。部署器对驱动提前结束的保护保持不变。

## 验收

[清单测试](../../tests/robot_state.rs) 对每个配置检查签名合约的精确路由、版本、预算和身份隔离。运行时仓库中的 `test/0084.ros-runtime/check_robot_state.py` 可以生成等待后续签名的确定性验收模块。部署测试用独立的临时测试 CA、指定架构驱动和离线样本，未使用厂商私钥或实机权限。不得将验收用自动确认或测试根证书移入生产。

## 签名只读作业的一键部署

部署方先配置专用站点 UID、硬件编号、只读驱动沙箱、可委派的 cgroup v2 父组、独立回退状态和签名策略。工作目录使用部署身份独占的磁盘目录，模式为 0700。输出目录应由部署身份控制。将长期保存的回执写入受保护的持久存储，并由站点归档。

```bash
observer=(wros-deployer deploy "$BUNDLE/deployment.xml"
  --policy-root "$POLICIES" --cosign "$COSIGN"
  --runtime "$SIGNED_VM" --require-signed
  --runtime-elf-signer "$VM_SIGNER" --elf-verifier "$ELF_VERIFIER"
  --driver-root "$DRIVER_ROOT" --scratch-directory "$PRIVATE_DISK"
  --cgroup-parent "$DELEGATED_GROUP" --max-risk "$APPROVED_RISK")
"${observer[@]}" --print-approval
```

预览显示建议授权、站点身份、资源和指纹，不会验收设备或启动程序。确认摘要包括清单及其引用、权限文件、签名策略与证书、部署器、VM、验证工具、运行目录和风险参数。原来仅对主 XML 计算的摘要失效。审批人员须核对设备资产及身份、权限、风险和所有签名主体。将审核通过的完整 `observer=<SHA256>` 单独保存在受保护配置中，禁止启动脚本自动采纳刚刚生成的摘要。

```bash
"${observer[@]}" --confirm-manifest "$APPROVED_OBSERVER" --audit-output "$AUDIT_JSON"
```

受监管执行必须提供审计文件。指定驱动或启用授权时，单独传 `--yes` 不足以放行。驱动和 VM 使用各自的身份、资源组及受限文件系统。原厂 SDK、DDS 凭据和硬件权限留在独立站点进程。只有 `robot_state` 的已注册读端点可进入该流程。驱动需同步更新，支持交付首帧后通过专用描述符报告一次。旧驱动、没有收到有效帧、站点离线或不匹配、驱动或 VM 异常退出均不得判为成功。此入口不安排上电或崩溃自动重启。运动控制继续由独立审批与硬件联锁管理。

`wros-deploy/2` 在受保护目录内锁定文件名，原子写入 `STARTED` 和最终 `PASS` 或 `FAIL`。执行时把 stderr 的 `INFO deployment attempt` 与本次退出码一同采集。监控须验证相同的 `attempt_id` 和 `approval_sha256`、`stage=complete`、已签名且受监管、VM 正常退出、授权和驱动摘要匹配、每个驱动的 `observation_delivered=true`。预览只有 `PREVIEW`。未取得锁、突然断电、介质故障或强制终止时，文件可能缺失、停在开始状态或属于上次作业。任何不匹配、读写报错或失败退出都应触发现场告警。单次回执只证明该次采样交付，持续运行仍需独立的设备健康监控。

## 解释器与命令式 Guest 的启动权限

只读驱动权限和 WASIp1 启动权限分开审批。先核对准备签名的 Wasm 和编译器记录，再用 SDK 源码仓库中的 `src/qualification/bindings/robot_state_session_build.py check` 核对该文件的七个 ROS 函数，输出启动导入建议和签名能力位。新增启动接口不会增加驱动读写范围。能力位决定签名覆盖的导入范围，每条接口与资源仍须审核。

- `wasip1-startup` 的 name 必须精确匹配导入，包括可能的 `_wasm64` 后缀。expose 取 allow 或 deny。只静态链接、不会调用的受限操作可显式拒绝，回执会逐项列出告警。
- `wasip1-grant` 只授权已经允许的接口使用相应资源。标准输出和错误输出分开审核。命令进程不继承宿主环境。时钟操作与时钟源按原有规则独立审批。
- R 和 ECL 的嵌入式应用需要解包。SDK 只在显式选择 --private-workspace 时请求 `wasip1.grant.private-workspace`，还要审核相应文件导入。目录始终是受监管进程私有根中的 /scratch，使用每次启动新建的磁盘目录，禁止执行、提权及设备。设置 TMPDIR 和 HOME 为 /scratch，时区为 UTC。现场须监测磁盘容量，使用有配额和独立容量管理的工作盘，检查异常停机后的残留。
- 未授权的文件操作不能访问该目录。当前授权集合不提供宿主路径参数、标准输入读取、网络或符号链接创建。禁止把打印出的 VM 参数脱离监管器直接用于宿主执行。

SDK 的 --expect-startup-deny 只接受与 rights.xml 及回执完全匹配的已审阅告警。清单、权限、VM、驱动、部署器或应用发生变化后，重新生成审批摘要并由审批人核对。

## 预先审批的周期观测

配套 SDK 提供 `platform/robot_state/unattended.py` 和 `UNATTENDED.zh.md`。在外部独立审批部署摘要和服务计划后，`enable` 只登记一次，`run` 每轮启动完整受监管部署。每个服务必须独占持久状态目录和磁盘工作区。计划指定间隔、保留数量和正常关机后的启动权限。默认由授权人员核对未完成作业并隔离断电遗留目录。经独立审批的轮换计划可以为只读站点启用受限恢复，条件见配套 SDK 的 ROTATION.zh.md。`deploy` 本身仍执行单次作业。

使用 `UMask=0077` 时，部署器仅向受证明 VM 的指定组授予新建叶级 cgroup 目录的遍历权限。目录由 root 持有，模式为 0710。VM 沙箱通过只读视图核对内存与交换额度。父组和控制文件的权限保持不变。部署新版本后须重新审批。

## 逐次交付的计时

部署器使用同一 attempt_id 关联回执与标准错误中的阶段、提交记录。INFO deployment phase 的 elapsed_us 以单调时钟计量该阶段经过的微秒，包含该阶段中的审计写入和调度等待。INFO deployment commit 的 elapsed_us 独立记录一次回执提交，persisted=true 说明提交成功。两种计时存在包含关系，不能相加。回执中的 updated_unix_ms 在最后一次写入前取得。测量持久化完毕或 SDK 最终交付延迟时还要检查末次提交记录和对应的 VERIFIED。

监督模式下没有 DDS 交换时，准入和执行前相邻的重复核验合并在后一个边界。外部操作前后的复核、资源预留后的最终复核、签名、审批和回执同步保持启用。不要从单次 PASS、单次 CPU 采样或后续重读成功推断整个现场链路已可上线。

## 慢速介质和退出

正常的只读观测等待审计线程送达或返回错误。写入失败、队列饱和、线程异常或显式取消都会阻止成功。等待期间的 20 ms 唤醒只用于检查取消和错误。正常清理工作负载时等待 cgroup 为空，并响应停止信号。服务提供方须独立监控无进展、磁盘和事件积压。阻塞的接收端可能需要人工停止。对主动终止的进程升级清理和旧版驱动丢失的处理仍有各自的保护时序，不能用作正常作业的超时。

任何部署器重建都改变受审的二进制摘要。升级时重新核对站点配置、部署器、SDK、单元文件、运行时、驱动、密钥轮换和防回滚状态。禁止复用失效审批或静默重试已出现读取差异的副本。
