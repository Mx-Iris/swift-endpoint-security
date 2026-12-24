# 0001 - Endpoint Security 的 Swift 封装：初始设计

- **状态**: Implemented
- **作者**: Mx-Iris
- **创建日期**: 2026-12-23
- **最后更新**: 2026-12-24
- **所属愿景**: 无
- **关联提案**: swift-proc 的 0001（libproc 封装的初始设计），本库沿用它的分层与命名约定
- **实现分支 / PR**: 已在本地快进合进 `main`
- **配套文档**: [使用指南](../Guides/SystemEvents.md)、[实现说明](../Internal/EndpointSecurityWrapperImplementation.md)、[已裁决的审查发现](../Internal/SettledReviewFindings.md)
- **网页版**: 同目录同名的 `.html`

## 摘要

新建 Swift 包 swift-endpoint-security，封装 macOS 的 Endpoint Security：系统在进程启动、发信号、开文件等操作发生时通知程序，部分操作还能先问程序准不准。调用方用 `for await` 接收通知，用一个必须返回决定的闭包做拦截；忘了回答编译不过，答得太慢由库代答。全部 106 种公开事件都给 Swift 模型，分批完成。第一个使用者是「监控大批量杀进程」的后台工具。

## 动机

- 2026-12-23 凌晨，一条参数顺序写错的 `pkill` 在 Ultra 上一次杀掉几十个 app 和多个 agent 会话。现有的命令行拦截只看得到 agent 直接写出的命令，藏在脚本文件里的看不到。要在系统层面看到并拦住，只能用 Endpoint Security。
- C 接口直接用很容易出事，而且后果是整机级的：
  - 收到授权请求必须在期限前回答，漏答时发起操作的进程一直卡着，到期后客户端被系统杀掉（已实测）。
  - 消息只在回调期间有效，字段是否可用要看消息版本号，读错就是越界。
  - 回答分两个函数，用错只返回错误码，请求仍然没人回答（已实测，返回 5）。
- 社区已有的 Alkenso/SwiftSpellbook_macOS（MIT，维护中）事件齐全，但要带上它的通用工具库，没有 `AsyncSequence`，授权超时兜底默认关闭。用户决定自己写，风格与 swift-proc 一致。

## 前期调研

**接口现状**（macOS 27.2 SDK 的 `EndpointSecurity` 头文件）

- 共 106 种事件，每种都有通知形式，其中 47 种还有授权形式；另有 19 个保留值。清点方法：从 `ESTypes.h` 提取后与本提案的命名表对账，无缺漏、无重复。
- 系统的 C 模块就叫 `EndpointSecurity`，本库的模块不能重名。它是动态库不是框架，要显式链接 `libEndpointSecurity`。
- 创建客户端要三样：`com.apple.developer.endpoint-security.client` 权限、root、完全磁盘访问权限。
- 除 `es_delete_client` 外，所有函数都能并发调用；删除客户端要求独占。
- `AUTH_OPEN` 必须用带标志位的 `es_respond_flags_result` 回答，其余授权事件用 `es_respond_auth_result`。
- 每条消息带两个序号：`seq_num` 按事件类型递增，`global_seq_num` 按客户端递增，出现空洞就是丢了消息。
- 新客户端默认屏蔽一批关键系统进程的授权事件，头文件不建议解除。
- macOS 27 新增：`es_new_descendants_client`（只看自己的后代进程，不用 root，也不用完全磁盘访问权限）、超时后放行或拒绝而不杀客户端的模式、按事件设期限、`es_sync_client`、`es_exec_entitlements`。Xcode 26 的 SDK 里没有这些声明。

**可复用的代码**

- swift-proc 0.1.0 的 `ProcessInformationCore` 已有 `ProcessIdentifier`、`AuditToken`、`Signal`、`UserIdentifier`、`GroupIdentifier`、`MachAbsoluteTime`，部署目标 macOS 12，无其他依赖。

**前人的做法**

- Alkenso 的封装：读了 `ESClient.swift` 与 `ESConverter.swift`。授权回调靠调用方记得执行 `callback`；`config.messageTimeout` 默认为 `nil`，不设就没有兜底；超时用 `asyncAfter` 实现（见下面的小实验，会晚）。每条消息整份转换成 Swift 值。它的转换代码（MIT）可作对照，不搬代码。

**小实验**（macOS 26.6.2 虚拟机，8 核，SIP 关闭，临时签名；探针源码在 `/tmp/spikes/endpoint-security-probe`，未进仓库）

- **小实验：不申请权限能不能跑** —— 做法：临时签名加上权限声明；结论：SIP 关闭时可以；证据：`es_new_client` 返回成功，`pkill` 与脚本里循环 `kill` 各 40 个目标全部收到。
- **小实验：拒绝时对方看到什么** —— 做法：拒绝带标记的命令与 `SIGUSR1`；结论：被拒的启动，`posix_spawn` 本身成功，子进程随即被 SIGKILL，没有任何说明；被拒的信号，`kill` 返回 `EPERM`，目标不受影响；证据：zsh 状态 137，`operation not permitted`。
- **小实验：期限有多长** —— 做法：读每条消息的 `deadline`；结论：多数是 15 秒，另一个客户端的同类事件是 29.4 秒，必须逐条读，不能写死。
- **小实验：不回答会怎样** —— 做法：扣住一条启动请求；结论：到期客户端被 SIGKILL，被扣的命令随后照常执行；期间其他 20 次启动共 40 毫秒，不受影响；证据：`probe exit status 137`，命令 29.4 秒后以 0 退出。
- **小实验：卡着期限回答** —— 做法：在期限的 90% 用 `DispatchQueue.asyncAfter` 回答；结论：能被接受，但计时器晚了约 0.9 秒才触发（预定 13.5 秒，实际 14.4 秒），所以兜底必须用零容差的计时器。
- **小实验：重复回答** —— 结论：第二次返回 3（找不到该消息），无副作用。
- **小实验：处理能力** —— 做法：订阅 9 种高频事件，四个 `find` 同时跑；结论：每秒 21 万至 23 万条不丢；每条都保留并分配一个 Swift 对象，只比不保留多约 0.01 微秒。
- **小实验：处理卡住** —— 做法：处理到第 1000 条时停 3 秒；结论：内核队列约 3000 条，满了就丢，两轮都在第 4073 条后出现空洞，丢失数可由序号算出。
- **接口骨架** —— 做法：把「详细设计」的关键签名写成骨架，用 Swift 6.4.2、Swift 6 模式、部署目标 macOS 13 做类型检查；结论：通过；给不能授权的事件注册授权、闭包不返回决定，两种误用都编译失败。

## 提议方案

**两层。** 底层与 C 函数一一对应，返回 C 结构体，给要极限性能或要用冷门函数的人。上层给 Swift 模型、异步序列与授权闭包，日常只用这一层。

**看事件。** 订阅一种事件时，元素类型直接就是那种事件；一次订阅多种时，元素是带关联值的枚举，用 `switch` 分开。序列结束或任务取消时自动退订。每条消息带「这条之前丢了几条」，内核丢的和库内缓冲溢出的都算在内。

**拦事件。** 注册时给出事件种类、兜底决定和一个闭包，闭包必须返回决定：

- 只有 47 种可授权的事件能注册，其余编译不过。
- 闭包在自己的任务里运行，慢了不影响其他事件；例外是同一个程序的启动，系统自己就一条一条地问。
- 每条请求在期限前 2 秒仍没答案时，用兜底决定回答，并取消那个任务；收到时剩余时间不足 4 秒的，取一半。之后闭包再返回的结果作废。
- 没注册闭包就不会订阅授权事件，所以不存在收到了却没人答的情况。
- 系统从不为客户端自己的操作来询问它，所以闭包里可以读文件、发信号；但替它干活的别的进程照样会问，等子进程或系统服务仍可能互相等待。通知默认不含本进程自己的事件，免得一边读一边写日志没完没了。

**读数据。** 事件模型只保存对消息的引用，读字段时才去取，不整份复制。消息版本不够时字段返回 `nil`。

**生命周期。** 客户端对象释放时断开连接。断开固定在专用队列上做，不在系统回调里做。请求也可能因为内核队列排满而丢掉，丢了的由系统放行，库拦不住，写进文档。

**命名。** C 名转成小驼峰，截短的词写全（`proc` 写成 `process`，`lw` 写成 `loginWindow`，`btm` 写成 `backgroundTaskManagement`），本身就是系统调用名的照写（`mmap`、`fcntl`、`setuid`）。`TCC`、`XPC`、`BSD` 等专有名词保留。

### 非目标

- 不做 XPC 转发或系统扩展外壳：那是使用者（监控工具）的事，形态还没定。
- 不提供「解除默认屏蔽」的上层便利方法：容易让系统卡死，底层可以调，后果写进指南。
- 不解读 19 个保留事件：没有公开含义，只以原始编号呈现。
- 不支持 iOS、Mac Catalyst：接口在那里不可用。
- 不发布到 GitHub：先只建本地仓库，发布由用户另定。

## 改动地图

全部是新增。路径省略 `Sources/` 时已写明模块名。

| 文件 / 类型 | 动作 | 改什么 | 为什么 | 步骤 |
|---|---|---|---|---|
| `Package.swift` | 新增 | 两个库产品、检查程序、测试；依赖 swift-proc 0.1.0；链接 `EndpointSecurity` | 包骨架，编译设置照 swift-proc | 1 |
| `EndpointSecurityCore/EventType.swift` · `EventType` | 新增 | 153 个事件值的静态成员，注明 C 名 | 未知值也能表示 | 1 |
| `EndpointSecurityCore/EndpointSecurityError.swift` · `EndpointSecurityError` | 新增 | 错误码加出错的 C 函数名 | 统一四套 C 返回码 | 1 |
| `EndpointSecurityCore/Message.swift` · `Message`、`OperationResult` | 新增 | 保留与释放消息，读公共字段与操作结果，按版本把关 | 消息只在回调内有效；被拒的操作也有通知，要能分辨 | 1 |
| `EndpointSecurityCore/StringToken.swift`（内部） | 新增 | 把 C 的文本与字节片段复制成 `String`、`[UInt8]` | 几乎每个模型都要用 | 1 |
| `EndpointSecurityCore/EndpointSecurityConnection.swift` · `EndpointSecurityConnection` | 新增 | 创建、断开、订阅、回答、清缓存 | 独占所有权对应 `es_delete_client` 的要求 | 2 |
| `EndpointSecurityCore/Muting.swift` · `MutedPath`、`MutedProcess`、`PathMatch`、`MutingDimension` | 新增 | 按进程、路径、目标路径屏蔽，反转，列出 | 对应全部屏蔽函数 | 2 |
| `endpoint-security-checks/`（可执行目标，不对外） | 新增 | 以 root 跑的真实检查，每项打印通过或失败 | 测试进程拿不到权限，只能用自己签名的程序 | 2 起每步补 |
| `Scripts/run-virtual-machine-checks.zsh` | 新增 | 编译、签名、送进虚拟机、运行、取回结果、把虚拟机存回原状 | 一条命令完成验收 | 2 |
| `EndpointSecurityEvents/SecurityProcess.swift` · `SecurityProcess` | 新增 | 进程描述：身份、签名、父进程、可执行文件 | 每条消息都有 | 3 |
| `EndpointSecurityEvents/SecurityFile.swift` · `SecurityFile` | 新增 | 路径、是否截断、`stat` | 多数事件都用 | 3 |
| `EndpointSecurityEvents/EventKind.swift` · `EventKind`、`EndpointSecurityEvent`、`AuthorizableEvent` | 新增 | 事件种类与数据类型的对应 | 订阅时推出元素类型 | 3 |
| `EndpointSecurityEvents/EventKind+Members.swift` | 新增 | 每种事件一个 `EventKind` 静态成员，加一张内部总表 | 调用点能写 `.exec`；总表供覆盖测试核对 | 3，6–10 补 |
| `EndpointSecurityEvents/SecurityEvent.swift` · `SecurityEvent` | 新增 | 所有事件的枚举与 `Kind` | 一次订阅多种 | 3，6–10 补 |
| `EndpointSecurityEvents/Events/*.swift` | 新增 | 各事件的模型，按下面的批次分文件 | 106 种事件 | 3、6–10 |
| `EndpointSecurityEvents/FileSupport.swift`、`CommunicationSupport.swift`、`LoginSupport.swift`、`SystemManagementSupport.swift` | 新增 | 模型用到的值类型：目标路径、挂载信息、登录结果、隐私权限、登录项、目录成员等 | 几种事件共用，不与某个模型绑在一起 | 6–10 |
| `EndpointSecurityEvents/EndpointSecurityClient.swift` · `EndpointSecurityClient` | 新增 | 上层入口：连接、分发、生命周期 | 日常使用的类型 | 4 |
| `EndpointSecurityEvents/Notifications.swift` · `Notifications`、`EventMessage` | 新增 | 异步序列、缓冲、丢失计数 | 看事件 | 4 |
| `EndpointSecurityEvents/Authorization.swift` · `AuthorizationDecision`；`OpenAuthorization.swift` · `OpenFlags`、`OpenAuthorizationDecision` | 新增 | 决定的类型 | `AUTH_OPEN` 的回答形状不同，用类型分开 | 5 |
| `EndpointSecurityEvents/PendingAuthorization.swift`（内部） | 新增 | 每条请求只答一次、到期兜底、取消任务 | 拦事件的核心 | 5 |
| `EndpointSecurityEvents/DeadlineScheduler.swift`、`DeadlineQueue.swift`（内部） | 新增 | 一个零容差计时器管所有待答请求 | 每条请求各开计时器太贵 | 5 |
| `EndpointSecurityEvents/MessageRouter.swift`（内部） | 新增 | 按事件类型把消息分给订阅者或唯一的处理者 | 系统回调必须很快返回 | 4、5 |
| `EndpointSecurityEvents/MessagePart.swift`（内部） | 新增 | 指向消息内部的结构体，连同让它存活的消息 | 模型按需读字段，不整份复制 | 3 |
| `EndpointSecurityEvents/CodeSigning.swift` · `CodeSigningFlags`、`CodeSigningCategory` | 新增 | 签名状态的标志位与类别 | 判断进程可不可信 | 3 |
| `EndpointSecurityCore/Deadlines.swift` · `DeadlineMissMode` | 新增 | 超时模式、最长与最短期限、同步 | macOS 27 的新接口，整个文件用 `#if` 包住 | 11 |
| `EndpointSecurityConnection.swift`、`EndpointSecurityClient.swift`、`Events/ProcessLifecycleEvents.swift` 等文件里的 `#if compiler(>=6.4)` 段 | 新增 | 后代客户端、`synchronize()`、启动事件的签名权限字典、27 新增的字段与事件 | 只有零星几行，跟着所属的类型放 | 11 |
| `Tests/EndpointSecurityTestSupport/FabricatedMessage.swift` | 新增 | 在内存里拼出 C 消息 | 不用 root 也能测模型与分发 | 1，之后补 |
| `Tests/EndpointSecurityCoreTests/`、`Tests/EndpointSecurityEventsTests/` | 新增 | 单元测试 | 每步的行为清单 | 1 起 |
| `README.md`、`LICENSE`、`Documentations/README.md`、`Guides/SystemEvents.md`、`Internal/EndpointSecurityWrapperImplementation.md`、`Internal/SettledReviewFindings.md`、`Glossary.md` | 新增 | 自述、MIT 许可、索引、指南、实现说明、已裁决的审查发现、术语表 | 有签名里看不出的契约（期限、屏蔽、被拒的表现） | 12 |

**106 种事件的归属与命名**（加粗的能授权；括号里是与 Swift 名不同的 C 名；模型类型是首字母大写加 `Event`，如 `SignalEvent`）

| 步骤 | 类别 | 总数 / 能授权 | 事件 |
|---|---|---|---|
| 3 | 进程 | 19 / 6 | **`exec`**、`fork`、`exit`、**`signal`**、**`getTask`**（`get_task`）、**`getTaskRead`**（`get_task_read`）、`getTaskInspect`（`get_task_inspect`）、`getTaskName`（`get_task_name`）、**`processCheck`**（`proc_check`）、**`processSuspendResume`**（`proc_suspend_resume`）、`remoteThreadCreate`（`remote_thread_create`）、`trace`、`codeSignatureInvalidated`（`cs_invalidated`）、`setuid`、`setgid`、`seteuid`、`setegid`、`setreuid`、`setregid` |
| 6 | 文件内容与路径 | 24 / 18 | **`open`**、`close`、**`create`**、`write`、**`truncate`**、**`rename`**、**`unlink`**、**`link`**、**`clone`**、**`copyfile`**、**`exchangedata`**、`lookup`、**`readdir`**、**`readlink`**、`stat`、`access`、**`chdir`**、**`chroot`**、`dup`、**`fcntl`**、**`mmap`**、**`mprotect`**、**`fsgetpath`**、**`searchfs`** |
| 7 | 文件属性、挂载与文件提供者 | 16 / 15 | **`getattrlist`**、**`setattrlist`**、**`getExtendedAttribute`**（`getextattr`）、**`setExtendedAttribute`**（`setextattr`）、**`listExtendedAttributes`**（`listextattr`）、**`deleteExtendedAttribute`**（`deleteextattr`）、**`setFlags`**（`setflags`）、**`setMode`**（`setmode`）、**`setOwner`**（`setowner`）、**`setAccessControlList`**（`setacl`）、**`utimes`**、**`mount`**、`unmount`、**`remount`**、**`fileProviderMaterialize`**（`file_provider_materialize`）、**`fileProviderUpdate`**（`file_provider_update`） |
| 8 | 内核、设备与进程间通信 | 11 / 8 | **`kernelExtensionLoad`**（`kextload`）、`kernelExtensionUnload`（`kextunload`）、**`ioKitOpen`**（`iokit_open`）、**`setTime`**（`settime`）、`pseudoTerminalGrant`（`pty_grant`）、`pseudoTerminalClose`（`pty_close`）、**`unixDomainSocketBind`**（`uipc_bind`）、**`unixDomainSocketConnect`**（`uipc_connect`）、**`xpcConnect`**（`xpc_connect`）、**`bootstrapCheckIn`**（`bootstrap_check_in`）、**`bootstrapLookUp`**（`bootstrap_look_up`） |
| 9 | 登录、授权与隐私 | 16 / 0 | `authentication`、`loginWindowSessionLogin`（`lw_session_login`）、`loginWindowSessionLogout`（`lw_session_logout`）、`loginWindowSessionLock`（`lw_session_lock`）、`loginWindowSessionUnlock`（`lw_session_unlock`）、`screenSharingAttach`（`screensharing_attach`）、`screenSharingDetach`（`screensharing_detach`）、`openSSHLogin`（`openssh_login`）、`openSSHLogout`（`openssh_logout`）、`loginLogin`（`login_login`）、`loginLogout`（`login_logout`）、`su`、`sudo`、`authorizationPetition`（`authorization_petition`）、`authorizationJudgement`（`authorization_judgement`）、`tccModify`（`tcc_modify`） |
| 10 | 系统管理 | 20 / 0 | `xProtectMalwareDetected`（`xp_malware_detected`）、`xProtectMalwareRemediated`（`xp_malware_remediated`）、`backgroundTaskManagementLaunchItemAdd`（`btm_launch_item_add`）、`backgroundTaskManagementLaunchItemRemove`（`btm_launch_item_remove`）、`profileAdd`（`profile_add`）、`profileRemove`（`profile_remove`）、`gatekeeperUserOverride`（`gatekeeper_user_override`）、`openDirectoryGroupAdd`（`od_group_add`）、`openDirectoryGroupRemove`（`od_group_remove`）、`openDirectoryGroupSet`（`od_group_set`）、`openDirectoryModifyPassword`（`od_modify_password`）、`openDirectoryDisableUser`（`od_disable_user`）、`openDirectoryEnableUser`（`od_enable_user`）、`openDirectoryAttributeValueAdd`（`od_attribute_value_add`）、`openDirectoryAttributeValueRemove`（`od_attribute_value_remove`）、`openDirectoryAttributeSet`（`od_attribute_set`）、`openDirectoryCreateUser`（`od_create_user`）、`openDirectoryCreateGroup`（`od_create_group`）、`openDirectoryDeleteUser`（`od_delete_user`）、`openDirectoryDeleteGroup`（`od_delete_group`） |

## 架构图

模块与主要类型，全部新增：

```text
swift-endpoint-security
+ EndpointSecurityEvents            for await / authorize, Swift models
+   EndpointSecurityClient          owns the connection, routes messages
+   Notifications<Event>            AsyncSequence of EventMessage<Event>
+   PendingAuthorization        answers each request exactly once
+   DeadlineScheduler               one strict timer for all pending requests
+   EventKind<Event>, SecurityEvent, SecurityProcess, SecurityFile, 106 event models
      |
      v  @_exported import
+ EndpointSecurityCore              one to one with the C functions
+   EndpointSecurityConnection      ~Copyable, deinit deletes the client
+   Message                         retains es_message_t, reads by version
+   EventType, Muting, EndpointSecurityError
      |                       |
      v                       v
  libEndpointSecurity     swift-proc: ProcessInformationCore
  (macOS)                 AuditToken, ProcessIdentifier, Signal

+ endpoint-security-checks          signed executable, runs as root in a VM
```

一条消息的走向：

```text
kernel queue (about 3000 messages)
  -> es handler block (serial, must return quickly)
       -> Message(retaining)
       -> route by event type
            NOTIFY -> Notifications buffer -> for await loop
                        `- gap in seq_num  -> droppedMessageCount
            AUTH   -> PendingAuthorization
                        |- Task { decide(request) } ---.
                        `- DeadlineScheduler ----------+-> first one wins
                             (deadline - 2 s: fallback)      |
                                                             v
                                         es_respond_auth_result / es_respond_flags_result
```

## 界面原型图

无，本库没有界面。

## 详细设计

### 底层 `EndpointSecurityCore`

```swift
public struct EndpointSecurityConnection: ~Copyable, Sendable {
    public struct Scope: Hashable, Sendable {
        public static var system: Scope { get }
        @available(macOS 27.0, *) public static var descendants: Scope { get }
    }

    /// The handler runs on the serial queue of Endpoint Security and must return quickly.
    /// It borrows the connection to answer right away.
    public init(
        scope: Scope = .system,
        handler: @escaping @Sendable (borrowing EndpointSecurityConnection, Message) -> Void
    ) throws(EndpointSecurityError)
    public consuming func close() throws(EndpointSecurityError)

    public borrowing func subscribe(to types: some Collection<EventType>) throws(EndpointSecurityError)
    public borrowing func unsubscribe(from types: some Collection<EventType>) throws(EndpointSecurityError)
    public borrowing func unsubscribeFromAll() throws(EndpointSecurityError)
    public borrowing func subscriptions() throws(EndpointSecurityError) -> [EventType]

    public borrowing func respond(to message: Message, allowing isAllowed: Bool, cachesResult: Bool) throws(EndpointSecurityError)
    public borrowing func respond(to message: Message, allowingFlags flags: UInt32, cachesResult: Bool) throws(EndpointSecurityError)
    public borrowing func clearCache() throws(EndpointSecurityError)

    public borrowing func mute(_ process: AuditToken, for types: [EventType]? = nil) throws(EndpointSecurityError)
    public borrowing func mute(_ path: String, matching match: PathMatch, for types: [EventType]? = nil) throws(EndpointSecurityError)
    // unmute(...) mirrors mute(...); mutedProcesses(), mutedPaths(), invertMuting(of:), isMutingInverted(of:)
}

public struct Message: Sendable {
    public var version: UInt32 { get }
    public var type: EventType { get }
    public var sequenceNumber: UInt64? { get }          // nil before message version 2
    public var globalSequenceNumber: UInt64? { get }    // nil before message version 4
    public var result: OperationResult? { get }         // nil for an authorization request
    public var isDenied: Bool { get }                   // a client denied it, so it did not happen
    public func withUnsafePointer<Result, Failure: Error>(
        _ body: (UnsafePointer<es_message_t>) throws(Failure) -> Result
    ) throws(Failure) -> Result
}

public enum OperationResult: Hashable, Sendable {
    case allowed, denied
    case flags(UInt32)                                  // how opening files is reported
}

public struct EndpointSecurityError: Error, Hashable, Sendable, CustomStringConvertible {
    public struct Code: Hashable, Sendable {
        // notEntitled, notPermitted, notPrivileged, tooManyClients, invalidArgument,
        // messageNotFound, duplicateResponse, wrongResponseKind, throttled, unsupportedEventType, operationFailed,
        // alreadyAuthorizing (thrown by the upper layer)
    }
    public var code: Code
    public var functionName: String
}
```

- 断开连接前先等正在跑的回调返回，再删除客户端：头文件规定 `es_delete_client` 不能与其他调用并发，而回调里可能正在回答。因此不能在回调里断开。
- `Message` 内部是一个引用类型，初始化时 `es_retain_message`，释放时 `es_release_message`。测试用的构造方式是 `package` 级，不调用这两个函数。
- 回答授权的两个函数分开写，用错时抛 `wrongResponseKind`；上层不会用错。
- `notPermitted` 的说明写明要去打开完全磁盘访问权限，并附头文件给的系统设置链接。

### 上层 `EndpointSecurityEvents`

```swift
public final class EndpointSecurityClient: Sendable {
    public struct Configuration: Sendable {
        public var mutesCurrentProcess: Bool            // default true
        public var answerMargin: Duration               // default 2 seconds
        public static var `default`: Configuration { get }
    }

    public init(scope: EndpointSecurityConnection.Scope = .system, configuration: Configuration = .default) throws(EndpointSecurityError)

    public func notifications<Event>(of kind: EventKind<Event>, bufferingNewest limit: Int = 16_384) throws(EndpointSecurityError) -> Notifications<Event>
    public func notifications(of kinds: Set<SecurityEvent.Kind>, bufferingNewest limit: Int = 16_384) throws(EndpointSecurityError) -> Notifications<SecurityEvent>

    public func authorize<Event: AuthorizableEvent>(
        _ kind: EventKind<Event>,
        fallback: Event.Decision,
        decide: @escaping @Sendable (EventMessage<Event>) async -> Event.Decision
    ) throws(EndpointSecurityError)
    public func stopAuthorizing<Event: AuthorizableEvent>(_ kind: EventKind<Event>) throws(EndpointSecurityError)

    public func withConnection<Result: ~Copyable, Failure: Error>(
        _ body: (borrowing EndpointSecurityConnection) throws(Failure) -> Result
    ) throws(Failure) -> Result
}

public struct EventMessage<Event: EndpointSecurityEvent>: Sendable {
    public var event: Event { get }
    public var process: SecurityProcess { get }
    public var timestamp: Duration { get }              // since the Unix epoch
    public var droppedMessageCount: UInt64 { get }      // lost directly before this message
    public var isDenied: Bool { get }                   // a client denied it, so it did not happen
}

public protocol EndpointSecurityEvent: Sendable { init?(_ message: Message) }   // nil for another type
public protocol AuthorizableEvent: EndpointSecurityEvent { associatedtype Decision: AuthorizationAnswer = AuthorizationDecision }

public struct AuthorizationDecision: Hashable, Sendable {
    public static var allow: Self { get }
    public static var deny: Self { get }
    public static func allow(cachesResult: Bool) -> Self
    public static func deny(cachesResult: Bool) -> Self
}
// OpenEvent.Decision is OpenAuthorizationDecision, which can also allow a subset of the open flags.

extension EventKind where Event == SignalEvent { public static var signal: Self { get } }
```

调用点：

```swift
for await message in try client.notifications(of: [.exec, .signal]) {
    switch message.event {
    case .exec(let event): print(event.target.executable.path, event.arguments)
    case .signal(let event): print(message.process.processIdentifier, event.signal, event.target.processIdentifier)
    default: break
    }
}

try client.authorize(.exec, fallback: .allow) { request in
    isDangerous(request.event.arguments) ? .deny : .allow
}
```

- **丢失计数**按 `seq_num`（每种事件各自递增）在消费端计算。它同时覆盖内核丢的和库内缓冲挤掉的；用 `global_seq_num` 会把别的订阅者的消息也算进来。订阅端另记下收到的第一个序号，开始读之前就被挤掉的也能算出来。
- **缓冲**保留最新的，默认 16,384 条，约为内核队列的五倍。溢出时丢旧的，并体现在丢失计数里。
- **重复注册**：同一种事件已在授权时再注册，抛 `alreadyAuthorizing`。多个序列订阅同一种事件可以，最后一个结束时才退订。
- **停止授权**：先退订，再把处理者换成一个只给兜底决定的，并释放调用方的闭包。闭包已经收到的请求仍按它的决定回答；还在排队、没送到闭包的，用兜底决定回答。处理者只替换、不删除，所以不会有请求没人答。授权失败时也换上只给兜底决定的处理者。
- **释放调用方的闭包**一律在锁外做：闭包可能握着别的订阅，释放它会回头改订阅，在锁里就会等自己。
- **兜底后的取消**放到单独的并发队列上做：取消会运行调用方的取消处理，它要是堵住，不能拖住别的请求的兜底。
- **被拒的操作也有通知**：`Message.result` 是系统给的结果，`isDenied` 说明操作是不是没做成，读通知时要先看它。打开文件的结果是放行的标志：请求里有任何一个没放行，整个打开就失败，所以要把两边的标志放在一起比。
- **屏蔽的路径用 `String`**：系统按字符比前缀，末尾的 `/` 决定只管一个目录还是连同名字相近的一起管，而 `FilePath` 会把它去掉。`LookupEvent.relativeTarget` 同理。
- **新建文件的权限位**：`CreateEvent.mode` 只在目标还不存在时有值。
- **枚举演进**：`SecurityEvent` 会随系统增加成员，文档要求写 `default`；编译器支持 `@nonexhaustive` 时加上它（6.4.2 已确认可用）。
- **兜底计时**：触发时刻从收到请求时算，不从事件发生时算——请求可能晚到十几秒。所有待答请求按触发时刻排队，共用一个 `DispatchSourceTimer`，容差为零、队列用最高优先级。每条请求有一个只能用一次的标记，决定与兜底谁先拿到谁回答。
- **系统不认识的事件**：订阅之后用 `es_subscriptions` 核对，缺了就撤掉这次新加的并抛 `unsupportedEventType`；C 函数会悄悄忽略并返回成功。这几步在同一把锁里做，别的订阅变动插不进来。
- **断开连接**：客户端对象的 `deinit` 可能发生在系统回调线程上，所以把连接转交给专用的并发队列去删除；并发，是因为删除会连带释放调用方的闭包，那里堵住时不能拖住别的客户端。待答的请求强引用客户端，答完就放，不管处理闭包返回没有。

### 工具链

- swift-tools-version 6.2，Swift 6 模式，部署目标 macOS 13.3：`Duration`、`OSAllocatedUnfairLock`、反转屏蔽都从 13 开始。
- 编译设置照 swift-proc：`NonisolatedNonsendingByDefault`、`InternalImportsByDefault`、`MemberImportVisibility`、`ExistentialAny`、`.strictMemorySafety()`。
- macOS 27 的函数在 Xcode 26 的 SDK 里没有声明，用 `#if compiler(>=6.4)` 包住，再标 `@available(macOS 27.0, *)`。
- 严格内存安全只在底层开。它把「装着 C 结构体的泛型」都算不安全，上层模型几乎每行都要标，反而看不出重点。

## 影响

### 源码兼容性（source compatibility）

纯新增，没有既有调用点。

### 下游影响

- 目前没有使用者。第一个会是监控大批量杀进程的工具，步骤 C1 之后即可开工。
- 依赖 swift-proc 的公开版本 0.1.0，不改它。

## 落地步骤

虚拟机验收都指 `Scripts/run-virtual-machine-checks.zsh`：在 Ultra 上的虚拟机里以 root 运行检查程序，退出码 0 为通过。步骤 11 用 macOS 27.2 虚拟机，其余用 macOS 26.6.2 虚拟机。`swift test` 同样只在虚拟机里跑（脚本的 `--test-there`）。

1. **包骨架与底层的值类型** —— `Package.swift`、`EventType`、`EndpointSecurityError`、`Message`、`FabricatedMessage`
   - 依赖：无
   - 行为：每个公开事件值都有静态成员；未知事件值能表示并打印编号；消息释放后才释放底层内存；版本不够的字段返回 `nil`；每种 C 返回码映射到对应的错误
   - 验收：`swift test` → 退出码 0；另有测试从 SDK 头文件提取事件名，与静态成员逐个对上
   - 证据：`swift test` 退出码 0，14 项通过；头文件里 153 个事件值逐个有对应成员
2. **连接与屏蔽，以及虚拟机检查程序** —— `EndpointSecurityConnection`、`Muting`、`endpoint-security-checks`、脚本
   - 依赖：步骤 1
   - 行为：非 root 创建时报 `notPrivileged`；订阅后收到消息；两种回答各自生效，用错时报错；屏蔽进程与路径后不再收到，前缀带不带末尾的 `/` 各按字面比，列出的每一条都能原样取消；反转后只收到选中的；断开后不再回调
   - 验收：虚拟机检查 → 每条行为一项，全部通过
   - 证据：虚拟机检查 17 项通过，退出码 0；权限、非 root、两种回答、断开、屏蔽与反转各有一项
3. **进程类事件的模型** —— `SecurityProcess`、`SecurityFile`、`EventKind`、`SecurityEvent`、19 种事件
   - 依赖：步骤 1
   - 行为：启动事件给出完整参数、环境变量与工作目录；信号事件给出信号、目标与代发者；退出事件给出状态；进程描述给出签名标识与父进程
   - 验收：`swift test` → 用拼出来的消息逐字段核对；虚拟机检查里真实触发启动、派生、退出、信号四种
   - 证据：`swift test` 退出码 0，21 项模型测试；虚拟机里真实触发启动、派生、信号、退出并逐字段核对，通过
4. **异步序列** —— `EndpointSecurityClient`、`Notifications`、`EventMessage`
   - 依赖：步骤 2、3
   - 行为：单种订阅得到具体类型；多种订阅保持先后顺序；任务取消后退订；两个序列订阅同一种都能收到；消费太慢时丢旧留新，丢失数等于实际缺口；客户端在回调线程上释放不死锁
   - 验收：虚拟机检查 → 缓冲设为 10 条、先发 60 次启动再读，读到的加上报告丢失的不少于 60
   - 证据：虚拟机检查 7 项通过；缓冲 10 条、发 60 次启动：读到的加报告丢失的不少于 60
5. **授权** —— `Authorization`、`PendingAuthorization`、`DeadlineScheduler`
   - 依赖：步骤 4
   - 行为：返回拒绝时操作被拦；闭包不返回时用兜底回答；兜底后闭包的结果作废且任务被取消；同时扣住 300 条请求全部准时回答；排在别的请求后面、晚到的请求，闭包照样有剩余时间的一半可用；系统不为客户端自己的操作询问它；停止授权后已收到的请求仍按闭包的决定答完，闭包随即释放；处理闭包永远不返回也不会让客户端留着；一个客户端的闭包释放得慢，不影响别的客户端断开；取消处理堵住时不影响别的请求兜底；通知里看得出操作有没有被拒，只放行部分标志的打开也一样；一边授权一边反复创建、释放客户端不死锁
   - 验收：`swift test` 测先后竞争与到期顺序；虚拟机检查 → 拒绝的命令以 137 结束，永不返回的闭包在库设定的时刻得到兜底回答（误差 0.3 秒内），检查程序自己没有被杀
   - 证据：虚拟机检查 17 项通过；`without a decision the fallback answers before the deadline (7647 ms)`（系统给 15 秒，边距设到最大即取一半）；300 条信号同时扣住，7.6 秒时全部答完

C1. **检查点：能写监控工具了** —— 依赖：步骤 5
   - 验收：虚拟机里重做「40 个目标」实验 → 命令行 `pkill` 在启动时被拦、一个目标都没死；脚本里循环 `kill` 的 40 条信号全部看到且能追到脚本名
   - 证据：`PASS a mass kill is stopped before it starts, or traced to its script`：拒绝 `pkill` 后 40 个目标都在；脚本杀掉的 40 个都追到脚本路径

6. **文件内容与路径类事件** —— 24 种
   - 依赖：步骤 5
   - 行为：每个字段与头文件说明一致；打开文件可以只放行部分标志；目标文件不存在时给出目录加文件名
   - 验收：`swift test`；虚拟机检查里对临时文件逐个触发能用普通命令触发的事件，不能触发的在输出里列名
   - 证据：`PASS file events report what was done to the files`：24 种里真实触发 20 种并核对内容，`fsgetpath` 收到过没核对，其余 3 种只有单元测试
7. **文件属性、挂载与文件提供者类事件** —— 16 种
   - 依赖：步骤 5
   - 行为：同步骤 6；挂载事件给出挂载点与来源
   - 验收：同步骤 6；挂载用临时磁盘映像触发
   - 证据：同上一项检查，加 `PASS mounting reports the file system and where it is stored`：16 种里触发 12 种并核对内容，`getattrlist`、`setattrlist` 收到过没核对，两种文件提供者事件只有单元测试
8. **内核、设备与进程间通信类事件** —— 11 种
   - 依赖：步骤 5
   - 行为：同步骤 6；Unix 套接字与 XPC 事件给出服务名或路径
   - 验收：同步骤 6
   - 证据：`PASS sockets, terminals, services and drivers are reported`：触发 7 种；内核扩展与两种 bootstrap 事件只有单元测试
9. **登录、授权与隐私类事件** —— 16 种
   - 依赖：步骤 4
   - 行为：成功与失败都能区分；用户标识缺失时为 `nil`
   - 验收：`swift test`；虚拟机检查触发 `sudo`、`su`、失败的 ssh 登录、密码验证与授权申请；其余只有单元测试，输出里列名
   - 证据：`PASS logins, sudo and rights are reported`：触发 6 种；其余 10 种列在实现说明里
10. **系统管理类事件** —— 20 种
    - 依赖：步骤 4
    - 行为：成员变更给出组、成员与来源；登录项变更给出项目与所属 app
    - 验收：`swift test`；虚拟机检查用临时用户与临时组触发 Open Directory 类事件，结束后删除；其余只有单元测试，输出里列名
    - 证据：`PASS changes of users and groups are reported`：触发 12 种目录事件；其余 8 种列在实现说明里

C2. **检查点：事件齐全** —— 依赖：步骤 6–10
   - 验收：测试从 SDK 头文件提取 106 种事件 → 每种都有 `EventKind`、枚举成员与模型；能授权的 47 种都符合 `AuthorizableEvent`，其余都不符合
   - 证据：`CoverageTests` 两项通过：头文件 106 种都有模型；能授权的恰好是系统会询问的那些

11. **macOS 27 的新接口** —— `Deadlines.swift`，以及各文件里 `#if compiler(>=6.4)` 的部分
    - 依赖：步骤 5
    - 行为：后代客户端只收到自己后代进程的事件；可设为超时放行或拒绝；可调最长与最短期限；`synchronize()` 在之前的事件都送达后返回；启动事件给出签名权限
    - 验收：Xcode 26.6（虚拟机里）与 Xcode 27 都能编译；在 macOS 27 虚拟机里运行检查程序 → 每条行为一项，全部通过
    - 证据：macOS 27.2 虚拟机里 `descendants: 6 passed`，六条行为各一项；Xcode 26.6（虚拟机里）与 Xcode 27.2 都能编译
12. **文档** —— `README.md`、`LICENSE`、指南、实现说明、术语表
    - 依赖：步骤 11
    - 行为：指南写明权限、期限、默认屏蔽、被拒的表现、调试时下断点会卡住系统
    - 验收：README 与指南里的示例代码放进测试目标编译 → 退出码 0
    - 证据：文档示例在 `DocumentationExamples.swift` 里编译通过

## 实测结果

最后一次验证（两台虚拟机，最新代码）：

| 虚拟机 | 真实检查（Xcode 27.2 编译） | 单元测试 |
|---|---|---|
| macOS 26.6.2 | 47 项通过 | 178 项通过（Xcode 26.6 编译） |
| macOS 27.2 | 53 项通过，含后代客户端 6 项 | 182 项通过（Xcode 27.2 编译） |

实现中量到的、动手前不知道的事：

- **同一个程序的启动是一条一条问的。** 扣住一次 `/usr/bin/true` 3 秒，再启动 `/usr/bin/true` 要等 2.9 秒，启动 `/bin/echo` 只要 0.01 秒；四次 `/usr/bin/true` 各扣 1 秒，共 4.1 秒，换成四个不同的程序共 1.1 秒。
- **请求可能晚到。** 排在后面的请求，收到时离事件发生已有 15 秒以上；期限跟着顺延，从送到时起仍有约 15 秒。
- **只放行部分标志的打开**：请求里有任何一个没放行的标志，整个打开失败，通知里的结果是放行的标志，不是「拒绝」。
- **屏蔽的前缀按字符比**：`…-1` 会连 `…-1-sibling` 一起屏蔽，`…-1/` 不会。
- **通知晚到约 0.25 秒**，成批送达。

## 后续项

- **公开发布**：GitHub 上目前是私有仓库，何时公开由用户决定。
- **让脚本也能跑 macOS 27 才有的单元测试**：这些测试要用 Xcode 27 编译、在 macOS 27 上跑，而 27 的虚拟机没装 Xcode，目前靠手工把编好的测试送过去，步骤见实现说明「测试」。

## 决策日志

| 日期 | 变更 | 说明 |
|------|------|------|
| 2026-12-23 | Created as Draft | 为监控大批量杀进程的工具先做一层 Endpoint Security 封装，参考 swift-proc |
| 2026-12-23 | 自己写，不用 SpellbookEndpointSecurity | 用户选择；现成库要带通用工具库、没有异步序列、超时兜底默认关闭 |
| 2026-12-23 | 106 种事件全覆盖，分批完成 | 用户选择；进程类与授权先做，监控工具可以先开工 |
| 2026-12-23 | 可选工序：用了带验收、做小实验，没用独立方案对比 | 出错会影响整机，值得逐步实测 |
| 2026-12-23 | 授权用「闭包返回决定」，否掉「把请求对象交出去、由调用方回答」 | 返回值保证恰好回答一次；不可复制的请求对象不能被逃逸闭包消费，异步场景用不了 |
| 2026-12-23 | 事件用枚举，否掉 swift-proc 那种「种类加可选属性」 | 主要用法是对多种事件 `switch`；106 个可选属性不可用 |
| 2026-12-23 | 部署目标 macOS 13，不是起初设想的 12 | `Duration`、锁、反转屏蔽都从 13 开始，目前没有要支持 12 的使用者 |
| 2026-12-23 | 兜底用零容差计时器，提前 2 秒 | 小实验里普通计时器晚了约 0.9 秒 |
| 2026-12-23 | 用户批准，开始实现 | 在当前会话里逐步做，只提交到本地仓库；步骤 6–10 都要改 `SecurityEvent`，不并行 |
| 2026-12-23 | 底层回调多带一个借用的连接 | 连接不可复制，回调里拿不到它就无法当场回答；C 接口的回调本来就带客户端参数 |
| 2026-12-23 | 事件模型用可失败的初始化，类型不对返回 `nil` | 按错误的类型读 C union 会越界，不能留给调用方保证 |
| 2026-12-23 | 严格内存安全只在底层开 | 上层每行都要标 `unsafe`，标记失去意义 |
| 2026-12-23 | 实测推翻三处假设 | 系统先查 root 再查权限；连清一万次缓存没有被限速；系统从不为客户端自己的操作询问它 |
| 2026-12-23 | macOS 27 新接口在 Ultra 上用后代客户端验收 | 用户选择；现有虚拟机最高 macOS 26 |
| 2026-12-23 | 所有测试只在虚拟机里跑，本机只编译 | 用户决定，取代「在 Ultra 上用后代客户端验收」；macOS 27 虚拟机由用户安装，检查程序在虚拟机外一律拒绝运行 |
| 2026-12-23 | 最低系统从 macOS 13.0 提到 13.3 | 更低的部署目标用到 `xpc_object_t` 会让 Swift 6.3、6.4 编译器崩溃 |
| 2026-12-23 | 订阅系统不认识的事件要报错 | C 函数悄悄忽略并返回成功，用户会以为在拦、其实没拦 |
| 2026-12-23 | 停止授权后，还在排队的请求改用兜底决定 | 留着闭包会让它握着的东西一直不释放，它要是握着客户端就成了环 |
| 2026-12-23 | 加上操作结果 `isDenied` | 实测被拒的操作照样有通知，不分辨就会把没发生的事当成发生了 |
| 2026-12-23 | 屏蔽的路径从 `FilePath` 改成 `String` | `FilePath` 去掉末尾的 `/`，前缀会多选到名字相近的目录，授权时就是悄悄漏拦 |
| 2026-12-23 | `isDenied` 从结果移到消息上 | 打开文件要同时看请求的标志与放行的标志，单看结果判断不了；实测只放行读时，带别的标志的打开整个失败 |
| 2026-12-23 | 兜底时刻从收到请求时算 | 从事件发生时算，排队晚到的请求一到就过了兜底时刻，闭包没机会运行 |
| 2026-12-23 | 断开客户端的队列从串行改成并发 | 一个客户端的闭包释放时堵住，后面的客户端就断不开，它们收到的请求没人答（实测复现） |
| 2026-12-23 | 请求因队列排满而丢失，只写进文档，不加计数 | 丢了的请求到不了库，能做的只有事后发现；`sequenceNumber` 已经够用，macOS 27 另有拒绝的模式 |
| 2026-12-23 | 实现完成，待用户看过后收尾 | 12 步与两个检查点都已验证；配套文档为使用指南、实现说明、已裁决的审查发现，新术语已进术语表 |
| 2026-12-23 | Implemented | 用户看过；全部步骤已合进 `main`，未推送。没做的两件在后续项：发布到 GitHub、让脚本也能跑 macOS 27 才有的单元测试 |
| 2026-12-24 | 建 GitHub 私有仓库并推送 `main` | 用户选择，让两台 Mac 的代码一致，取代「只提交到本地仓库」；是否公开仍由用户另定 |
