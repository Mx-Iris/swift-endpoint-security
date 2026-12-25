# Endpoint Security 封装：实现说明

> 配套提案见 [Endpoint Security 的 Swift 封装：初始设计](../Evolutions/0001-endpoint-security-wrapper-initial-design.md)。
> 面向维护者，记下从代码里看不出、改错了会出事的决定。

## 分层

`EndpointSecurityCore` 对应 C 函数，`EndpointSecurityEvents` 给模型、异步序列与授权。上层不直接调 C 函数，除了读 `exec` 的参数、环境、文件描述符与签名权限。

## 关键决定

### 1. 删除客户端之前要关闸

头文件规定 `es_delete_client` 不能与任何别的 `es_*` 调用并发，而回调里可能正在回答。`HandlerGate` 让回调在锁里运行，删除之前先拿到这把锁并标记关闭。所以在回调里结束连接的生命周期会死锁。

上层的客户端对象，最后一个引用可能恰好在回调里消失。它把连接放在单独的 `ConnectionBox` 里，用 `Unmanaged` 持有，`deinit` 时交给专用队列去释放。直接把 `ConnectionBox` 交给闭包不行：客户端自己的那份引用可能比闭包更晚释放，又回到了原来的线程。

这条专用队列是并发的。删除客户端会连带释放调用方的闭包和它捕获的东西，其中某个 `deinit` 堵住时，后面的客户端仍要断得开：对象已经没了、连接还在的客户端，收到请求没人答，系统到期就杀掉整个程序。

### 2. 每条授权请求恰好回答一次

`PendingAuthorization` 用一个标记决定闭包与兜底谁先。它的发送闭包强引用客户端，所以还有请求没答完时，客户端不会消失；答完就把发送闭包丢掉。不丢的话，一个永远不返回的处理闭包会让它的任务一直握着客户端，连接断不开，还继续拦新的操作。

处理者只会被替换，不会从 `MessageRouter` 里删除：退订之后，已经排队的请求还会送来，仍然要有人答。停止授权时换上的那个只给兜底决定，不再握着调用方的闭包。订阅失败时换上的也是它：早先停止授权时排着队的请求，这时候还可能送来。

换下来的闭包要等所有锁都放开才能释放，所以 `setAuthorizer` 把它交还给调用者，`authorize` 与 `stopAuthorizing` 存到函数结尾再丢。闭包可能握着这个客户端的另一个通知序列，释放它会回头退订、再拿同一把锁；在锁里释放，程序会当场崩溃。

### 3. 兜底计时器必须零容差

`DispatchQueue.asyncAfter` 允许晚间隔的十分之一，实测 13.5 秒的计时晚了 0.9 秒。所有请求共用一个 `.strict` 计时器，由 `DeadlineQueue` 按时间排队。多数请求远早于到期就答完了，所以取消只删值、不动堆，堆里的空条目攒多了再一次清掉。

期限的一半、两秒的边距，都从收到请求时算，不从 `mach_time`（事件发生的时刻）算。同一个程序的启动请求要等前一条答完才送来，可能比事件晚十几秒；从事件发生算起，请求一到就过了兜底时刻，闭包根本没机会运行。

计时队列上只许做很快的事。兜底之后要取消闭包的任务，而取消会同步运行调用方的取消处理，它可能堵住，所以放到单独的并发队列上做；留在计时队列上，后面的兜底都会迟到，系统到期就杀掉客户端。

### 4. 丢失计数按类型算

`seq_num` 按类型递增，`global_seq_num` 按客户端递增。用后者会把同一客户端别的订阅的消息算进来。开始读之前就被挤掉的，靠订阅端记下的第一个编号补上。

### 5. 按类型读 union

`Message.event(as:if:)` 先核对消息类型再解释 union，类型不对返回 `nil`。macOS 13 起新增的事件，union 里放的是指针，用 `indirectEvent`。两者混用会读错内存，编译器不会提醒。

### 6. 订阅之后核对

`es_subscribe` 对不认识的类型返回成功。`subscribe(to:)` 之后用 `es_subscriptions` 核对，缺了就撤掉这次新加的并抛 `unsupportedEventType`。

### 7. macOS 27 的新接口

最低工具链是 Swift 6.4（Xcode 27），macOS 27 的声明编译时总在，不用条件编译，只用 `@available` 区分运行时的系统。`XPCConnectEvent` 的授权形式也是 27 才有的，所以它在 27 以前的系统上只能当通知用。

### 8. 最低系统 13.3

部署目标低于 13.3 时，用到 `xpc_object_t` 这类 Objective-C 协议类型，Swift 6.3 与 6.4 会在生成代码时崩溃。

### 9. 访问控制列表要复制两道

`sys/acl.h` 的函数会改传进去的列表，消息是只读的。头文件指定用 `acl_copy_ext` 加 `acl_copy_int` 取副本，用 `acl_dup` 会越界。

## 事件模型怎么维护

模型都是同一个形状：一个 `MessagePart`，每个字段一个计算属性。系统新增事件时：

1. `EventType` 加静态成员和名字，`CoverageTests` 会先变红提醒。
2. 写模型，头文件里标了 `message version >= N` 的字段先查版本。
3. `EventKind`、`SecurityEvent`、`SecurityEvent.Kind` 与模型表各加一项。
4. 补逐字段测试，能触发的再补真实检查。

## 测试

- 单元测试在本机用 Xcode 27 编好，由 `Scripts/run-virtual-machine-checks.zsh … --tests` 送进虚拟机跑：`.xctest` 连同 Xcode 里的 `swiftpm-testing-helper`、`Testing.framework`、`XCTest.framework` 及其依赖、`libXCTestSwiftSupport.dylib`、`lib_TestingInterop.dylib`，用 `DYLD_FRAMEWORK_PATH` 与 `DYLD_LIBRARY_PATH` 指给它；`DEVELOPER_DIR` 指向一个带有 EndpointSecurity 头文件、目录结构与 Xcode 相同的文件夹，因为有的测试要拿头文件来对。虚拟机里不需要 Xcode；26.6.2 那台的 Xcode 26.6 也编不了这个包。用到 macOS 27 接口的测试只有在 27 的虚拟机里才跑得到。
- 耗时的检查同时跑，所以要扣住启动请求的，每项各用一个不同的程序，否则它们互相排队。要同时扣住很多条，用信号，不用启动。
- 检查程序里等子进程一律另开线程：处理闭包和检查共用一组线程，不能让检查占满。
- 单元测试用 `FabricatedMessage` 在内存里拼消息。`exec` 的参数、环境与文件描述符在消息的私有区域里，拼不出来，只有真实检查覆盖。
- 真实检查是单独的程序 `endpoint-security-checks`，因为测试进程带不了权限。它拒绝在虚拟机之外运行。
- 子进程要明确清掉信号屏蔽：跑任务的线程屏蔽所有信号，子进程会继承，`kill` 就不起作用了。
- 每项检查有时限，结束时清掉剩下的子进程，否则它们占着输出，ssh 不会返回。

## 真实触发过与没触发过的事件

61 种在虚拟机里真实触发，并核对了内容。另有 12 种收到过，但没有核对内容：`getTask`、`getTaskName`、`processCheck`、六种 `set…uid` / `set…gid`、`fsgetpath`、`getattrlist`、`setattrlist`。

下面 33 种只有单元测试：

- 文件：`copyfile`、`exchangedata`、`searchfs`、`fileProviderMaterialize`、`fileProviderUpdate`
- 进程：`getTaskRead`、`getTaskInspect`、`processSuspendResume`、`remoteThreadCreate`、`trace`、`codeSignatureInvalidated`
- 内核与服务：`kernelExtensionLoad`、`kernelExtensionUnload`、`bootstrapCheckIn`、`bootstrapLookUp`
- 登录：`loginLogin`、`loginLogout`、`openSSHLogout`、四种 `loginWindowSession…`、`screenSharingAttach`、`screenSharingDetach`、`tccModify`
- 系统管理：两种 `xProtect…`、两种 `backgroundTaskManagement…`、`profileAdd`、`profileRemove`、`gatekeeperUserOverride`、`openDirectoryGroupSet`

## 与提案的差异

提案已随实现改成实际做法，差异记在它的决策日志里。
