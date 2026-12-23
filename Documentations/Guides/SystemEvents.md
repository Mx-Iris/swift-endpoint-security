# 使用系统事件：签名里看不出来的约定

> 面向使用 `EndpointSecurityEvents` 的人。接口本身看 README 与文档注释，这里只写违反了会出问题、又看不出来的事。
> 标「实测」的来自 macOS 26.6.2 虚拟机。

## 快速上手

```swift
let client = try EndpointSecurityClient()
for await message in try client.notifications(of: .exec) {
    print(message.event.arguments)
}
```

创建失败时看错误码，三种缺失各有各的补法。系统先查 root，再查权限，所以什么都没有的程序只会先看到第一条：

| 错误码 | 缺什么 | 怎么补 |
|---|---|---|
| `notPrivileged` | root | 用 launchd 守护进程或系统扩展运行 |
| `notEntitled` | `com.apple.developer.endpoint-security.client` 权限 | 向 Apple 申请；关了 SIP 的机器上可以临时签名 |
| `notPermitted` | 完全磁盘访问权限 | 引导用户去系统设置打开，链接见 `EndpointSecurityError.Code.notPermitted` 的说明 |

## 拦事件之前必读

- **发起操作的进程在等你。** 等它的进程也跟着等。拦 `exec` 时闭包慢 1 秒，全机每次启动程序都慢 1 秒。
- **期限由系统逐条给**，实测多数 15 秒，也见过 29 秒。库在期限前 2 秒（`answerMargin`）用 `fallback` 代答，所以客户端不会被系统杀掉。`fallback` 选 `.allow` 还是 `.deny`，等于决定你的程序卡住时，是放行一切还是拦下一切。
- **客户端要一直有人持有。** `authorize` 不会让客户端活着，最后一个引用没了就不再拦；通知序列则会自己持有客户端。
- **闭包被取消不等于停下。** 兜底之后任务会收到取消，返回值作废；不理会取消的闭包会一直占着。
- **等子进程或系统服务要小心。** 系统不会为客户端自己的操作来询问它（实测），所以闭包里可以读文件、发信号；但它起的子进程、它调用的服务照样会问到它。闭包里等一个子进程启动，而你又在拦 `exec`，两条请求各跑各的任务，不会卡死；用同步调用把线程堵住就可能卡死。
- **调试时别在闭包里下断点。** 停在断点上，所有等你的进程都停着，期限一到系统杀掉客户端。用日志，在虚拟机里试。

## 被拦下的一方看到什么（实测）

- **启动**：`posix_spawn` 返回成功，新进程随即被 SIGKILL，shell 里显示 `Killed: 9`，没有任何解释。要让用户知道原因，得由你的程序自己通知。
- **其他操作**：调用失败，错误是 `EPERM`。

## 缓存

`.allow(cachesResult: true)` 之后，同样的操作系统自己放行，不再问你，通知照常有。

- 缓存按涉及的文件算，不看参数。按参数做决定的 `exec` 不要缓存。
- 只对部分事件有效，不支持的会忽略这个设置。
- `.allow(only: .read, cachesResult: true)` 会让以后带其他标志的打开全被拒绝，包括 `closeOnExec` 这种无害的。
- 改了规则要 `clearCache()`，它清的是全系统所有客户端的缓存。

## 看事件

- **通知成批送达**，实测会晚约 0.25 秒。事件发生的时间看 `timestamp`；要抢在操作之前，只能用授权。
- **会丢。** 内核只排约 3000 条（实测），处理不过来就丢新的；序列的缓冲默认 16,384 条，满了丢旧的。两种都算进下一条同类消息的 `droppedMessageCount`。高频事件（`open`、`stat`、`lookup`）一秒可以有几十万条，先屏蔽不关心的程序再订阅。
- **被拒的操作也会报告**（实测），看起来和成功的一样。要当成真的发生过，先看 `isDenied`；是哪个客户端拒的，消息里没有。只放行了部分标志的 `open` 不算被拒，放行了哪些看 `message.result`。
- **一条消息占着它的内存**，直到最后一个引用没了。要长期保存，就把需要的字段取出来存，不要存消息或事件。
- **`/bin/sh` 会启动两次**：先是脚本，再由它换成真正的 shell，第二次的 `script` 是 `nil`。按进程号记脚本名时，别用第二次的 `nil` 把第一次的覆盖掉。
- **创建文件不会同时报告打开。** `open` 带 `O_CREAT` 新建了文件时，只有 `create`。

## 认进程

- 记进程用 `auditToken`，不要用进程号。进程号会被重用，启动新程序后审计令牌也会变。
- `signingIdentifier` 谁都能随便写，要和 `teamIdentifier` 或 `isPlatformBinary` 一起看。
- 由 launchd、`tccd` 之类的服务代为提交的事件，`message.process` 是那个服务，真正的发起者在 `instigator`。

## 屏蔽

- 路径按解析符号链接之后的算：屏蔽 `/tmp` 没用，要写 `/private/tmp`。
- 新客户端默认屏蔽了一批不能等的系统进程。**不要对授权客户端解除它们**，看门狗等不到回应会重启整台机器。
- 反转路径屏蔽之前，先清空那一类的默认列表，否则选中的是默认列表。

## 系统不认识的事件

订阅当前系统不认识的事件会抛 `unsupportedEventType`。C 接口会悄悄忽略并返回成功，本库多查了一步。`xpcConnect` 从 macOS 14 起能看，从 macOS 27 起才能拦。

## 只看自己的后代进程（macOS 27）

`EndpointSecurityClient(scope: .descendants)` 不用 root，也不用完全磁盘访问权限，只看得到自己启动的进程及其后代。代价是：除非自己是 root，它和后代都不能运行 `sudo` 这类会切换用户的程序，一启动就被杀（来自头文件，没有实测）。

除了看，也能拦。这种客户端还能把回答期限放长：`setMinimumAnswerTime(_:for:)` 设成 300 秒，系统就给 300 秒（在 macOS 27.2 虚拟机里实测）。
