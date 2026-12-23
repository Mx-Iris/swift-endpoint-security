# 术语表

| 术语 | 含义 |
|---|---|
| Endpoint Security（ES） | macOS 向程序报告、并让程序批准系统操作的接口 |
| 通知（notification） | 操作发生之后的消息，C 名带 `NOTIFY` |
| 授权请求（authorization request） | 操作发生之前的消息，C 名带 `AUTH`；发起的进程等到有回答为止 |
| 期限（deadline） | 授权请求必须在此之前回答，逐条给出；过了，系统默认杀掉客户端 |
| 兜底决定（fallback） | 闭包在期限前没决定时，库代答的内容 |
| 屏蔽（muting） | 让客户端收不到某些进程或路径的消息；反转之后变成只收这些 |
| 审计令牌（audit token） | 内核给出的进程身份，含进程号与版本；进程号重用或换了程序后就不同 |
| 发起者（instigator） | 事件由系统服务代为提交时，真正要做这件事的进程 |
| 代码目录哈希（code directory hash，`cdhash`） | 认定某个程序确切版本的哈希 |
| 后代客户端（descendants client） | macOS 27 起，只看得到自己启动的进程及其后代的客户端 |
