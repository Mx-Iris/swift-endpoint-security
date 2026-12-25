# swift-endpoint-security

A Swift interface to Endpoint Security, the part of macOS that tells a program what other processes do and lets it stop them.

## Overview

Endpoint Security reports when a process starts, sends a signal, opens a file, mounts a disk and about a hundred other things. For almost half of them it can also ask first, and the operation waits for the answer. Its C interface is unforgiving: a request that nobody answers blocks the process that caused it until the system kills the client, a message is only valid during a callback, and whether a field may be read depends on a version number.

swift-endpoint-security wraps that interface in two layers:

- **`EndpointSecurityEvents`** is what most programs want. Watching is an `AsyncSequence` whose elements have the type of the event. Deciding is a closure that has to return a decision, so leaving a request without an answer does not compile, and answering too late is handled.
- **`EndpointSecurityCore`** maps the C functions one to one: connections, subscriptions, answers, muting, deadlines.

## Features

- Swift models for all 106 events in the macOS 27 SDK, 47 of which can be authorized
- Subscriptions typed by the event: `notifications(of: .signal)` yields `SignalEvent` values
- Authorization that answers every request exactly once, with a fallback shortly before the system's deadline
- Lost messages counted, whether the kernel or a slow reader lost them
- Operations that were denied told apart from ones that happened
- Fields that the running system does not provide are `nil`, never garbage
- Subscribing to an event the running system does not know fails instead of doing nothing
- Clients that only watch the processes they start, without root (macOS 27)

## Requirements

- macOS 13.3 or later
- Swift 6.4 or later (Xcode 27 or later)

A program that uses Endpoint Security needs

- the `com.apple.developer.endpoint-security.client` entitlement, which [Apple grants on request](https://developer.apple.com/system-extensions/),
- root,
- Full Disk Access, given by the user in System Settings.

On a Mac with System Integrity Protection turned off, a program signed ad hoc with the entitlement runs without Apple's approval. That is meant for development, in a virtual machine.

> [!IMPORTANT]
> A program that is signed with a certificate and claims the entitlement also needs a provisioning profile that allows it on that Mac. Otherwise macOS ends the program as soon as it starts, with nothing but `Killed: 9`, even while System Integrity Protection is turned off. A single executable cannot contain a profile: put it into an app bundle, use a system extension, or sign it ad hoc during development.

## Installation

Add the package to your `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/Mx-Iris/swift-endpoint-security.git", from: "0.1.0"),
],
```

Then depend on the module you need:

```swift
.target(
    name: "MyTool",
    dependencies: [
        .product(name: "EndpointSecurityEvents", package: "swift-endpoint-security"),
    ]
),
```

`EndpointSecurityEvents` re-exports `EndpointSecurityCore`, which re-exports `ProcessInformationCore` from [swift-proc](https://github.com/Mx-Iris/swift-proc) for audit tokens, process identifiers and signals.

## Usage

### Watching

```swift
import EndpointSecurityEvents

let client = try EndpointSecurityClient()

for await message in try client.notifications(of: .exec) {
    print(message.event.target.executable.path, message.event.arguments)
}
```

Subscribe to several kinds at once to keep their order:

```swift
for await message in try client.notifications(of: [.exec, .signal, .exit]) {
    switch message.event {
    case .exec(let event):
        print("started", event.target)
    case .signal(let event):
        print(message.process, "sent", event.signal, "to", event.target)
    case .exit(let event):
        print("ended", message.process, event.exitStatus ?? -1)
    default:
        break
    }
}
```

### Deciding

```swift
import System // for comparing paths

try client.authorize(.exec, fallback: .allow) { request in
    request.event.target.executable.path == "/usr/bin/pkill" ? .deny : .allow
}
```

The closure runs in a task of its own for each request and may use `await`. When it has not decided two seconds before the deadline, the client answers with `fallback`.

A decision can depend on how a file is opened, and be remembered where it does not:

```swift
try client.authorize(.open, fallback: .allow) { request in
    guard request.event.file.path.starts(with: "/Library/Precious") else {
        return .allow(cachesResult: true)
    }
    return request.event.flags.contains(.write) ? .deny : .allow
}
```

### Muting

```swift
try client.withConnection { connection in
    try connection.mute("/usr/libexec", matching: .programPrefix, for: [.notifyOpen])
}
```

Read [Working with system events](Documentations/Guides/SystemEvents.md) before you deploy something that authorizes: a mistake there can stop the whole Mac.

## Testing

`Scripts/run-virtual-machine-checks.zsh` builds a program that causes events and compares what arrives, and runs it as root in a virtual machine. Nothing is run on the Mac you work on.

## License

MIT. See [LICENSE](LICENSE).
