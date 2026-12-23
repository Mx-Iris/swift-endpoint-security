#if compiler(>=6.4)
import Darwin
import EndpointSecurityEvents
import System
import XPC

/// Checks of what is new in macOS 27, with clients that only see this program
/// and the processes it starts. They need neither root nor a virtual machine:
/// no other process can be delayed or stopped by them.
let descendantChecks: [Check] = [
    Check(name: "a descendants client sees its own children and nobody else", requirement: .descendants) {
        guard #available(macOS 27.0, *) else { throw CheckFailure("needs macOS 27") }
        let client = try EndpointSecurityClient(scope: .descendants)
        let launches = try client.notifications(of: .exec)
        // Other programs start all the time; give them a second to show up.
        try await Task.sleep(for: .seconds(1))
        try ChildProcess("/bin/sh", "-c", "/usr/bin/true grandchild").wait()
        var programs: [String] = []
        for await message in launches {
            programs.append(message.event.target.executable.path.string)
            if message.event.arguments.contains("grandchild"), programs.last == "/usr/bin/true" {
                break
            }
        }
        try expect(Set(programs).isSubset(of: ["/bin/sh", "/bin/bash", "/bin/zsh", "/bin/dash", "/usr/bin/true"]), "\(programs)")
    },
    Check(name: "a descendants client decides about its children", requirement: .descendants) {
        guard #available(macOS 27.0, *) else { throw CheckFailure("needs macOS 27") }
        let client = try EndpointSecurityClient(scope: .descendants)
        try client.authorize(.exec, fallback: .allow) { request in
            request.event.arguments.contains("deny-me") ? .deny : .allow
        }
        try expectEqual(ChildProcess("/usr/bin/true", "deny-me").wait(), .killed(signal: SIGKILL), "the denied launch")
        try expectEqual(ChildProcess("/usr/bin/true", "allow-me").wait(), .exited(status: 0), "the allowed launch")
    },
    Check(name: "a missed deadline denies or allows instead of killing the client", requirement: .descendants) {
        guard #available(macOS 27.0, *) else { throw CheckFailure("needs macOS 27") }
        let connection = try EndpointSecurityConnection(scope: .descendants) { connection, message in
            let arguments = ExecEvent(message)?.arguments ?? []
            if !arguments.contains("never-answered") {
                try? connection.respond(to: message, allowing: true, cachesResult: false)
            }
        }
        try expectEqual(connection.deadlineMissMode(), .killClient, "the default")
        try connection.setMaximumAnswerTime(.milliseconds(500), for: [.authorizeExec])
        try expectEqual(connection.maximumAnswerTime(for: .authorizeExec), .milliseconds(500), "the answer time")
        for (mode, outcome) in [
            (DeadlineMissMode.deny, ChildProcess.Outcome.killed(signal: SIGKILL)), (.allow, .exited(status: 0)),
        ] {
            try connection.setDeadlineMissMode(mode)
            try expectEqual(connection.deadlineMissMode(), mode, "the mode")
            try connection.subscribe(to: [.authorizeExec])
            let start = ContinuousClock.now
            try expectEqual(ChildProcess("/usr/bin/true", "never-answered").wait(), outcome, "the launch")
            let waited = start.duration(to: .now)
            try expect(waited > .milliseconds(400) && waited < .seconds(3), "waited \(waited)")
        }
    },
    Check(name: "a descendants client can ask for more time than the system allows", requirement: .descendants) {
        guard #available(macOS 27.0, *) else { throw CheckFailure("needs macOS 27") }
        let allowedTimes = LockedValue<[Duration]>([])
        let connection = try EndpointSecurityConnection(scope: .descendants) { connection, message in
            if let deadline = message.deadline {
                let time = MachAbsoluteTime(rawValue: deadline.rawValue - message.machTime.rawValue).duration
                allowedTimes.withValue { $0.append(time) }
            }
            try? connection.respond(to: message, allowing: true, cachesResult: false)
        }
        try connection.setMinimumAnswerTime(.seconds(300), for: [.authorizeExec])
        try expectEqual(connection.minimumAnswerTime(for: .authorizeExec), .seconds(300), "the minimum")
        try connection.subscribe(to: [.authorizeExec])
        try ChildProcess("/usr/bin/true").wait()
        let times = allowedTimes.withValue { $0 }
        try expect(!times.isEmpty && times.allSatisfy { $0 > .seconds(299) }, "allowed \(times)")
    },
    Check(name: "after synchronizing, everything that happened has arrived", requirement: .descendants) {
        guard #available(macOS 27.0, *) else { throw CheckFailure("needs macOS 27") }
        let recorder = EventRecorder()
        let connection = try EndpointSecurityConnection(scope: .descendants) { _, message in recorder.record(message) }
        try connection.subscribe(to: [.notifyExec])
        try ChildProcess("/usr/bin/true", "before-synchronizing").wait()
        let arrivedCount = LockedValue<Int?>(nil)
        let (finished, finish) = AsyncStream.makeStream(of: Void.self)
        try connection.synchronize {
            let count = recorder.messages.count { ExecEvent($0)?.arguments.contains("before-synchronizing") == true }
            arrivedCount.withValue { $0 = count }
            finish.yield()
        }
        for await _ in finished { break }
        try expectEqual(arrivedCount.withValue { $0 }, 1, "events when synchronizing ends")

        let client = try EndpointSecurityClient(scope: .descendants)
        let launches = try client.notifications(of: .exec)
        try ChildProcess("/usr/bin/true", "client-synchronized").wait()
        try await client.synchronize()
        _ = try await first(in: launches, "the launch", timeout: .milliseconds(100)) {
            $0.event.arguments.contains("client-synchronized")
        }
    },
    Check(name: "a launch reports the entitlements of the program", requirement: .descendants) {
        guard #available(macOS 27.0, *) else { throw CheckFailure("needs macOS 27") }
        let client = try EndpointSecurityClient(scope: .descendants)
        let launches = try client.notifications(of: .exec)
        // Lists names and exits; it does not watch anything.
        try ChildProcess("/usr/bin/eslogger", "--list-events").wait()
        let message = try await first(in: launches, "the launch") {
            $0.event.target.executable.path.string == "/usr/bin/eslogger"
        }
        guard let entitlements = message.event.entitlements else {
            throw CheckFailure("eslogger has no entitlements")
        }
        try expect(
            xpc_dictionary_get_bool(entitlements, "com.apple.developer.endpoint-security.client"),
            "the entitlement is missing"
        )
    },
]
#else
let descendantChecks: [Check] = []
#endif
