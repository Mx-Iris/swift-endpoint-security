import Darwin
import Dispatch
import EndpointSecurityEvents
import System

/// A child whose launch is asked about in a process of its own. `posix_spawn`
/// waits for the decision about the launch, so this program cannot start a
/// child directly that it wants to hold back.
///
/// The launch of the shell waits for a decision as well, so it must not block
/// one of the few threads that run handlers. With as many slow checks as
/// threads, nobody would be left to decide.
private func launchThroughShell(_ command: String) async throws -> ChildProcess {
    try await withCheckedThrowingContinuation { continuation in
        let thread = ThreadBody { continuation.resume(with: Result { try ChildProcess("/bin/sh", "-c", command) }) }
        thread.start()
    }
}

/// Waits for `child` without blocking the threads that run handlers.
private func outcome(of child: ChildProcess) async -> ChildProcess.Outcome {
    await withCheckedContinuation { continuation in
        let thread = ThreadBody { continuation.resume(returning: child.wait()) }
        thread.start()
    }
}

/// When a client with the longest margin answers `message` itself: after half
/// of the time that is left when it is asked.
private func expectedFallback(for message: Message) -> ContinuousClock.Instant {
    let now = MachAbsoluteTime.now
    guard let deadline = message.deadline, deadline > now else {
        return .now
    }
    return .now + MachAbsoluteTime(rawValue: deadline.rawValue - now.rawValue).duration / 2
}

/// Takes until `gate` opens to go away.
private final class SlowToRelease: Sendable {
    private let gate: DispatchSemaphore

    init(gate: DispatchSemaphore) {
        self.gate = gate
    }

    deinit {
        gate.wait()
    }
}

/// The system asks about connections to services since macOS 27.
let serviceAuthorizationChecks: [Check] = {
    #if compiler(>=6.4)
    if #available(macOS 27.0, *) {
        return [
            Check(name: "a connection to a service can be decided") {
                let client = try EndpointSecurityClient()
                let connections = try client.notifications(of: .xpcConnect)
                let service = "com.apple.system.opendirectoryd.api"
                try client.authorize(.xpcConnect, fallback: .allow) { request in
                    request.event.serviceName == service && request.process.executable.path == "/usr/bin/dscl" ? .deny : .allow
                }
                let child = try ChildProcess("/usr/bin/dscl", ".", "-read", "/Users/root", "UniqueID")
                let message = try await first(in: connections, "the connection") {
                    $0.process.processIdentifier.rawValue == child.identifier && $0.event.serviceName == service
                }
                try expect(message.isDenied, "the connection is reported as made")
                try expect(child.wait() != .exited(status: 0), "the program got its answer without the connection")
            },
        ]
    }
    if #available(macOS 14.0, *) {
        return [
            Check(name: "deciding about something the system does not ask about fails, and can be tried again") {
                let client = try EndpointSecurityClient()
                for _ in 0 ..< 2 {
                    try expectError(.unsupportedEventType) {
                        try client.authorize(.xpcConnect, fallback: .allow) { _ in .allow }
                    }
                }
            },
        ]
    }
    #endif
    return []
}()

let authorizationChecks: [Check] = [
    Check(name: "the handler decides about each launch by its arguments") {
        let client = try EndpointSecurityClient()
        try client.authorize(.exec, fallback: .allow) { request in
            request.event.arguments.contains("deny-me") ? .deny : .allow
        }
        try expectEqual(ChildProcess("/usr/bin/true", "deny-me").wait(), .killed(signal: SIGKILL), "the denied launch")
        try expectEqual(ChildProcess("/usr/bin/true", "allow-me").wait(), .exited(status: 0), "the allowed launch")
    },
    Check(name: "a denied signal fails for the sender and spares the target") {
        let client = try EndpointSecurityClient()
        let target = try ChildProcess("/bin/sleep", "30")
        try client.authorize(.signal, fallback: .allow) { request in
            request.event.signal == .userDefined1 && request.event.target.processIdentifier.rawValue == target.identifier
                ? .deny : .allow
        }
        try expectEqual(
            ChildProcess("/bin/kill", "-USR1", String(target.identifier)).wait(), .exited(status: 1), "the denied kill"
        )
        try expectEqual(kill(target.identifier, 0), 0, "the target is alive")
        try expectEqual(
            ChildProcess("/bin/kill", "-TERM", String(target.identifier)).wait(), .exited(status: 0), "the allowed kill"
        )
        try expectEqual(target.wait(), .killed(signal: SIGTERM), "the target")
    },
    Check(name: "an open can be allowed for reading only") {
        let path = "/private/tmp/endpoint-security-checks-read-only-\(getpid())"
        close(open(path, O_CREAT | O_WRONLY, 0o600))
        defer { unlink(path) }
        let client = try EndpointSecurityClient()
        let opens = try client.notifications(of: .open)
        try client.authorize(.open, fallback: .allow) { request in
            request.event.file.path.string == path ? .allow(only: .read) : .allow(cachesResult: true)
        }
        try expectEqual(ChildProcess("/bin/cat", path).wait(), .exited(status: 0), "reading")
        try expect(
            ChildProcess("/bin/sh", "-c", "echo text >> \(path)").wait() != .exited(status: 0), "writing was allowed"
        )
        let reading = try await first(in: opens, "the open for reading") { $0.event.file.path.string == path }
        try expect(!reading.isDenied, "reading is reported as denied: \(reading.event.flags)")
        let writing = try await first(in: opens, "the open for writing") { $0.event.file.path.string == path }
        try expect(writing.isDenied, "writing is reported as done: \(writing.event.flags)")

        // Any flag that is not allowed makes the open fail, also a harmless one.
        for flags in [O_RDONLY, O_RDONLY | O_NONBLOCK, O_RDONLY | O_CLOEXEC, O_RDWR, O_RDONLY | O_SHLOCK] {
            let hasOpened = try ChildProcess(
                "/usr/bin/perl", "-e", "sysopen(my $file, $ARGV[0], $ARGV[1]) or exit 1", path, String(flags)
            ).wait() == .exited(status: 0)
            let message = try await first(in: opens, "the open with \(flags)") { $0.event.file.path.string == path }
            try expectEqual(
                message.isDenied, !hasOpened, "whether flags \(message.event.flags.rawValue) are reported as denied"
            )
        }
    },
    Check(name: "the system does not ask a client about its own process") {
        // Handlers rely on this: they may open files and send signals while
        // they decide about those.
        let client = try EndpointSecurityClient(configuration: .init(mutesCurrentProcess: false))
        let wasAsked = LockedValue(false)
        try client.authorize(.signal, fallback: .allow) { request in
            if request.process.processIdentifier == .current {
                wasAsked.withValue { $0 = true }
            }
            return .deny
        }
        let target = try ChildProcess("/bin/sleep", "30")
        try expectEqual(kill(target.identifier, SIGUSR1), 0, "the result of kill")
        try expectEqual(target.wait(), .killed(signal: SIGUSR1), "the target")
        try expect(!wasAsked.withValue { $0 }, "the client was asked")
    },
    Check(name: "a handler that is slow to be released does not keep other clients connected") {
        let gate = DispatchSemaphore(value: 0)
        defer { gate.signal() }
        do {
            let client = try EndpointSecurityClient()
            let captured = SlowToRelease(gate: gate)
            try client.authorize(.signal, fallback: .allow) { _ in withExtendedLifetime(captured) { .allow } }
        }
        do {
            let other = try EndpointSecurityClient()
            try other.authorize(.exec, fallback: .allow) { _ in .allow }
        }
        // A client that has gone away but is still connected leaves this
        // launch without an answer, and the system would kill this program.
        let hasFinished = LockedValue(false)
        let launch = ThreadBody {
            _ = try? ChildProcess("/usr/bin/true").wait()
            hasFinished.withValue { $0 = true }
        }
        launch.start()
        for _ in 0 ..< 200 where !hasFinished.withValue({ $0 }) {
            try await Task.sleep(for: .milliseconds(10))
        }
        try expect(hasFinished.withValue { $0 }, "a launch still waits for a client that is gone")
    },
    Check(name: "a kind can only be decided once at a time, and again after stopping") {
        let client = try EndpointSecurityClient()
        try client.authorize(.exec, fallback: .allow) { _ in .allow }
        try expectError(.alreadyAuthorizing) {
            try client.authorize(.exec, fallback: .allow) { _ in .allow }
        }
        try client.stopAuthorizing(.exec)
        try client.stopAuthorizing(.exec)
        try expectEqual(client.withConnection { try $0.subscriptions() }, [], "after stopping")
        try client.authorize(.exec, fallback: .allow) { request in
            request.event.arguments.contains("deny-me-again") ? .deny : .allow
        }
        try expectEqual(
            ChildProcess("/usr/bin/true", "deny-me-again").wait(), .killed(signal: SIGKILL), "after starting again"
        )
    },
    Check(name: "a request that waits when deciding stops still gets its decision") {
        let client = try EndpointSecurityClient()
        let (arrivals, arrival) = AsyncStream.makeStream(of: Void.self)
        let (releases, release) = AsyncStream.makeStream(of: Void.self)
        try client.authorize(.exec, fallback: .allow) { request in
            guard request.event.arguments.contains("held-while-stopping") else {
                return .allow
            }
            arrival.yield()
            for await _ in releases { break }
            return .deny
        }
        let child = try await launchThroughShell("/usr/bin/true held-while-stopping & wait $!")
        for await _ in arrivals { break }
        try client.stopAuthorizing(.exec)
        release.yield()
        try expectEqual(await outcome(of: child), .exited(status: 128 + SIGKILL), "the launch")
    },
    Check(name: "a handler that is replaced may own anything, also a subscription of the client") {
        let client = try EndpointSecurityClient()
        func authorizeOwningSubscription() throws {
            let owned = try client.notifications(of: .fork)
            try client.authorize(.exec, fallback: .allow) { _ in
                withExtendedLifetime(owned) { .allow }
            }
        }
        try authorizeOwningSubscription()
        try client.stopAuthorizing(.exec)
        try client.authorize(.exec, fallback: .allow) { _ in .allow }
        try expectEqual(client.withConnection { try $0.subscriptions() }, [.authorizeExec], "after replacing")
    },
    Check(name: "stopping releases the handler and with it the client it captured") {
        weak var releasedClient: EndpointSecurityClient?
        do {
            let client = try EndpointSecurityClient()
            releasedClient = client
            try client.authorize(.exec, fallback: .allow) { _ in
                withExtendedLifetime(client) { .allow }
            }
            try ChildProcess("/usr/bin/true").wait()
            try client.stopAuthorizing(.exec)
        }
        try await Task.sleep(for: .milliseconds(200))
        try expect(releasedClient == nil, "the client is still there")
    },
    Check(name: "a handler that never returns does not keep its client after the fallback", isSlow: true) {
        weak var releasedClient: EndpointSecurityClient?
        let stuckHandler = LockedValue<CheckedContinuation<Void, Never>?>(nil)
        defer {
            stuckHandler.withValue { $0 }?.resume()
        }
        do {
            let client = try EndpointSecurityClient(configuration: .init(answerMargin: .seconds(60)))
            releasedClient = client
            try client.authorize(.exec, fallback: .allow) { request in
                if request.event.arguments.contains("never-returns") {
                    // Unlike sleeping, this does not end with a cancellation.
                    await withCheckedContinuation { continuation in
                        stuckHandler.withValue { $0 = continuation }
                    }
                }
                return .allow
            }
            let child = try await launchThroughShell("/usr/bin/basename never-returns > /dev/null & wait $!")
            try expectEqual(await outcome(of: child), .exited(status: 0), "the launch")
        }
        try await Task.sleep(for: .milliseconds(200))
        try expect(stuckHandler.withValue { $0 != nil }, "the handler was not asked")
        try expect(releasedClient == nil, "the client is still there")
    },
    // The system asks about the launches of one program one after the other,
    // so checks that run at the same time and hold launches use one program
    // each.
    Check(name: "a request that waited behind another one still gets the time for its handler", isSlow: true) {
        let client = try EndpointSecurityClient(configuration: .init(answerMargin: .seconds(60)))
        let wasAsked = LockedValue(false)
        try client.authorize(.exec, fallback: .allow) { request in
            if request.event.arguments.contains("holds-the-next") {
                try? await Task.sleep(for: .seconds(300))
            } else if request.event.arguments.contains("waits-behind") {
                wasAsked.withValue { $0 = true }
                let time = ContinuousClock.now.duration(to: expectedFallback(for: request.message))
                try? await Task.sleep(for: time * 2 / 3)
                return .deny
            }
            return .allow
        }
        let child = try await launchThroughShell(
            "/usr/bin/printf holds-the-next > /dev/null & /bin/sleep 0.2; /usr/bin/printf waits-behind & wait $!"
        )
        try expectEqual(await outcome(of: child), .exited(status: 128 + SIGKILL), "the launch behind the held one")
        try expect(wasAsked.withValue { $0 }, "the handler was not asked")
    },
    Check(name: "a cancellation that blocks does not hold up other fallbacks", isSlow: true) {
        let client = try EndpointSecurityClient(configuration: .init(answerMargin: .seconds(60)))
        let gate = DispatchSemaphore(value: 0)
        defer {
            for _ in 0 ..< 3 { gate.signal() }
        }
        let expectedFallbacks = LockedValue<[ContinuousClock.Instant]>([])
        try client.authorize(.exec, fallback: .allow) { request in
            guard request.event.arguments.contains("blocks-cancellation") else {
                return .allow
            }
            expectedFallbacks.withValue { $0.append(expectedFallback(for: request.message)) }
            await withTaskCancellationHandler {
                try? await Task.sleep(for: .seconds(300))
            } onCancel: {
                gate.wait()
            }
            return .allow
        }
        let child = try await launchThroughShell("""
            for program in echo test expr; do /bin/$program blocks-cancellation > /dev/null & done
            wait
            """)
        // If one cancellation held up the next fallback, the system would kill
        // this program at the deadline.
        try expectEqual(await outcome(of: child), .exited(status: 0), "the launches")
        let end = ContinuousClock.now
        let expected = expectedFallbacks.withValue { $0 }
        try expectEqual(expected.count, 3, "held launches")
        let delay = (expected.max() ?? end).duration(to: end)
        try expect(delay < .seconds(1), "the last fallback was \(delay) late")
    },
    Check(name: "a notification tells whether the operation was denied") {
        let client = try EndpointSecurityClient()
        let launches = try client.notifications(of: .exec)
        try client.authorize(.exec, fallback: .allow) { request in
            request.event.arguments.contains("denied-and-reported") ? .deny : .allow
        }
        try ChildProcess("/usr/bin/true", "denied-and-reported").wait()
        try ChildProcess("/usr/bin/true", "allowed-and-reported").wait()
        var isDenied: [String: Bool] = [:]
        for await message in launches {
            if let argument = message.event.arguments.last, argument.hasSuffix("-and-reported") {
                isDenied[argument] = message.isDenied
                if argument.hasPrefix("allowed") {
                    break
                }
            }
        }
        try expectEqual(isDenied, ["denied-and-reported": true, "allowed-and-reported": false], "reported results")
    },
    Check(name: "clients can come and go while they decide") {
        // Lets the last reference to a client go away in every place it can:
        // here, in the handler of Endpoint Security, and in a decision.
        let load = try await launchThroughShell("i=0; while [ $i -lt 400 ]; do /usr/bin/true || exit 1; i=$((i+1)); done")
        for _ in 0 ..< 100 {
            var client: EndpointSecurityClient? = try EndpointSecurityClient()
            try client?.authorize(.exec, fallback: .allow) { _ in .allow }
            try await Task.sleep(for: .milliseconds(5))
            client = nil
        }
        try expectEqual(await outcome(of: load), .exited(status: 0), "the launches meanwhile")
    },
    Check(name: "without a decision the fallback answers before the deadline", isSlow: true) {
        // Half of the time the system allows, usually 15 seconds, is the least
        // a client waits, so this asks for the longest margin.
        let client = try EndpointSecurityClient(configuration: .init(answerMargin: .seconds(60)))
        let wasCancelled = LockedValue(false)
        let expected = LockedValue<ContinuousClock.Instant?>(nil)
        try client.authorize(.exec, fallback: .deny) { request in
            guard request.event.arguments.contains("never-decided") else {
                return .allow
            }
            expected.withValue { $0 = expectedFallback(for: request.message) }
            try? await Task.sleep(for: .seconds(300))
            wasCancelled.withValue { [isCancelled = Task.isCancelled] in $0 = isCancelled }
            return .allow
        }
        let start = ContinuousClock.now
        let child = try await launchThroughShell("/usr/bin/true never-decided & wait $!")
        try expectEqual(await outcome(of: child), .exited(status: 128 + SIGKILL), "the launch")
        let end = ContinuousClock.now
        guard let expected = expected.withValue({ $0 }) else {
            throw CheckFailure("the handler was not asked")
        }
        try expect(start.duration(to: expected) > .seconds(1), "the system allowed only \(start.duration(to: expected))")
        let delay = expected.duration(to: end)
        try expect(delay > .milliseconds(-10) && delay < .milliseconds(300), "the fallback was \(delay) late")
        try await Task.sleep(for: .milliseconds(100))
        try expect(wasCancelled.withValue { $0 }, "the handler was not cancelled")
        // The client is still at work.
        let later = try await launchThroughShell("/usr/bin/true afterwards")
        try expectEqual(await outcome(of: later), .exited(status: 0), "a later launch")
    },
    Check(name: "300 requests that nobody decides are all answered in time", isSlow: true) {
        // Signals, because launches of one program would wait for each other.
        let client = try EndpointSecurityClient(configuration: .init(answerMargin: .seconds(60)))
        let target = try ChildProcess("/bin/sleep", "60")
        let expectedFallbacks = LockedValue<[ContinuousClock.Instant]>([])
        try client.authorize(.signal, fallback: .allow) { request in
            if request.event.signal.rawValue == SIGWINCH,
               request.event.target.processIdentifier.rawValue == target.identifier {
                expectedFallbacks.withValue { $0.append(expectedFallback(for: request.message)) }
                try? await Task.sleep(for: .seconds(300))
            }
            return .allow
        }
        let child = try await launchThroughShell("""
            pids=; i=0
            while [ $i -lt 300 ]; do /bin/kill -WINCH \(target.identifier) & pids="$pids $!"; i=$((i+1)); done
            for pid in $pids; do wait $pid || exit 1; done
            """)
        try expectEqual(await outcome(of: child), .exited(status: 0), "sending the signals")
        let end = ContinuousClock.now
        let expected = expectedFallbacks.withValue { $0 }
        try expectEqual(expected.count, 300, "held requests")
        let delay = (expected.max() ?? end).duration(to: end)
        try expect(delay < .seconds(1), "the last fallback was \(delay) late")
        kill(target.identifier, SIGKILL)
        target.wait()
    },
    // What the library was made for: a command that would kill many processes
    // at once is stopped before it starts, and one that hides in a script is
    // traced to it.
    Check(name: "a mass kill is stopped before it starts, or traced to its script") {
        let targetCount = 40
        let duration = "98765\(getpid() % 10)"
        let targets = try (0 ..< targetCount).map { _ throws(CheckFailure) in try ChildProcess("/bin/sleep", duration) }
        let client = try EndpointSecurityClient()
        let signals = try client.notifications(of: [.signal, .exec])
        try client.authorize(.exec, fallback: .allow) { request in
            request.event.target.executable.path == "/usr/bin/pkill" && request.event.arguments.contains(duration)
                ? .deny : .allow
        }
        try expectEqual(
            ChildProcess("/usr/bin/pkill", "-f", duration).wait(), .killed(signal: SIGKILL), "the denied pkill"
        )
        for target in targets {
            try expectEqual(kill(target.identifier, 0), 0, "a target after the denied pkill")
        }

        let script = "/private/tmp/endpoint-security-checks-cleanup-\(getpid()).sh"
        try writeExecutable("#!/bin/sh\nfor target in \"$@\"; do kill $target; done\n", to: script)
        defer { unlink(script) }
        let cleanup = try ChildProcess(script, arguments: targets.map { String($0.identifier) })
        try expectEqual(cleanup.wait(), .exited(status: 0), "the script")

        var scripts: [ProcessIdentifier: String] = [:]
        var victims: [ProcessIdentifier: String] = [:]
        let identifiers = Set(targets.map { ProcessIdentifier(rawValue: $0.identifier) })
        for await message in signals {
            switch message.event {
            case .exec(let event):
                // /bin/sh starts the shell that does the work in its place, and
                // that second launch no longer mentions the script.
                if let script = event.script {
                    scripts[event.target.processIdentifier] = script.path.string
                }
            case .signal(let event) where identifiers.contains(event.target.processIdentifier):
                victims[event.target.processIdentifier] = scripts[message.process.processIdentifier]
            default:
                break
            }
            if victims.count == targetCount {
                break
            }
        }
        try expectEqual(Set(victims.values), [script], "the scripts behind \(victims.count) signals")
        for target in targets {
            target.wait()
        }
    },
]
