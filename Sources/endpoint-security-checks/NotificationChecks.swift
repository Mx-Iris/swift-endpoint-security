import Darwin
import EndpointSecurityEvents
import System

/// Reads `sequence` until `predicate` holds, but not for longer than
/// `timeout`.
func first<Event>(
    in sequence: Notifications<Event>,
    _ description: String,
    timeout: Duration = .seconds(5),
    where predicate: @escaping @Sendable (EventMessage<Event>) -> Bool
) async throws -> EventMessage<Event> {
    try await withThrowingTaskGroup(of: EventMessage<Event>?.self) { group in
        group.addTask {
            for await message in sequence where predicate(message) {
                return message
            }
            return nil
        }
        group.addTask {
            try await Task.sleep(for: timeout)
            return nil
        }
        defer {
            group.cancelAll()
        }
        guard let message = try await group.next() ?? nil else {
            throw CheckFailure("did not receive \(description) within \(timeout)")
        }
        return message
    }
}

let notificationChecks: [Check] = [
    Check(name: "a launch reports arguments, environment, working directory and parent") {
        let client = try EndpointSecurityClient()
        let launches = try client.notifications(of: .exec)
        let child = try ChildProcess(
            "/usr/bin/env", "true", "one", "two words", environment: ["GREETING=hello=world", "ACCENT=\u{301}x", "PATH=/usr/bin"]
        )
        child.wait()
        let message = try await first(in: launches, "the launch") { $0.event.target.executable.path == "/usr/bin/true" }
        let event = message.event
        try expectEqual(event.arguments, ["true", "one", "two words"], "arguments")
        try expectEqual(event.environmentValue(named: "GREETING"), "hello=world", "a value with an equals sign")
        try expectEqual(event.environmentValue(named: "GREET"), nil, "a variable that only begins like another")
        try expectEqual(event.environmentValue(named: "ACCENT"), "\u{301}x", "a value that begins with a combining character")
        try expectEqual(event.workingDirectory?.path.string, currentDirectory(), "working directory")
        try expectEqual(event.requestedPath, "/usr/bin/true", "requested path")
        try expectEqual(message.process.processIdentifier.rawValue, child.identifier, "the process before")
        try expectEqual(message.process.executable.path, "/usr/bin/env", "the program before")
        try expectEqual(event.target.processIdentifier.rawValue, child.identifier, "the process after")
        try expectEqual(event.target.parentAuditToken?.processIdentifier, .current, "the parent")
        try expectEqual(event.target.signingIdentifier, "com.apple.true", "signing identifier")
        try expect(event.target.isPlatformBinary, "/usr/bin/true is not a platform binary")
        try expect(event.target.codeSigningFlags.contains([.valid, .platformBinary]), "\(event.target.codeSigningFlags)")
        try expect(event.fileDescriptors.contains { $0.fileDescriptor == 1 }, "no standard output")
        try expect(
            message.event.target.auditToken.processIdentifierVersion != message.process.auditToken.processIdentifierVersion,
            "the audit token did not change"
        )
    },
    Check(name: "a script run directly is reported, one passed to its interpreter is not") {
        let path = "/private/tmp/endpoint-security-checks-script-\(getpid())"
        try writeExecutable("#!/bin/sh\nexit 0\n", to: path)
        defer { unlink(path) }
        let client = try EndpointSecurityClient()
        let launches = try client.notifications(of: .exec)
        try ChildProcess(path, "direct").wait()
        try ChildProcess("/bin/sh", path, "indirect").wait()
        let direct = try await first(in: launches, "the script") { $0.event.arguments.contains("direct") }
        try expectEqual(direct.event.script?.path.string, path, "the script")
        let indirect = try await first(in: launches, "the interpreter") { $0.event.arguments.contains("indirect") }
        try expectEqual(indirect.event.script?.path, nil, "the script of a plain interpreter")
    },
    Check(name: "several kinds arrive in one sequence and in order") {
        let client = try EndpointSecurityClient(configuration: .init(mutesCurrentProcess: false))
        let events = try client.notifications(of: [.fork, .exec, .signal, .exit])
        let child = try ChildProcess("/bin/sleep", "30")
        // Give the child time to start, so that the launch comes first.
        try await Task.sleep(for: .milliseconds(200))
        kill(child.identifier, SIGTERM)
        child.wait()
        var steps: [String] = []
        for await message in events {
            switch message.event {
            case .fork(let event) where event.child.processIdentifier.rawValue == child.identifier:
                steps.append("fork")
            case .exec(let event) where event.target.processIdentifier.rawValue == child.identifier:
                steps.append("exec")
            case .signal(let event) where event.target.processIdentifier.rawValue == child.identifier:
                try expectEqual(event.signal, .terminate, "the signal")
                try expectEqual(message.process.processIdentifier, .current, "the sender")
                steps.append("signal")
            case .exit(let event) where message.process.processIdentifier.rawValue == child.identifier:
                try expectEqual(event.terminationSignal, .terminate, "the reason of the exit")
                steps.append("exit")
            default:
                break
            }
            if steps.last == "exit" {
                break
            }
        }
        // posix_spawn reports the new process as a fork and a launch.
        try expectEqual(steps, ["fork", "exec", "signal", "exit"], "the order")
    },
    Check(name: "cancelling the reader ends the subscription, another one keeps it") {
        let client = try EndpointSecurityClient()
        let first = try client.notifications(of: .exec)
        let second = try client.notifications(of: .exec)
        try expectEqual(client.withConnection { try $0.subscriptions() }, [.notifyExec], "with two readers")
        for (sequence, remaining) in [(first, [EventType.notifyExec]), (second, [])] {
            let reader = Task {
                for await _ in sequence {}
            }
            reader.cancel()
            await reader.value
            try expectEqual(client.withConnection { try $0.subscriptions() }, remaining, "after cancelling")
        }
    },
    Check(name: "two readers of one kind both get the event") {
        let client = try EndpointSecurityClient()
        let sequences = try [client.notifications(of: .exec), client.notifications(of: .exec)]
        try ChildProcess("/usr/bin/true", "for-both").wait()
        for sequence in sequences {
            _ = try await first(in: sequence, "the launch") { $0.event.arguments.contains("for-both") }
        }
    },
    Check(name: "the sequence keeps its client alive") {
        let launches = try EndpointSecurityClient().notifications(of: .exec)
        try ChildProcess("/usr/bin/true", "client-kept-alive").wait()
        _ = try await first(in: launches, "the launch") { $0.event.arguments.contains("client-kept-alive") }
    },
    Check(name: "a reader that falls behind loses the oldest events and learns how many") {
        let client = try EndpointSecurityClient()
        let launchCount = 60
        let launches = try client.notifications(of: .exec, bufferingNewest: 10)
        for index in 0 ..< launchCount {
            try ChildProcess("/usr/bin/true", "flood", String(index)).wait()
        }
        // Notifications come in batches; wait until the last one is there.
        try await Task.sleep(for: .seconds(1))
        let reader = Task {
            var received: [(number: UInt64, dropped: UInt64, isNewest: Bool)] = []
            for await message in launches {
                let isNewest = message.event.arguments == ["/usr/bin/true", "flood", String(launchCount - 1)]
                received.append((message.message.sequenceNumber ?? 0, message.droppedMessageCount, isNewest))
                if isNewest {
                    break
                }
            }
            return received
        }
        let received = await reader.value
        try expect(received.count <= 10, "\(received.count) events were kept")
        try expect(received.last?.isNewest == true, "the newest event is missing")
        // Every launch was either read or counted, whoever else launched
        // something meanwhile.
        let dropped = received.map(\.dropped).reduce(0, +)
        try expect(dropped + UInt64(received.count) >= launchCount, "only \(dropped) lost events were counted")
    },
]

private func currentDirectory() -> String {
    var buffer = [CChar](repeating: 0, count: Int(PATH_MAX))
    return getcwd(&buffer, buffer.count).map { String(cString: $0) } ?? ""
}

func writeExecutable(_ text: String, to path: String) throws(CheckFailure) {
    let descriptor = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0o755)
    guard descriptor >= 0 else {
        throw CheckFailure("cannot write \(path)")
    }
    defer { close(descriptor) }
    guard text.withCString({ write(descriptor, $0, strlen($0)) }) == text.utf8.count else {
        throw CheckFailure("cannot write \(path)")
    }
}
