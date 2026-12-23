import Darwin
import EndpointSecurity
import EndpointSecurityCore
import System

private func arguments(of message: Message) -> [String] {
    message.withUnsafePointer { pointer in
        withUnsafePointer(to: pointer.pointee.event.exec) { launch in
            (0 ..< es_exec_arg_count(launch)).map { String(es_exec_arg(launch, $0)) }
        }
    }
}

private func isLaunch(_ message: Message, withArgument argument: String) -> Bool {
    [.notifyExec, .authorizeExec].contains(message.type) && arguments(of: message).contains(argument)
}

private func isExit(_ message: Message, of child: ChildProcess) -> Bool {
    message.type == .notifyExit && message.withUnsafePointer {
        AuditToken(rawValue: $0.pointee.process.pointee.audit_token).processIdentifier.rawValue
    } == child.identifier
}

private func isOpen(_ message: Message, of path: String) -> Bool {
    [.notifyOpen, .authorizeOpen].contains(message.type)
        && message.withUnsafePointer { String($0.pointee.event.open.file.pointee.path) } == path
}

/// The codes of failed answers, for checks that answer in the wrong way.
private final class ErrorRecorder: Sendable {
    private let lock = LockedValue<[EndpointSecurityError.Code]>([])

    func attempt(_ body: () throws(EndpointSecurityError) -> Void) {
        do {
            try body()
        } catch {
            lock.withValue { $0.append(error.code) }
        }
    }

    var codes: [EndpointSecurityError.Code] {
        lock.withValue { $0 }
    }
}

let connectionChecks: [Check] = [
    Check(name: "connecting without the entitlement fails with notEntitled", requirement: .unentitled) {
        try expectError(.notEntitled) { _ = try EndpointSecurityConnection { _, _ in } }
    },
    Check(name: "connecting as an ordinary user fails with notPrivileged", requirement: .ordinaryUser) {
        try expectError(.notPrivileged) { _ = try EndpointSecurityConnection { _, _ in } }
    },
    Check(name: "a subscription delivers the event, and its message outlives the connection") {
        let recorder = EventRecorder()
        let connection = try EndpointSecurityConnection { _, message in recorder.record(message) }
        try connection.subscribe(to: [.notifyExec])
        try ChildProcess("/usr/bin/true", "subscribed").wait()
        let message = try recorder.waitForMessage("the launch") { isLaunch($0, withArgument: "subscribed") }
        try connection.close()
        try expectEqual(arguments(of: message), ["/usr/bin/true", "subscribed"], "arguments after closing")
    },
    Check(name: "nothing arrives any more once a connection is closed") {
        let recorder = EventRecorder()
        let connection = try EndpointSecurityConnection { _, message in recorder.record(message) }
        try connection.subscribe(to: [.notifyExec])
        try ChildProcess("/usr/bin/true", "before-closing").wait()
        try recorder.waitForMessage("the launch before") { isLaunch($0, withArgument: "before-closing") }
        try connection.close()
        let count = recorder.messages.count

        // Another connection shows that the system has delivered the launch.
        let otherRecorder = EventRecorder()
        let otherConnection = try EndpointSecurityConnection { _, message in otherRecorder.record(message) }
        try otherConnection.subscribe(to: [.notifyExec])
        try ChildProcess("/usr/bin/true", "after-closing").wait()
        try otherRecorder.waitForMessage("the launch after") { isLaunch($0, withArgument: "after-closing") }
        try expectEqual(recorder.messages.count, count, "messages after closing")
    },
    Check(name: "subscriptions reports what is subscribed") {
        let connection = try EndpointSecurityConnection { _, _ in }
        try expectEqual(connection.subscriptions(), [], "a new connection")
        try connection.subscribe(to: [.notifyExec, .notifyFork, .notifyExit])
        try connection.unsubscribe(from: [.notifyFork])
        try expectEqual(Set(connection.subscriptions()), [.notifyExec, .notifyExit], "after unsubscribing one")
        try connection.unsubscribeFromAll()
        try expectEqual(connection.subscriptions(), [], "after unsubscribing all")
    },
    Check(name: "an unsubscribed type is no longer delivered") {
        let recorder = EventRecorder()
        let connection = try EndpointSecurityConnection { _, message in recorder.record(message) }
        try connection.subscribe(to: [.notifyExec, .notifyExit])
        try connection.unsubscribe(from: [.notifyExec])
        let child = try ChildProcess("/usr/bin/true", "unsubscribed")
        child.wait()
        try recorder.waitForMessage("the exit") { isExit($0, of: child) }
        try expect(!recorder.messages.contains { $0.type == .notifyExec }, "a launch arrived")
    },
    Check(name: "subscribing to a type the system does not know fails instead of doing nothing") {
        let connection = try EndpointSecurityConnection { _, _ in }
        try expectError(.unsupportedEventType) {
            try connection.subscribe(to: [EventType(rawValue: es_event_type_t(rawValue: 60_000))])
        }
        // Nothing is left half done.
        try expectError(.unsupportedEventType) {
            try connection.subscribe(to: [.notifyExec, EventType(rawValue: es_event_type_t(rawValue: 60_000))])
        }
        try expectEqual(connection.subscriptions(), [], "after failing")
        try connection.subscribe(to: [.notifyFork])
        try expectError(.unsupportedEventType) {
            try connection.subscribe(to: [.notifyFork, .notifyExec, EventType(rawValue: es_event_type_t(rawValue: 60_000))])
        }
        try expectEqual(connection.subscriptions(), [.notifyFork], "an earlier subscription")
    },
    Check(name: "denying a launch kills the new process, allowing lets it run") {
        let connection = try EndpointSecurityConnection { connection, message in
            try? connection.respond(
                to: message, allowing: !isLaunch(message, withArgument: "denied"), cachesResult: false
            )
        }
        try connection.subscribe(to: [.authorizeExec])
        try expectEqual(ChildProcess("/usr/bin/true", "denied").wait(), .killed(signal: SIGKILL), "the denied launch")
        try expectEqual(ChildProcess("/usr/bin/true", "allowed").wait(), .exited(status: 0), "the allowed launch")
    },
    Check(name: "an open takes flags, and denying the write flag still allows reading") {
        let path = "/private/tmp/endpoint-security-checks-\(getpid())"
        close(open(path, O_CREAT | O_WRONLY, 0o600))
        defer { unlink(path) }
        let errors = ErrorRecorder()
        let connection = try EndpointSecurityConnection { connection, message in
            guard isOpen(message, of: path) else {
                try? connection.respond(to: message, allowingFlags: .max, cachesResult: false)
                return
            }
            errors.attempt { () throws(EndpointSecurityError) in
                try connection.respond(to: message, allowing: true, cachesResult: false)
            }
            errors.attempt { () throws(EndpointSecurityError) in
                try connection.respond(to: message, allowingFlags: UInt32(FREAD), cachesResult: false)
            }
        }
        // The process that answers must not wait for itself, so a child opens
        // the file.
        try connection.mute(.current)
        try connection.subscribe(to: [.authorizeOpen])
        try expectEqual(ChildProcess("/bin/cat", path).wait(), .exited(status: 0), "reading")
        let write = try ChildProcess("/bin/sh", "-c", "echo text >> \(path)").wait()
        try expect(write != .exited(status: 0), "writing was allowed")
        try expectEqual(Set(errors.codes), [.wrongResponseKind], "answering an open with a plain decision")
    },
    Check(name: "a second answer fails with messageNotFound or duplicateResponse") {
        let errors = ErrorRecorder()
        let connection = try EndpointSecurityConnection { connection, message in
            try? connection.respond(to: message, allowing: true, cachesResult: false)
            if isLaunch(message, withArgument: "answered-twice") {
                errors.attempt { () throws(EndpointSecurityError) in
                    try connection.respond(to: message, allowing: true, cachesResult: false)
                }
            }
        }
        try connection.subscribe(to: [.authorizeExec])
        try ChildProcess("/usr/bin/true", "answered-twice").wait()
        try expect(
            errors.codes == [.messageNotFound] || errors.codes == [.duplicateResponse], "got \(errors.codes)"
        )
    },
    Check(name: "a muted process is silent until it is unmuted") {
        let recorder = EventRecorder()
        let connection = try EndpointSecurityConnection { _, message in recorder.record(message) }
        try connection.subscribe(to: [.notifyFork, .notifyExit])
        try connection.mute(.current, for: [.notifyFork])
        try expectEqual(
            connection.mutedProcesses().map(\.auditToken.processIdentifier), [.current], "muted processes"
        )
        let first = try ChildProcess("/usr/bin/true")
        first.wait()
        try recorder.waitForMessage("the exit of the first child") { isExit($0, of: first) }
        try expect(!recorder.messages.contains { $0.type == .notifyFork && isFromThisProcess($0) }, "a fork arrived")

        try connection.unmute(.current, for: [.notifyFork])
        try ChildProcess("/usr/bin/true").wait()
        try recorder.waitForMessage("a fork after unmuting") { $0.type == .notifyFork && isFromThisProcess($0) }
    },
    Check(name: "a muted program is silent until it is unmuted") {
        let recorder = EventRecorder()
        let connection = try EndpointSecurityConnection { _, message in recorder.record(message) }
        try connection.subscribe(to: [.notifyExit])
        try connection.mute("/usr/bin/true", matching: .program)
        let muted = try ChildProcess("/usr/bin/true")
        muted.wait()
        let other = try ChildProcess("/usr/bin/false")
        other.wait()
        try recorder.waitForMessage("the exit of another program") { isExit($0, of: other) }
        try expect(!recorder.messages.contains { isExit($0, of: muted) }, "the exit of the muted program arrived")

        let entry = try connection.mutedPaths().first { $0.path == "/usr/bin/true" }
        try expectEqual(entry?.match, .program, "the match of the muted path")
        try connection.unmute("/usr/bin/true", matching: .program)
        let unmuted = try ChildProcess("/usr/bin/true")
        unmuted.wait()
        try recorder.waitForMessage("the exit after unmuting") { isExit($0, of: unmuted) }
    },
    Check(name: "a new connection mutes the paths the system protects") {
        let connection = try EndpointSecurityConnection { _, _ in }
        try expect(!connection.mutedPaths().isEmpty, "there are no default paths")
        try connection.unmuteAllProgramPaths()
        try connection.unmuteAllTargetPaths()
        try expectEqual(connection.mutedPaths(), [], "after unmuting all")
    },
    Check(name: "a muted prefix is compared character by character, also with a slash at its end") {
        let directory = "/private/tmp/endpoint-security-checks-prefix-\(getpid())"
        let sibling = directory + "-sibling"
        for path in [directory, sibling] {
            mkdir(path, 0o755)
            close(open(path + "/file", O_CREAT | O_WRONLY, 0o600))
        }
        defer {
            for path in [directory, sibling] {
                unlink(path + "/file")
                rmdir(path)
            }
        }
        let recorder = EventRecorder()
        let connection = try EndpointSecurityConnection { _, message in recorder.record(message) }
        try connection.mute("\(directory)/", matching: .targetPrefix)
        try connection.subscribe(to: [.notifyOpen])
        close(open(directory + "/file", O_RDONLY))
        close(open(sibling + "/file", O_RDONLY))
        try recorder.waitForMessage("the file in the other directory") { isOpen($0, of: sibling + "/file") }
        try expect(!recorder.messages.contains { isOpen($0, of: directory + "/file") }, "the muted file arrived")
    },
    Check(name: "each muted path can be unmuted the way it is listed") {
        let connection = try EndpointSecurityConnection { _, _ in }
        try connection.mute("/private/tmp/a-directory/", matching: .targetPrefix)
        try connection.mute("/private/tmp//a-file", matching: .target, for: [.notifyOpen])
        for mutedPath in try connection.mutedPaths() {
            try connection.unmute(mutedPath.path, matching: mutedPath.match)
        }
        try expectEqual(connection.mutedPaths(), [], "what is left")
    },
    Check(name: "inverted target paths deliver only what is selected") {
        let selected = "/private/tmp/endpoint-security-checks-selected-\(getpid())"
        let other = "/private/tmp/endpoint-security-checks-other-\(getpid())"
        for path in [selected, other] {
            close(open(path, O_CREAT | O_WRONLY, 0o600))
        }
        defer {
            unlink(selected)
            unlink(other)
        }
        let recorder = EventRecorder()
        let connection = try EndpointSecurityConnection { _, message in recorder.record(message) }
        try connection.unmuteAllTargetPaths()
        try expectEqual(connection.isMutingInverted(of: .targetPath), false, "before inverting")
        try connection.invertMuting(of: .targetPath)
        try expectEqual(connection.isMutingInverted(of: .targetPath), true, "after inverting")
        try connection.mute(selected, matching: .target)
        try connection.subscribe(to: [.notifyOpen])
        close(open(other, O_RDONLY))
        close(open(selected, O_RDONLY))
        try recorder.waitForMessage("the selected file") { isOpen($0, of: selected) }
        try expect(!recorder.messages.contains { isOpen($0, of: other) }, "another file arrived")
    },
    Check(name: "clearing the cache succeeds") {
        // The header announces throttling, but macOS 26.6 accepts 10,000 calls
        // in a row, so there is no way to cause it here.
        let connection = try EndpointSecurityConnection { _, _ in }
        try connection.clearCache()
    },
]

private func isFromThisProcess(_ message: Message) -> Bool {
    message.withUnsafePointer {
        AuditToken(rawValue: $0.pointee.process.pointee.audit_token).processIdentifier
    } == .current
}
