public import Darwin
internal import EndpointSecurity
public import System
public import XPC

/// A process starts running a program, through `execve` or `posix_spawn`.
///
/// ``EventMessage/process`` is the process before the change, still running
/// the old program; ``target`` is the same process with the new one. Their
/// audit tokens differ.
///
/// The corresponding C type is `es_event_exec_t`.
public struct ExecEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_exec_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_exec_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    private var version: UInt32 {
        event.message.version
    }

    /// The process with its new program, before any of its code has run.
    ///
    /// The corresponding C field is `target`.
    public var target: SecurityProcess {
        event.process { $0.pointee.target }
    }

    /// The arguments, beginning with the name the program was given.
    ///
    /// The corresponding C functions are `es_exec_arg_count` and
    /// `es_exec_arg`.
    public var arguments: [String] {
        event.read { event in
            (0 ..< es_exec_arg_count(event)).map { String(es_exec_arg(event, $0)) }
        }
    }

    /// The environment as it was passed, one `NAME=value` per element.
    ///
    /// The corresponding C functions are `es_exec_env_count` and
    /// `es_exec_env`.
    public var environment: [String] {
        event.read { event in
            (0 ..< es_exec_env_count(event)).map { String(es_exec_env(event, $0)) }
        }
    }

    /// The value of the first environment variable called `name`.
    public func environmentValue(named name: String) -> String? {
        // Compares bytes, because a value may begin with a character that
        // combines with the equals sign.
        let prefix = Array((name + "=").utf8)
        return event.read { event in
            for index in 0 ..< es_exec_env_count(event) {
                let variable = String(es_exec_env(event, index)).utf8
                if variable.starts(with: prefix) {
                    return String(Substring(variable.dropFirst(prefix.count)))
                }
            }
            return nil
        }
    }

    /// The open file descriptors the program inherits. The system may report
    /// only some of them; compare with ``lastFileDescriptor``.
    ///
    /// The corresponding C functions are `es_exec_fd_count` and `es_exec_fd`.
    public var fileDescriptors: [InheritedFileDescriptor] {
        event.read { event in
            (0 ..< es_exec_fd_count(event)).map { index in
                InheritedFileDescriptor(es_exec_fd(event, index).pointee)
            }
        }
    }

    /// The highest open file descriptor, available since message version 4.
    ///
    /// The corresponding C field is `last_fd`.
    public var lastFileDescriptor: Int32? {
        guard version >= 4 else {
            return nil
        }
        return event.read { $0.pointee.last_fd }
    }

    /// The script, when one was run directly (`./script.sh`) and not passed to
    /// its interpreter (`sh script.sh`). Available since message version 2.
    ///
    /// The corresponding C field is `script`.
    public var script: SecurityFile? {
        guard version >= 2 else {
            return nil
        }
        return event.optionalFile { $0.pointee.script }
    }

    /// The working directory, available since message version 3.
    ///
    /// The corresponding C field is `cwd`.
    public var workingDirectory: SecurityFile? {
        guard version >= 3 else {
            return nil
        }
        return event.file { $0.pointee.cwd }
    }

    /// The path that was asked for, before symbolic links were resolved, or
    /// the interpreter of a ``script``. Available since message version 7.
    ///
    /// The corresponding C field is `dyld_exec_path`.
    public var requestedPath: FilePath? {
        guard version >= 7 else {
            return nil
        }
        return FilePath(event.string { $0.pointee.dyld_exec_path })
    }

    /// The processor type of the program, which differs from the Mac's own
    /// when Rosetta translates it. Available since message version 6.
    ///
    /// The corresponding C field is `image_cputype`.
    public var processorType: cpu_type_t? {
        guard version >= 6 else {
            return nil
        }
        return event.read { $0.pointee.image_cputype }
    }

    /// The processor subtype of the program, available since message version 6.
    ///
    /// The corresponding C field is `image_cpusubtype`.
    public var processorSubtype: cpu_subtype_t? {
        guard version >= 6 else {
            return nil
        }
        return event.read { $0.pointee.image_cpusubtype }
    }

    #if compiler(>=6.4) // The function first appears in the macOS 27 SDK.
    /// The entitlements of the program as an XPC dictionary, or `nil` when it
    /// has none.
    ///
    /// The corresponding C function is `es_exec_entitlements`.
    @available(macOS 27.0, *)
    public var entitlements: xpc_object_t? {
        event.read { es_exec_entitlements($0) }
    }
    #endif
}

/// A file descriptor a program inherits.
///
/// The corresponding C type is `es_fd_t`.
public struct InheritedFileDescriptor: Hashable, Sendable {
    /// The file descriptor.
    public var fileDescriptor: Int32

    /// What the descriptor refers to, one of the `PROX_FDTYPE_` constants.
    public var type: Int32

    /// For a pipe, a number that both of its ends share.
    public var pipeIdentifier: UInt64?

    init(_ descriptor: es_fd_t) {
        fileDescriptor = descriptor.fd
        type = Int32(bitPattern: descriptor.fdtype)
        // The union member is only meaningful for pipes.
        pipeIdentifier = type == PROX_FDTYPE_PIPE ? descriptor.pipe.pipe_id : nil
    }
}

/// A process creates a child with `fork`, `vfork` or `posix_spawn`.
///
/// The corresponding C type is `es_event_fork_t`.
public struct ForkEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_fork_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_fork_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The new process, which still runs the program of its parent.
    ///
    /// The corresponding C field is `child`.
    public var child: SecurityProcess {
        event.process { $0.pointee.child }
    }
}

/// A process ends.
///
/// The corresponding C type is `es_event_exit_t`.
public struct ExitEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_exit_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_exit_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The status in the form `wait(2)` reports it.
    ///
    /// The corresponding C field is `stat`.
    public var rawStatus: Int32 {
        event.read { $0.pointee.stat }
    }

    /// The value the process passed to `exit`, or `nil` when a signal ended
    /// it.
    public var exitStatus: Int32? {
        rawStatus & 0x7F == 0 ? (rawStatus >> 8) & 0xFF : nil
    }

    /// The signal that ended the process, or `nil` when it exited by itself.
    public var terminationSignal: Signal? {
        let signal = rawStatus & 0x7F
        return signal == 0 ? nil : Signal(rawValue: signal)
    }
}

/// A process sends a signal to another one. Signals to oneself are not
/// reported.
///
/// The corresponding C type is `es_event_signal_t`.
public struct SignalEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_signal_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_signal_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The signal. Signal 0 delivers nothing and only asks whether the target
    /// exists.
    ///
    /// The corresponding C field is `sig`.
    public var signal: Signal {
        Signal(rawValue: event.read { $0.pointee.sig })
    }

    /// The process that receives the signal.
    ///
    /// The corresponding C field is `target`.
    public var target: SecurityProcess {
        event.process { $0.pointee.target }
    }

    /// The process that asked `launchd` to send the signal, or `nil` when the
    /// sender acts for itself. Available since message version 9.
    ///
    /// The corresponding C field is `instigator`.
    public var instigator: SecurityProcess? {
        guard event.message.version >= 9 else {
            return nil
        }
        return event.optionalProcess { $0.pointee.instigator }
    }
}
