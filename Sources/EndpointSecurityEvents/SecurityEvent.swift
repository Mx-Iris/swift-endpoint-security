/// Any event, for subscriptions to several kinds at once.
///
/// macOS adds events, and this library adds cases for them in minor versions.
/// Always write a `default` case.
#if hasAttribute(nonexhaustive)
@nonexhaustive
#endif
public enum SecurityEvent: EndpointSecurityEvent {
    // Processes
    /// A process starts running a program.
    case exec(ExecEvent)
    /// A process creates a child.
    case fork(ForkEvent)
    /// A process ends.
    case exit(ExitEvent)
    /// A process sends a signal to another one.
    case signal(SignalEvent)
    /// A process obtains the port that controls another process.
    case getTask(GetTaskEvent)
    /// A process obtains a port that can read another process.
    case getTaskRead(GetTaskReadEvent)
    /// A process obtains a port that can inspect another process.
    case getTaskInspect(GetTaskInspectEvent)
    /// A process obtains a port that names another process.
    case getTaskName(GetTaskNameEvent)
    /// A process asks for information about another one.
    case processCheck(ProcessCheckEvent)
    /// A process suspends or resumes another one.
    case processSuspendResume(ProcessSuspendResumeEvent)
    /// A process creates a thread in another one.
    case remoteThreadCreate(RemoteThreadCreateEvent)
    /// A process attaches to another one to trace it.
    case trace(TraceEvent)
    /// The code signature of a running process becomes invalid.
    case codeSignatureInvalidated(CodeSignatureInvalidatedEvent)
    /// A process calls `setuid`.
    case setuid(SetuidEvent)
    /// A process calls `setgid`.
    case setgid(SetgidEvent)
    /// A process calls `seteuid`.
    case seteuid(SeteuidEvent)
    /// A process calls `setegid`.
    case setegid(SetegidEvent)
    /// A process calls `setreuid`.
    case setreuid(SetreuidEvent)
    /// A process calls `setregid`.
    case setregid(SetregidEvent)

    /// An event this version of the library has no model for. Its fields are
    /// in ``EventMessage/message``.
    case unknown(EventType)

    public init(_ message: Message) {
        self = Self.readers[message.type]?(message) ?? .unknown(message.type)
    }
}

extension SecurityEvent {
    /// A kind of event in a subscription to several kinds.
    public struct Kind: Hashable, Sendable {
        let identity: EventIdentity

        /// The same kind, without its payload type.
        public init<Event>(_ kind: EventKind<Event>) {
            identity = kind.identity
        }

        /// The type of the messages that report the event after the fact.
        public var notificationType: EventType {
            identity.notificationType
        }

        /// The type of the messages that ask for permission, or `nil` when the
        /// event cannot be authorized.
        public var authorizationType: EventType? {
            identity.authorizationType
        }
    }
}

extension SecurityEvent.Kind {
    /// A process starts running a program.
    public static var exec: SecurityEvent.Kind {
        SecurityEvent.Kind(.exec)
    }

    /// A process creates a child.
    public static var fork: SecurityEvent.Kind {
        SecurityEvent.Kind(.fork)
    }

    /// A process ends.
    public static var exit: SecurityEvent.Kind {
        SecurityEvent.Kind(.exit)
    }

    /// A process sends a signal to another one.
    public static var signal: SecurityEvent.Kind {
        SecurityEvent.Kind(.signal)
    }

    /// A process obtains the port that controls another process.
    public static var getTask: SecurityEvent.Kind {
        SecurityEvent.Kind(.getTask)
    }

    /// A process obtains a port that can read another process.
    public static var getTaskRead: SecurityEvent.Kind {
        SecurityEvent.Kind(.getTaskRead)
    }

    /// A process obtains a port that can inspect another process.
    public static var getTaskInspect: SecurityEvent.Kind {
        SecurityEvent.Kind(.getTaskInspect)
    }

    /// A process obtains a port that names another process.
    public static var getTaskName: SecurityEvent.Kind {
        SecurityEvent.Kind(.getTaskName)
    }

    /// A process asks for information about another one.
    public static var processCheck: SecurityEvent.Kind {
        SecurityEvent.Kind(.processCheck)
    }

    /// A process suspends or resumes another one.
    public static var processSuspendResume: SecurityEvent.Kind {
        SecurityEvent.Kind(.processSuspendResume)
    }

    /// A process creates a thread in another one.
    public static var remoteThreadCreate: SecurityEvent.Kind {
        SecurityEvent.Kind(.remoteThreadCreate)
    }

    /// A process attaches to another one to trace it.
    public static var trace: SecurityEvent.Kind {
        SecurityEvent.Kind(.trace)
    }

    /// The code signature of a running process becomes invalid.
    public static var codeSignatureInvalidated: SecurityEvent.Kind {
        SecurityEvent.Kind(.codeSignatureInvalidated)
    }

    /// A process calls `setuid`.
    public static var setuid: SecurityEvent.Kind {
        SecurityEvent.Kind(.setuid)
    }

    /// A process calls `setgid`.
    public static var setgid: SecurityEvent.Kind {
        SecurityEvent.Kind(.setgid)
    }

    /// A process calls `seteuid`.
    public static var seteuid: SecurityEvent.Kind {
        SecurityEvent.Kind(.seteuid)
    }

    /// A process calls `setegid`.
    public static var setegid: SecurityEvent.Kind {
        SecurityEvent.Kind(.setegid)
    }

    /// A process calls `setreuid`.
    public static var setreuid: SecurityEvent.Kind {
        SecurityEvent.Kind(.setreuid)
    }

    /// A process calls `setregid`.
    public static var setregid: SecurityEvent.Kind {
        SecurityEvent.Kind(.setregid)
    }
}

// MARK: - Reading

extension SecurityEvent {
    private static let readers: [EventType: @Sendable (Message) -> SecurityEvent?] = {
        var readers: [EventType: @Sendable (Message) -> SecurityEvent?] = [:]
        func add<Event>(_ kind: EventIdentity, _ makeEvent: @escaping @Sendable (Event) -> SecurityEvent) where Event: EndpointSecurityEvent {
            for type in [kind.notificationType, kind.authorizationType].compactMap(\.self) {
                readers[type] = { message in Event(message).map(makeEvent) }
            }
        }
        add(ExecEvent.identity, SecurityEvent.exec)
        add(ForkEvent.identity, SecurityEvent.fork)
        add(ExitEvent.identity, SecurityEvent.exit)
        add(SignalEvent.identity, SecurityEvent.signal)
        add(GetTaskEvent.identity, SecurityEvent.getTask)
        add(GetTaskReadEvent.identity, SecurityEvent.getTaskRead)
        add(GetTaskInspectEvent.identity, SecurityEvent.getTaskInspect)
        add(GetTaskNameEvent.identity, SecurityEvent.getTaskName)
        add(ProcessCheckEvent.identity, SecurityEvent.processCheck)
        add(ProcessSuspendResumeEvent.identity, SecurityEvent.processSuspendResume)
        add(RemoteThreadCreateEvent.identity, SecurityEvent.remoteThreadCreate)
        add(TraceEvent.identity, SecurityEvent.trace)
        add(CodeSignatureInvalidatedEvent.identity, SecurityEvent.codeSignatureInvalidated)
        add(SetuidEvent.identity, SecurityEvent.setuid)
        add(SetgidEvent.identity, SecurityEvent.setgid)
        add(SeteuidEvent.identity, SecurityEvent.seteuid)
        add(SetegidEvent.identity, SecurityEvent.setegid)
        add(SetreuidEvent.identity, SecurityEvent.setreuid)
        add(SetregidEvent.identity, SecurityEvent.setregid)
        return readers
    }()

    /// The kinds that have a model, for the test that compares them with the
    /// headers.
    package static var modeledTypes: Set<EventType> {
        Set(readers.keys)
    }
}
