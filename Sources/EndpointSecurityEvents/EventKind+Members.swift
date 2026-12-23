internal import EndpointSecurity

// MARK: - Processes

extension EventKind where Event == ExecEvent {
    /// A process starts running a program.
    public static var exec: EventKind {
        EventKind(identity: ExecEvent.identity)
    }
}

extension EventKind where Event == ForkEvent {
    /// A process creates a child.
    public static var fork: EventKind {
        EventKind(identity: ForkEvent.identity)
    }
}

extension EventKind where Event == ExitEvent {
    /// A process ends.
    public static var exit: EventKind {
        EventKind(identity: ExitEvent.identity)
    }
}

extension EventKind where Event == SignalEvent {
    /// A process sends a signal to another one.
    public static var signal: EventKind {
        EventKind(identity: SignalEvent.identity)
    }
}

extension EventKind where Event == GetTaskEvent {
    /// A process obtains the port that controls another process.
    public static var getTask: EventKind {
        EventKind(identity: GetTaskEvent.identity)
    }
}

extension EventKind where Event == GetTaskReadEvent {
    /// A process obtains a port that can read another process.
    public static var getTaskRead: EventKind {
        EventKind(identity: GetTaskReadEvent.identity)
    }
}

extension EventKind where Event == GetTaskInspectEvent {
    /// A process obtains a port that can inspect another process.
    public static var getTaskInspect: EventKind {
        EventKind(identity: GetTaskInspectEvent.identity)
    }
}

extension EventKind where Event == GetTaskNameEvent {
    /// A process obtains a port that names another process.
    public static var getTaskName: EventKind {
        EventKind(identity: GetTaskNameEvent.identity)
    }
}

extension EventKind where Event == ProcessCheckEvent {
    /// A process asks for information about another one.
    public static var processCheck: EventKind {
        EventKind(identity: ProcessCheckEvent.identity)
    }
}

extension EventKind where Event == ProcessSuspendResumeEvent {
    /// A process suspends or resumes another one.
    public static var processSuspendResume: EventKind {
        EventKind(identity: ProcessSuspendResumeEvent.identity)
    }
}

extension EventKind where Event == RemoteThreadCreateEvent {
    /// A process creates a thread in another one.
    public static var remoteThreadCreate: EventKind {
        EventKind(identity: RemoteThreadCreateEvent.identity)
    }
}

extension EventKind where Event == TraceEvent {
    /// A process attaches to another one to trace it.
    public static var trace: EventKind {
        EventKind(identity: TraceEvent.identity)
    }
}

extension EventKind where Event == CodeSignatureInvalidatedEvent {
    /// The code signature of a running process becomes invalid.
    public static var codeSignatureInvalidated: EventKind {
        EventKind(identity: CodeSignatureInvalidatedEvent.identity)
    }
}

extension EventKind where Event == SetuidEvent {
    /// A process calls `setuid`.
    public static var setuid: EventKind {
        EventKind(identity: SetuidEvent.identity)
    }
}

extension EventKind where Event == SetgidEvent {
    /// A process calls `setgid`.
    public static var setgid: EventKind {
        EventKind(identity: SetgidEvent.identity)
    }
}

extension EventKind where Event == SeteuidEvent {
    /// A process calls `seteuid`.
    public static var seteuid: EventKind {
        EventKind(identity: SeteuidEvent.identity)
    }
}

extension EventKind where Event == SetegidEvent {
    /// A process calls `setegid`.
    public static var setegid: EventKind {
        EventKind(identity: SetegidEvent.identity)
    }
}

extension EventKind where Event == SetreuidEvent {
    /// A process calls `setreuid`.
    public static var setreuid: EventKind {
        EventKind(identity: SetreuidEvent.identity)
    }
}

extension EventKind where Event == SetregidEvent {
    /// A process calls `setregid`.
    public static var setregid: EventKind {
        EventKind(identity: SetregidEvent.identity)
    }
}

// MARK: - Message types

extension ExecEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_EXEC),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_EXEC)
    )
}

extension ForkEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_FORK),
        authorizationType: nil
    )
}

extension ExitEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_EXIT),
        authorizationType: nil
    )
}

extension SignalEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SIGNAL),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_SIGNAL)
    )
}

extension GetTaskEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_GET_TASK),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_GET_TASK)
    )
}

extension GetTaskReadEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_GET_TASK_READ),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_GET_TASK_READ)
    )
}

extension GetTaskInspectEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_GET_TASK_INSPECT),
        authorizationType: nil
    )
}

extension GetTaskNameEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_GET_TASK_NAME),
        authorizationType: nil
    )
}

extension ProcessCheckEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_PROC_CHECK),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_PROC_CHECK)
    )
}

extension ProcessSuspendResumeEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_PROC_SUSPEND_RESUME),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_PROC_SUSPEND_RESUME)
    )
}

extension RemoteThreadCreateEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE),
        authorizationType: nil
    )
}

extension TraceEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_TRACE),
        authorizationType: nil
    )
}

extension CodeSignatureInvalidatedEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_CS_INVALIDATED),
        authorizationType: nil
    )
}

extension SetuidEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SETUID),
        authorizationType: nil
    )
}

extension SetgidEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SETGID),
        authorizationType: nil
    )
}

extension SeteuidEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SETEUID),
        authorizationType: nil
    )
}

extension SetegidEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SETEGID),
        authorizationType: nil
    )
}

extension SetreuidEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SETREUID),
        authorizationType: nil
    )
}

extension SetregidEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SETREGID),
        authorizationType: nil
    )
}
