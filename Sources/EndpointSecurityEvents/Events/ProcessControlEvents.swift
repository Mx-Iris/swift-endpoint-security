internal import EndpointSecurity

/// A process obtains the port that controls another process, with which it can read and
/// change everything in it. Debuggers do this, and so do system services for
/// ordinary reasons; denying it to those breaks the system.
///
/// The corresponding C type is `es_event_get_task_t`.
public struct GetTaskEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_get_task_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_get_task_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The process the port belongs to.
    ///
    /// The corresponding C field is `target`.
    public var target: SecurityProcess {
        event.process { $0.pointee.target }
    }

    /// How the process obtained the port, available since message version 5.
    ///
    /// The corresponding C field is `type`.
    public var method: TaskPortMethod? {
        guard event.message.version >= 5 else {
            return nil
        }
        return TaskPortMethod(rawValue: event.read { $0.pointee.type.rawValue })
    }
}

/// A process obtains a port that can read the memory and state of another process.
///
/// The corresponding C type is `es_event_get_task_read_t`.
public struct GetTaskReadEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_get_task_read_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_get_task_read_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The process the port belongs to.
    ///
    /// The corresponding C field is `target`.
    public var target: SecurityProcess {
        event.process { $0.pointee.target }
    }

    /// How the process obtained the port, available since message version 5.
    ///
    /// The corresponding C field is `type`.
    public var method: TaskPortMethod? {
        guard event.message.version >= 5 else {
            return nil
        }
        return TaskPortMethod(rawValue: event.read { $0.pointee.type.rawValue })
    }
}

/// A process obtains a port that can inspect another process but not read its memory.
///
/// The corresponding C type is `es_event_get_task_inspect_t`.
public struct GetTaskInspectEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_get_task_inspect_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_get_task_inspect_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The process the port belongs to.
    ///
    /// The corresponding C field is `target`.
    public var target: SecurityProcess {
        event.process { $0.pointee.target }
    }

    /// How the process obtained the port, available since message version 5.
    ///
    /// The corresponding C field is `type`.
    public var method: TaskPortMethod? {
        guard event.message.version >= 5 else {
            return nil
        }
        return TaskPortMethod(rawValue: event.read { $0.pointee.type.rawValue })
    }
}

/// A process obtains a port that names another process and gives basic statistics.
///
/// The corresponding C type is `es_event_get_task_name_t`.
public struct GetTaskNameEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_get_task_name_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_get_task_name_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The process the port belongs to.
    ///
    /// The corresponding C field is `target`.
    public var target: SecurityProcess {
        event.process { $0.pointee.target }
    }

    /// How the process obtained the port, available since message version 5.
    ///
    /// The corresponding C field is `type`.
    public var method: TaskPortMethod? {
        guard event.message.version >= 5 else {
            return nil
        }
        return TaskPortMethod(rawValue: event.read { $0.pointee.type.rawValue })
    }
}

/// How a process obtained a task port.
///
/// The corresponding C type is `es_get_task_type_t`.
public struct TaskPortMethod: RawRepresentable, Hashable, Sendable {
    public var rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    /// By process identifier, as `task_for_pid` does.
    ///
    /// The corresponding C constant is `ES_GET_TASK_TYPE_TASK_FOR_PID`.
    public static var processIdentifier: TaskPortMethod {
        TaskPortMethod(rawValue: ES_GET_TASK_TYPE_TASK_FOR_PID.rawValue)
    }

    /// From a list of all tasks, as `processor_set_tasks` returns.
    ///
    /// The corresponding C constant is `ES_GET_TASK_TYPE_EXPOSE_TASK`.
    public static var taskList: TaskPortMethod {
        TaskPortMethod(rawValue: ES_GET_TASK_TYPE_EXPOSE_TASK.rawValue)
    }

    /// With a token that the target gave away.
    ///
    /// The corresponding C constant is `ES_GET_TASK_TYPE_IDENTITY_TOKEN`.
    public static var identityToken: TaskPortMethod {
        TaskPortMethod(rawValue: ES_GET_TASK_TYPE_IDENTITY_TOKEN.rawValue)
    }
}

/// A process asks for information about another one, or about all of them,
/// through the `proc_info` system call behind `libproc`.
///
/// The corresponding C type is `es_event_proc_check_t`.
public struct ProcessCheckEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_proc_check_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_proc_check_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The process that is asked about, or `nil` when it is not about one.
    ///
    /// The corresponding C field is `target`.
    public var target: SecurityProcess? {
        event.optionalProcess { $0.pointee.target }
    }

    /// The function of `proc_info` that is called.
    ///
    /// The corresponding C field is `type`.
    public var operation: ProcessCheckOperation {
        ProcessCheckOperation(rawValue: event.read { $0.pointee.type.rawValue })
    }

    /// The flavor of the function, one of the `PROC_` constants of
    /// `sys/proc_info.h`.
    ///
    /// The corresponding C field is `flavor`.
    public var flavor: Int32 {
        event.read { $0.pointee.flavor }
    }
}

/// A function of the `proc_info` system call.
///
/// The corresponding C type is `es_proc_check_type_t`.
public struct ProcessCheckOperation: RawRepresentable, Hashable, Sendable {
    public var rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    /// Lists process identifiers.
    ///
    /// The corresponding C constant is `ES_PROC_CHECK_TYPE_LISTPIDS`.
    public static var listProcesses: ProcessCheckOperation {
        ProcessCheckOperation(rawValue: ES_PROC_CHECK_TYPE_LISTPIDS.rawValue)
    }

    /// Reads information about a process.
    ///
    /// The corresponding C constant is `ES_PROC_CHECK_TYPE_PIDINFO`.
    public static var processInformation: ProcessCheckOperation {
        ProcessCheckOperation(rawValue: ES_PROC_CHECK_TYPE_PIDINFO.rawValue)
    }

    /// Reads information about a file descriptor.
    ///
    /// The corresponding C constant is `ES_PROC_CHECK_TYPE_PIDFDINFO`.
    public static var fileDescriptorInformation: ProcessCheckOperation {
        ProcessCheckOperation(rawValue: ES_PROC_CHECK_TYPE_PIDFDINFO.rawValue)
    }

    /// Changes how the system treats a process.
    ///
    /// The corresponding C constant is `ES_PROC_CHECK_TYPE_SETCONTROL`.
    public static var setControl: ProcessCheckOperation {
        ProcessCheckOperation(rawValue: ES_PROC_CHECK_TYPE_SETCONTROL.rawValue)
    }

    /// Reads information about a file port.
    ///
    /// The corresponding C constant is `ES_PROC_CHECK_TYPE_PIDFILEPORTINFO`.
    public static var filePortInformation: ProcessCheckOperation {
        ProcessCheckOperation(rawValue: ES_PROC_CHECK_TYPE_PIDFILEPORTINFO.rawValue)
    }

    /// Changes whether a process may be killed without asking.
    ///
    /// The corresponding C constant is `ES_PROC_CHECK_TYPE_DIRTYCONTROL`.
    public static var dirtyControl: ProcessCheckOperation {
        ProcessCheckOperation(rawValue: ES_PROC_CHECK_TYPE_DIRTYCONTROL.rawValue)
    }

    /// Reads the resource usage of a process.
    ///
    /// The corresponding C constant is `ES_PROC_CHECK_TYPE_PIDRUSAGE`.
    public static var resourceUsage: ProcessCheckOperation {
        ProcessCheckOperation(rawValue: ES_PROC_CHECK_TYPE_PIDRUSAGE.rawValue)
    }
}

/// A process suspends or resumes another one, or shuts down its sockets.
///
/// The corresponding C type is `es_event_proc_suspend_resume_t`.
public struct ProcessSuspendResumeEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_proc_suspend_resume_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_proc_suspend_resume_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The process that is acted on.
    ///
    /// The corresponding C field is `target`.
    public var target: SecurityProcess? {
        event.optionalProcess { $0.pointee.target }
    }

    /// What is done to the process.
    ///
    /// The corresponding C field is `type`.
    public var operation: ProcessSuspendResumeOperation {
        ProcessSuspendResumeOperation(rawValue: event.read { $0.pointee.type.rawValue })
    }
}

/// What a ``ProcessSuspendResumeEvent`` does to a process.
///
/// The corresponding C type is `es_proc_suspend_resume_type_t`.
public struct ProcessSuspendResumeOperation: RawRepresentable, Hashable, Sendable {
    public var rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    /// Suspends the process.
    ///
    /// The corresponding C constant is `ES_PROC_SUSPEND_RESUME_TYPE_SUSPEND`.
    public static var suspend: ProcessSuspendResumeOperation {
        ProcessSuspendResumeOperation(rawValue: ES_PROC_SUSPEND_RESUME_TYPE_SUSPEND.rawValue)
    }

    /// Resumes the process.
    ///
    /// The corresponding C constant is `ES_PROC_SUSPEND_RESUME_TYPE_RESUME`.
    public static var resume: ProcessSuspendResumeOperation {
        ProcessSuspendResumeOperation(rawValue: ES_PROC_SUSPEND_RESUME_TYPE_RESUME.rawValue)
    }

    /// Shuts down the sockets of the process.
    ///
    /// The corresponding C constant is `ES_PROC_SUSPEND_RESUME_TYPE_SHUTDOWN_SOCKETS`.
    public static var shutDownSockets: ProcessSuspendResumeOperation {
        ProcessSuspendResumeOperation(rawValue: ES_PROC_SUSPEND_RESUME_TYPE_SHUTDOWN_SOCKETS.rawValue)
    }
}

/// A process creates a thread in another one.
///
/// The corresponding C type is `es_event_remote_thread_create_t`.
public struct RemoteThreadCreateEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_remote_thread_create_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_remote_thread_create_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The process that gets the thread.
    ///
    /// The corresponding C field is `target`.
    public var target: SecurityProcess {
        event.process { $0.pointee.target }
    }

    /// The registers the thread starts with, or `nil` when it is created
    /// without running yet.
    ///
    /// The corresponding C field is `thread_state`.
    public var threadState: ThreadState? {
        event.read { event in
            guard let state = event.pointee.thread_state else {
                return nil
            }
            return ThreadState(flavor: state.pointee.flavor, bytes: [UInt8](state.pointee.state))
        }
    }
}

/// The registers of a thread, in the form the Mach interfaces use.
///
/// The corresponding C type is `es_thread_state_t`.
public struct ThreadState: Hashable, Sendable {
    /// Which structure ``bytes`` holds, such as `ARM_THREAD_STATE64`.
    public var flavor: Int32

    /// The structure's memory.
    public var bytes: [UInt8]
}

/// A process attaches to another one with `ptrace`. One attempt can be
/// reported more than once.
///
/// The corresponding C type is `es_event_trace_t`.
public struct TraceEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_trace_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_trace_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The process that will be traced.
    ///
    /// The corresponding C field is `target`.
    public var target: SecurityProcess {
        event.process { $0.pointee.target }
    }
}

/// The code signature of a running process becomes invalid, because a page
/// does not match it or because somebody marked it so. The process is
/// ``EventMessage/process``.
///
/// The corresponding C type is `es_event_cs_invalidated_t`.
public struct CodeSignatureInvalidatedEvent: EndpointSecurityEvent {
    public init?(_ message: Message) {
        guard Self.identity.matches(message.type) else {
            return nil
        }
    }
}
