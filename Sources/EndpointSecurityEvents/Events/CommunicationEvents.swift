public import Darwin
internal import EndpointSecurity

/// A process creates a Unix-domain socket with a path.
///
/// The corresponding C type is `es_event_uipc_bind_t`.
public struct UnixDomainSocketBindEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_uipc_bind_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_uipc_bind_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The directory of the socket.
    ///
    /// The corresponding C field is `dir`.
    public var directory: SecurityFile {
        event.file { $0.pointee.dir }
    }

    /// The name of the socket.
    ///
    /// The corresponding C field is `filename`.
    public var name: String {
        event.string { $0.pointee.filename }
    }

    /// The mode of the socket.
    ///
    /// The corresponding C field is `mode`.
    public var mode: mode_t {
        event.read { $0.pointee.mode }
    }
}

/// A process connects to a Unix-domain socket.
///
/// The corresponding C type is `es_event_uipc_connect_t`.
public struct UnixDomainSocketConnectEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_uipc_connect_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_uipc_connect_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The socket.
    ///
    /// The corresponding C field is `file`.
    public var file: SecurityFile {
        event.file { $0.pointee.file }
    }

    /// The domain, as for `socket`.
    ///
    /// The corresponding C field is `domain`.
    public var domain: Int32 {
        event.read { $0.pointee.domain }
    }

    /// The type, as for `socket`.
    ///
    /// The corresponding C field is `type`.
    public var type: Int32 {
        event.read { $0.pointee.type }
    }

    /// The protocol, as for `socket`.
    ///
    /// The corresponding C field is `protocol`.
    public var `protocol`: Int32 {
        event.read { $0.pointee.protocol }
    }
}

/// A process connects to an XPC service.
///
/// The corresponding C type is `es_event_xpc_connect_t`.
public struct XPCConnectEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_xpc_connect_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_xpc_connect_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The name of the service.
    ///
    /// The corresponding C field is `service_name`.
    public var serviceName: String {
        event.string { $0.pointee.service_name }
    }

    /// The domain the service lives in.
    ///
    /// The corresponding C field is `service_domain_type`.
    public var serviceDomainType: XPCDomainType {
        XPCDomainType(rawValue: event.read { $0.pointee.service_domain_type.rawValue })
    }
}

#if compiler(>=6.4) // The request first appears in the macOS 27 SDK.
/// Connections can be authorized since macOS 27. On an older system,
/// ``EndpointSecurityClient/authorize(_:fallback:decide:)`` throws
/// ``EndpointSecurityError/Code/unsupportedEventType``.
extension XPCConnectEvent: AuthorizableEvent {}
#endif

#if compiler(>=6.4) // The event first appears in the macOS 27 SDK.
/// A process registers a service with `launchd`.
///
/// `launchd` submits the event, so ``EventMessage/process`` is `launchd`, and
/// ``instigator`` is the process that registers.
///
/// The corresponding C type is `es_event_bootstrap_check_in_t`.
public struct BootstrapCheckInEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_bootstrap_check_in_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_bootstrap_check_in_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The process that registers the service, or `nil` when it has already
    /// exited.
    ///
    /// The corresponding C field is `instigator`.
    public var instigator: SecurityProcess? {
        event.optionalProcess { $0.pointee.instigator }
    }

    /// The audit token of the process that registers the service.
    ///
    /// The corresponding C field is `instigator_token`.
    public var instigatorAuditToken: AuditToken {
        AuditToken(rawValue: event.read { $0.pointee.instigator_token })
    }

    /// The name of the service.
    ///
    /// The corresponding C field is `service_name`.
    public var serviceName: String {
        event.string { $0.pointee.service_name }
    }
}
#endif

#if compiler(>=6.4) // The event first appears in the macOS 27 SDK.
/// A process looks up a service of `launchd`.
///
/// `launchd` submits the event, so ``EventMessage/process`` is `launchd`, and
/// ``instigator`` is the process that asks. Only a client that watches its own
/// descendants can authorize it.
///
/// The corresponding C type is `es_event_bootstrap_look_up_t`.
public struct BootstrapLookUpEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_bootstrap_look_up_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_bootstrap_look_up_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The process that asks, or `nil` when it has already exited.
    ///
    /// The corresponding C field is `instigator`.
    public var instigator: SecurityProcess? {
        event.optionalProcess { $0.pointee.instigator }
    }

    /// The audit token of the process that asks.
    ///
    /// The corresponding C field is `instigator_token`.
    public var instigatorAuditToken: AuditToken {
        AuditToken(rawValue: event.read { $0.pointee.instigator_token })
    }

    /// The name of the service.
    ///
    /// The corresponding C field is `service_name`.
    public var serviceName: String {
        event.string { $0.pointee.service_name }
    }

    /// Who would receive the messages.
    ///
    /// The corresponding C fields are `target_type` and `target`.
    public var target: BootstrapTarget {
        event.read { pointer in
            if pointer.pointee.target_type == ES_BOOTSTRAP_TARGET_TYPE_PROCESS {
                .process(
                    event.optionalProcess { $0.pointee.target.process.target },
                    auditToken: AuditToken(rawValue: pointer.pointee.target.process.target_token),
                    jobLabel: String(pointer.pointee.target.process.job_label)
                )
            } else {
                .job(
                    label: String(pointer.pointee.target.job.job_label),
                    teamIdentifier: pointer.pointee.target.job.lwcr.flatMap { String(ifPresent: $0.pointee.team_id) },
                    signingIdentifier: pointer.pointee.target.job.lwcr.flatMap { String(ifPresent: $0.pointee.signing_id) }
                )
            }
        }
    }
}
#endif
