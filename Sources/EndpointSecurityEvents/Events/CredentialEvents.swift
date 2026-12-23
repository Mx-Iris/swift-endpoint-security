internal import EndpointSecurity

/// A process calls `setuid`.
///
/// The corresponding C type is `es_event_setuid_t`.
public struct SetuidEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_setuid_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_setuid_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The user identifier passed to the call.
    ///
    /// The corresponding C field is `uid`.
    public var userIdentifier: UserIdentifier {
        UserIdentifier(rawValue: event.read { $0.pointee.uid })
    }
}

/// A process calls `setgid`.
///
/// The corresponding C type is `es_event_setgid_t`.
public struct SetgidEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_setgid_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_setgid_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The group identifier passed to the call.
    ///
    /// The corresponding C field is `gid`.
    public var groupIdentifier: GroupIdentifier {
        GroupIdentifier(rawValue: event.read { $0.pointee.gid })
    }
}

/// A process calls `seteuid`.
///
/// The corresponding C type is `es_event_seteuid_t`.
public struct SeteuidEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_seteuid_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_seteuid_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The effective user identifier passed to the call.
    ///
    /// The corresponding C field is `euid`.
    public var effectiveUserIdentifier: UserIdentifier {
        UserIdentifier(rawValue: event.read { $0.pointee.euid })
    }
}

/// A process calls `setegid`.
///
/// The corresponding C type is `es_event_setegid_t`.
public struct SetegidEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_setegid_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_setegid_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The effective group identifier passed to the call.
    ///
    /// The corresponding C field is `egid`.
    public var effectiveGroupIdentifier: GroupIdentifier {
        GroupIdentifier(rawValue: event.read { $0.pointee.egid })
    }
}

/// A process calls `setreuid`.
///
/// The corresponding C type is `es_event_setreuid_t`.
public struct SetreuidEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_setreuid_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_setreuid_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The real user identifier passed to the call; -1 leaves it unchanged.
    ///
    /// The corresponding C field is `ruid`.
    public var realUserIdentifier: UserIdentifier {
        UserIdentifier(rawValue: event.read { $0.pointee.ruid })
    }

    /// The effective user identifier passed to the call; -1 leaves it unchanged.
    ///
    /// The corresponding C field is `euid`.
    public var effectiveUserIdentifier: UserIdentifier {
        UserIdentifier(rawValue: event.read { $0.pointee.euid })
    }
}

/// A process calls `setregid`.
///
/// The corresponding C type is `es_event_setregid_t`.
public struct SetregidEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_setregid_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_setregid_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The real group identifier passed to the call; -1 leaves it unchanged.
    ///
    /// The corresponding C field is `rgid`.
    public var realGroupIdentifier: GroupIdentifier {
        GroupIdentifier(rawValue: event.read { $0.pointee.rgid })
    }

    /// The effective group identifier passed to the call; -1 leaves it unchanged.
    ///
    /// The corresponding C field is `egid`.
    public var effectiveGroupIdentifier: GroupIdentifier {
        GroupIdentifier(rawValue: event.read { $0.pointee.egid })
    }
}
