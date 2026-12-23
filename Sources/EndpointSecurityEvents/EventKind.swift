/// An event as Swift sees it: the payload of a message of the right type.
///
/// Conforming types read from the message when a property is used and keep the
/// message alive, so an event can be stored and sent to other tasks.
public protocol EndpointSecurityEvent: Sendable {
    /// Reads `message` as this event, or returns `nil` when the message is
    /// about something else.
    init?(_ message: Message)
}

/// An event that can also be authorized: the operation waits until a handler
/// decides.
public protocol AuthorizableEvent: EndpointSecurityEvent {
    /// What a handler returns: an ``AuthorizationDecision``, or an
    /// ``OpenAuthorizationDecision`` for ``OpenEvent``.
    associatedtype Decision: AuthorizationAnswer = AuthorizationDecision
}

/// A kind of event, which decides the type of its payload.
///
/// Kinds are static members, so a subscription reads
/// `client.notifications(of: .signal)` and yields ``SignalEvent`` values.
public struct EventKind<Event: EndpointSecurityEvent>: Hashable, Sendable {
    let identity: EventIdentity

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

/// The message types that belong to one kind of event.
struct EventIdentity: Hashable, Sendable {
    var notificationType: EventType
    var authorizationType: EventType?

    func matches(_ type: EventType) -> Bool {
        type == notificationType || type == authorizationType
    }
}
