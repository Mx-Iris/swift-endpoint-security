internal import os

/// Hands each message to whoever subscribed to its type: a notification to all
/// its receivers, an authorization request to the one authorizer.
///
/// The handler of Endpoint Security calls ``route(_:)`` for every message, so
/// it only looks up a table and runs no code of the library's clients. One rare
/// exception is known: when an authorizer is replaced while it is being called,
/// its last reference may go away here, and with it what it captured.
final class MessageRouter: Sendable {
    typealias Receiver = @Sendable (Message) -> Void

    struct SubscriberIdentifier: Hashable, Sendable {
        fileprivate var value: UInt64
    }

    private struct State {
        var receivers: [EventType: [SubscriberIdentifier: Receiver]] = [:]
        var nextIdentifier: UInt64 = 0
        var authorizers: [EventType: Receiver] = [:]
    }

    private let state = OSAllocatedUnfairLock(initialState: State())

    func route(_ message: Message) {
        if message.isAuthorizationRequest {
            let authorizer = state.withLock { $0.authorizers[message.type] }
            authorizer?(message)
            return
        }
        let receivers = state.withLock { $0.receivers[message.type] }
        for receiver in (receivers ?? [:]).values {
            receiver(message)
        }
    }

    /// Adds a receiver for `types`.
    ///
    /// - Returns: The types that had no receiver before.
    func add(_ receiver: @escaping Receiver, for types: Set<EventType>) -> (SubscriberIdentifier, newTypes: Set<EventType>) {
        state.withLock { state in
            let identifier = SubscriberIdentifier(value: state.nextIdentifier)
            state.nextIdentifier += 1
            var newTypes: Set<EventType> = []
            for type in types {
                if state.receivers[type] == nil {
                    newTypes.insert(type)
                }
                state.receivers[type, default: [:]][identifier] = receiver
            }
            return (identifier, newTypes)
        }
    }

    /// Removes a receiver.
    ///
    /// - Returns: The types that have no receiver any more.
    func remove(_ identifier: SubscriberIdentifier) -> Set<EventType> {
        state.withLock { state in
            var unusedTypes: Set<EventType> = []
            for (type, var receivers) in state.receivers {
                guard receivers.removeValue(forKey: identifier) != nil else {
                    continue
                }
                if receivers.isEmpty {
                    state.receivers[type] = nil
                    unusedTypes.insert(type)
                } else {
                    state.receivers[type] = receivers
                }
            }
            return unusedTypes
        }
    }

    /// Sets who answers the requests of `type`.
    ///
    /// An authorizer is replaced but never removed: requests that were queued
    /// before the subscription ended still need an answer.
    ///
    /// - Returns: The authorizer before. It may own anything, and releasing it
    ///   may run any code, so do that without holding a lock.
    func setAuthorizer(_ authorizer: @escaping Receiver, for type: EventType) -> Receiver? {
        state.withLock { state in
            let earlierAuthorizer = state.authorizers[type]
            state.authorizers[type] = authorizer
            return earlierAuthorizer
        }
    }
}
