internal import EndpointSecurity
internal import os

/// A message with its payload read as `Event`.
public struct EventMessage<Event: EndpointSecurityEvent>: Sendable {
    /// The message as Endpoint Security delivered it.
    public let message: Message

    /// What happened.
    public let event: Event

    /// The number of messages of this type that were lost directly before
    /// this one.
    ///
    /// Messages get lost when they arrive faster than they are handled: the
    /// kernel drops new ones once a few thousand wait, and a ``Notifications``
    /// sequence drops its oldest ones once its buffer is full. This counts
    /// both. It is always 0 for an authorization request, although those can get
    /// lost too; see ``EndpointSecurityClient/authorize(_:fallback:decide:)``.
    public let droppedMessageCount: UInt64

    init(message: Message, event: Event, droppedMessageCount: UInt64 = 0) {
        self.message = message
        self.event = event
        self.droppedMessageCount = droppedMessageCount
    }

    /// The process that acts.
    ///
    /// The corresponding C field is `process`.
    public var process: SecurityProcess {
        message.process
    }

    /// Whether a client denied the operation, so that it did not happen. Such
    /// operations are reported like all others. Always `false` for an
    /// authorization request.
    public var isDenied: Bool {
        message.isDenied
    }

    /// When the event happened, as the time since the Unix epoch.
    public var timestamp: Duration {
        message.timestamp
    }
}

extension Message {
    /// The process that acts.
    ///
    /// The corresponding C field is `process`.
    public var process: SecurityProcess {
        withUnsafePointer { pointer in
            SecurityProcess(MessagePart(pointer, in: self).part { $0.pointee.process })
        }
    }

    /// The identifier of the thread that acts, or `nil` when no single thread
    /// does. Available since message version 4.
    ///
    /// The corresponding C field is `thread`.
    public var threadIdentifier: UInt64? {
        guard version >= 4 else {
            return nil
        }
        return withUnsafePointer { $0.pointee.thread?.pointee.thread_id }
    }
}

/// The events of a subscription, in the order in which they happened.
///
/// Subscribing starts when the sequence is created, not when iteration
/// begins, and ends when the iterating task is cancelled or when the sequence
/// and its iterators are gone. The sequence keeps its client alive.
///
/// Endpoint Security delivers notifications in batches, so an event can arrive
/// about a quarter of a second after it happened; use
/// ``EventMessage/timestamp`` for the time of the event.
///
/// Iterate a sequence once. Two iterations share the events between them; for
/// two independent readers, subscribe twice.
public struct Notifications<Event: EndpointSecurityEvent>: AsyncSequence, Sendable {
    public typealias Element = EventMessage<Event>

    let client: EndpointSecurityClient
    let messages: AsyncStream<Message>
    let firstNumbers: FirstSequenceNumbers

    public struct AsyncIterator: AsyncIteratorProtocol {
        private let client: EndpointSecurityClient
        private var messages: AsyncStream<Message>.AsyncIterator
        private var gaps: SequenceGapCounter

        init(_ sequence: Notifications) {
            client = sequence.client
            messages = sequence.messages.makeAsyncIterator()
            gaps = SequenceGapCounter(firstNumbers: sequence.firstNumbers)
        }

        public mutating func next() async -> EventMessage<Event>? {
            while let message = await nextMessage() {
                let droppedMessageCount = gaps.droppedCount(before: message)
                if let event = Event(message) {
                    return EventMessage(message: message, event: event, droppedMessageCount: droppedMessageCount)
                }
            }
            return nil
        }

        private mutating func nextMessage() async -> Message? {
            // The stream's iterator leaves the caller's isolation while it
            // waits. Nothing else can touch it meanwhile, because `mutating`
            // has exclusive access. `next(isolation:)` would say so without
            // this, but needs macOS 15.
            nonisolated(unsafe) var iterator = messages
            defer {
                messages = iterator
            }
            return await iterator.next()
        }
    }

    public func makeAsyncIterator() -> AsyncIterator {
        AsyncIterator(self)
    }
}

@available(*, unavailable)
extension Notifications.AsyncIterator: Sendable {}

/// Finds lost messages from gaps in their numbers.
///
/// The numbers count per type. The ones that count across types would also
/// report messages that belong to other subscriptions of the client.
struct SequenceGapCounter {
    private var lastNumbers: [EventType: UInt64] = [:]
    private let firstNumbers: FirstSequenceNumbers

    init(firstNumbers: FirstSequenceNumbers) {
        self.firstNumbers = firstNumbers
    }

    mutating func droppedCount(before message: Message) -> UInt64 {
        guard let number = message.sequenceNumber else {
            return 0
        }
        defer {
            lastNumbers[message.type] = number
        }
        if let lastNumber = lastNumbers[message.type] {
            return number > lastNumber ? number - lastNumber - 1 : 0
        }
        // The first message to be read is not the first that arrived when the
        // buffer has already dropped some.
        guard let firstNumber = firstNumbers[message.type], number > firstNumber else {
            return 0
        }
        return number - firstNumber
    }
}

/// The number of the first message of each type that a subscription received,
/// whether or not anybody read it.
final class FirstSequenceNumbers: Sendable {
    private let numbers = OSAllocatedUnfairLock(initialState: [EventType: UInt64]())

    func record(_ message: Message) {
        guard let number = message.sequenceNumber else {
            return
        }
        numbers.withLock { numbers in
            if numbers[message.type] == nil {
                numbers[message.type] = number
            }
        }
    }

    subscript(type: EventType) -> UInt64? {
        numbers.withLock { $0[type] }
    }
}
