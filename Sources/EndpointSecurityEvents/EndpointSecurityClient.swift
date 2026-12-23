internal import Dispatch
internal import os

/// Watches what happens on the Mac, and decides about it.
///
/// Watching is an asynchronous sequence whose elements have the type of the
/// event:
///
/// ```swift
/// let client = try EndpointSecurityClient()
/// for await message in try client.notifications(of: .exec) {
///     print(message.event.target.executable.path, message.event.arguments)
/// }
/// ```
///
/// Creating a client needs the
/// `com.apple.developer.endpoint-security.client` entitlement, root, and Full
/// Disk Access.
///
/// The corresponding C type is `es_client_t`.
public final class EndpointSecurityClient: Sendable {
    /// How a client behaves.
    public struct Configuration: Sendable {
        /// Whether the client leaves out what its own process does.
        ///
        /// Turning this off makes a deadlock easy: a handler that opens a file
        /// while it authorizes opens waits for itself.
        public var mutesCurrentProcess: Bool

        /// Creates a configuration.
        public init(mutesCurrentProcess: Bool = true) {
            self.mutesCurrentProcess = mutesCurrentProcess
        }

        /// The configuration for most programs.
        public static var `default`: Configuration {
            Configuration()
        }
    }

    // The connection lives in an object of its own so that `deinit` can hand
    // over the last reference; see there.
    private final class ConnectionBox: Sendable {
        let connection: EndpointSecurityConnection

        init(_ connection: consuming EndpointSecurityConnection) {
            self.connection = connection
        }
    }

    private let box: Unmanaged<ConnectionBox>
    private let router: MessageRouter

    // Serializes changes of the subscriptions, so that adding the first
    // receiver of a type cannot overtake removing the last one.
    private let subscriptionLock = OSAllocatedUnfairLock()

    private static let disposalQueue = DispatchQueue(label: "EndpointSecurityClient.disposal")

    /// Connects to Endpoint Security. Nothing is delivered before the first
    /// subscription.
    ///
    /// - Throws: ``EndpointSecurityError``. Its code tells apart what is
    ///   missing: root, the entitlement, or Full Disk Access.
    ///
    /// The corresponding C function is `es_new_client`.
    public init(configuration: Configuration = .default) throws(EndpointSecurityError) {
        let router = MessageRouter()
        let connection = try EndpointSecurityConnection { _, message in
            router.route(message)
        }
        if configuration.mutesCurrentProcess {
            try connection.mute(.current)
        }
        self.router = router
        box = Unmanaged.passRetained(ConnectionBox(connection))
    }

    deinit {
        // Disconnecting waits for the handler to return. The last reference to
        // a client can go away inside the handler, where that would wait
        // forever, so another thread does it.
        let box = box
        Self.disposalQueue.async {
            box.release()
        }
    }

    /// Calls `body` with the connection, for muting and other functions of the
    /// lower layer.
    ///
    /// Subscribing here is pointless: the client only passes on messages of
    /// the types it subscribed to itself, and nobody would answer an
    /// authorization request.
    public func withConnection<Result: ~Copyable, Failure: Error>(
        _ body: (borrowing EndpointSecurityConnection) throws(Failure) -> Result
    ) throws(Failure) -> Result {
        defer {
            withExtendedLifetime(self) {}
        }
        return try body(box.takeUnretainedValue().connection)
    }
}

// MARK: - Watching

extension EndpointSecurityClient {
    /// The number of messages a sequence keeps for a reader that is behind.
    /// It exceeds the kernel's own queue several times.
    public static let defaultBufferLimit = 16_384

    /// Subscribes to one kind of event.
    ///
    /// - Parameters:
    ///   - kind: The kind, which decides the type of ``EventMessage/event``.
    ///   - limit: How many messages to keep while nobody reads them. Beyond
    ///     that the oldest are dropped and counted in
    ///     ``EventMessage/droppedMessageCount``.
    ///
    /// The corresponding C function is `es_subscribe`.
    public func notifications<Event>(
        of kind: EventKind<Event>, bufferingNewest limit: Int = defaultBufferLimit
    ) throws(EndpointSecurityError) -> Notifications<Event> {
        try makeNotifications(of: [kind.notificationType], limit: limit)
    }

    /// Subscribes to several kinds of events and keeps their order.
    ///
    /// - Parameters:
    ///   - kinds: The kinds, which become cases of ``SecurityEvent``.
    ///   - limit: How many messages to keep while nobody reads them. Beyond
    ///     that the oldest are dropped and counted in
    ///     ``EventMessage/droppedMessageCount``.
    ///
    /// The corresponding C function is `es_subscribe`.
    public func notifications(
        of kinds: Set<SecurityEvent.Kind>, bufferingNewest limit: Int = defaultBufferLimit
    ) throws(EndpointSecurityError) -> Notifications<SecurityEvent> {
        try makeNotifications(of: Set(kinds.map(\.notificationType)), limit: limit)
    }

    private func makeNotifications<Event>(
        of types: Set<EventType>, limit: Int
    ) throws(EndpointSecurityError) -> Notifications<Event> {
        let (messages, continuation) = AsyncStream.makeStream(
            of: Message.self, bufferingPolicy: .bufferingNewest(limit)
        )
        let firstNumbers = FirstSequenceNumbers()
        let identifier = try addReceiver({ message in
            firstNumbers.record(message)
            continuation.yield(message)
        }, for: types)
        continuation.onTermination = { [weak self] _ in
            self?.removeReceiver(identifier)
        }
        return Notifications(client: self, messages: messages, firstNumbers: firstNumbers)
    }

    func addReceiver(
        _ receiver: @escaping MessageRouter.Receiver, for types: Set<EventType>
    ) throws(EndpointSecurityError) -> MessageRouter.SubscriberIdentifier {
        subscriptionLock.lock()
        defer {
            subscriptionLock.unlock()
        }
        // The receiver comes first: a message without one would be lost, and
        // an authorization request without one would not be answered.
        let (identifier, newTypes) = router.add(receiver, for: types)
        do {
            try withConnection { connection throws(EndpointSecurityError) in
                try connection.subscribe(to: newTypes)
            }
        } catch {
            _ = router.remove(identifier)
            throw error
        }
        return identifier
    }

    func removeReceiver(_ identifier: MessageRouter.SubscriberIdentifier) {
        subscriptionLock.lock()
        defer {
            subscriptionLock.unlock()
        }
        let unusedTypes = router.remove(identifier)
        guard !unusedTypes.isEmpty else {
            return
        }
        withConnection { connection in
            // The only failure is one that Endpoint Security does not explain,
            // and messages without a receiver are ignored anyway.
            try? connection.unsubscribe(from: unusedTypes)
        }
    }
}
