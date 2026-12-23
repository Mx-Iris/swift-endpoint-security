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
/// Deciding is a closure that returns the decision, so that no request can be
/// left without an answer:
///
/// ```swift
/// try client.authorize(.exec, fallback: .allow) { request in
///     request.event.arguments.contains("--dangerous") ? .deny : .allow
/// }
/// ```
///
/// Keep a reference to the client for as long as it should decide. Without
/// one it goes away as soon as no request waits for an answer any more.
/// Sequences of notifications keep it alive themselves.
///
/// Creating a client needs the
/// `com.apple.developer.endpoint-security.client` entitlement, root, and Full
/// Disk Access.
///
/// The corresponding C type is `es_client_t`.
public final class EndpointSecurityClient: Sendable {
    /// How a client behaves.
    public struct Configuration: Sendable {
        /// Whether notifications leave out what the client's own process does.
        ///
        /// Without this, a reader that writes down what it reads sees its own
        /// writes and never comes to an end.
        ///
        /// The system never asks a client about what its own process does, with
        /// or without this. It does ask about other processes that work for it,
        /// so a handler that waits for a child or a service can still end up
        /// waiting for itself. Muting also covers what a service submits on
        /// behalf of this process, such as a signal that `launchd` sends for it.
        ///
        /// This mutes the process, so inverting ``MutingDimension/process`` in
        /// ``EndpointSecurityClient/withConnection(_:)`` selects it instead.
        public var mutesCurrentProcess: Bool

        /// How long before the system's deadline the client answers a request
        /// itself when the handler has not decided. It never waits for less
        /// than half of the time that is left when the request arrives.
        ///
        /// Missing the deadline is worse than a premature fallback: the system
        /// kills the client. That is what a margin of almost nothing leads to,
        /// because the answer itself takes time.
        public var answerMargin: Duration

        /// Creates a configuration.
        public init(mutesCurrentProcess: Bool = true, answerMargin: Duration = .seconds(2)) {
            self.mutesCurrentProcess = mutesCurrentProcess
            self.answerMargin = answerMargin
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
    private let scheduler = DeadlineScheduler()
    private let answerMargin: Duration

    // Serializes changes of the subscriptions, so that adding the first
    // receiver of a type cannot overtake removing the last one.
    private let subscriptionLock = OSAllocatedUnfairLock()

    /// The authorization types that are subscribed to, with their fallbacks.
    /// Only used while holding ``subscriptionLock``.
    private nonisolated(unsafe) var fallbacks: [EventType: AuthorizationResponse] = [:]

    /// Disconnects clients. That releases their handlers, and with them whatever
    /// the handlers captured. If that blocks, other clients must still be
    /// disconnected: one that is gone but connected answers no request.
    private static let disposalQueue = DispatchQueue(
        label: "EndpointSecurityClient.disposal", attributes: .concurrent
    )

    /// Cancels tasks, which runs code of the library's clients that may block.
    private static let cancellationQueue = DispatchQueue(
        label: "EndpointSecurityClient.cancellation", attributes: .concurrent
    )

    /// Connects to Endpoint Security. Nothing is delivered before the first
    /// subscription.
    ///
    /// - Parameters:
    ///   - scope: Which processes to watch.
    ///   - configuration: How the client behaves.
    /// - Throws: ``EndpointSecurityError``. Its code tells apart what is
    ///   missing: root, the entitlement, or Full Disk Access.
    ///
    /// The corresponding C functions are `es_new_client` and
    /// `es_new_descendants_client`.
    public init(
        scope: EndpointSecurityConnection.Scope = .system, configuration: Configuration = .default
    ) throws(EndpointSecurityError) {
        let router = MessageRouter()
        let connection = try EndpointSecurityConnection(scope: scope) { _, message in
            router.route(message)
        }
        if configuration.mutesCurrentProcess {
            try connection.mute(.current)
        }
        self.router = router
        answerMargin = configuration.answerMargin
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

#if compiler(>=6.4) // The function first appears in the macOS 27 SDK.
extension EndpointSecurityClient {
    /// Waits until the sequences have received everything that has happened
    /// before this call.
    ///
    /// Afterwards those events are in the buffers of the sequences, not
    /// necessarily read. Useful after doing something oneself, to know that a
    /// missing event will not come any more.
    ///
    /// The corresponding C function is `es_sync_client`.
    @available(macOS 27.0, *)
    public func synchronize() async throws(EndpointSecurityError) {
        let result: Result<Void, EndpointSecurityError> = await withCheckedContinuation { continuation in
            withConnection { connection in
                do throws(EndpointSecurityError) {
                    try connection.synchronize {
                        continuation.resume(returning: .success(()))
                    }
                } catch {
                    continuation.resume(returning: .failure(error))
                }
            }
        }
        try result.get()
    }
}
#endif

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
        try changeSubscriptions { () throws(EndpointSecurityError) in
            // The receiver comes first: a message without one would be lost.
            let (identifier, newTypes) = router.add(receiver, for: types)
            do throws(EndpointSecurityError) {
                try withConnection { connection throws(EndpointSecurityError) in
                    try connection.subscribe(to: newTypes)
                }
            } catch {
                _ = router.remove(identifier)
                throw error
            }
            return identifier
        }
    }

    /// Runs `body` while no other change of the subscriptions can happen.
    ///
    /// Do not let go of closures of the library's clients in `body`. Releasing
    /// one may run any code, also code that changes the subscriptions and would
    /// wait for itself.
    private func changeSubscriptions<Result>(
        _ body: () throws(EndpointSecurityError) -> Result
    ) throws(EndpointSecurityError) -> Result {
        subscriptionLock.lock()
        defer {
            subscriptionLock.unlock()
        }
        return try body()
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

// MARK: - Deciding

extension EndpointSecurityClient {
    /// Decides about every event of one kind from now on.
    ///
    /// The process that caused an event waits for the decision, and so does
    /// everything that waits for that process. Decide fast, and only subscribe
    /// to kinds that are rare or that matter: opening files happens thousands
    /// of times a second.
    ///
    /// The system asks about launches of the same program one after the other.
    /// Holding one back holds back all later ones, so a handler for
    /// ``EventKind/exec`` must not wait for a program that may be the one it
    /// decides about, such as a shell.
    ///
    /// The client keeps `decide` until ``stopAuthorizing(_:)``. When `decide`
    /// refers to the client strongly, the client stays alive until then.
    ///
    /// The kernel queues only a few thousand messages for a client, of all kinds
    /// together. Once the queue is full it drops requests as well, and the
    /// operations go ahead without asking `decide` and without regard to
    /// `fallback`. A gap in ``Message/sequenceNumber`` shows it. Watch busy kinds
    /// with a client of their own, and since macOS 27 use
    /// `setDeadlineMissMode(.deny)` of the connection to stop such operations.
    ///
    /// - Parameters:
    ///   - kind: The kind. Only events that can be authorized compile.
    ///   - fallback: The answer when `decide` takes too long; see
    ///     ``Configuration/answerMargin``. The task that runs `decide` is then
    ///     cancelled and its result ignored.
    ///   - decide: Returns the decision. Runs in a task of its own for each
    ///     request.
    /// - Throws: ``EndpointSecurityError``, with
    ///   ``EndpointSecurityError/Code/alreadyAuthorizing`` when the client
    ///   already decides about this kind.
    ///
    /// The corresponding C functions are `es_subscribe`,
    /// `es_respond_auth_result` and `es_respond_flags_result`.
    public func authorize<Event: AuthorizableEvent>(
        _ kind: EventKind<Event>,
        fallback: Event.Decision,
        decide: @escaping @Sendable (EventMessage<Event>) async -> Event.Decision
    ) throws(EndpointSecurityError) {
        guard let type = kind.authorizationType else {
            // The SDK the library was built with does not know the type yet.
            throw EndpointSecurityError(code: .invalidArgument, functionName: "es_subscribe")
        }
        var unusedAuthorizers: [MessageRouter.Receiver] = []
        defer {
            unusedAuthorizers.removeAll()
        }
        try changeSubscriptions { () throws(EndpointSecurityError) in
            guard fallbacks[type] == nil else {
                throw EndpointSecurityError(code: .alreadyAuthorizing, functionName: "es_subscribe")
            }
            let earlierAuthorizer = router.setAuthorizer({ [weak self] message in
                // Without a client the connection is about to go, which ends
                // the wait for an answer.
                self?.handle(message, fallback: fallback, decide: decide)
            }, for: type)
            unusedAuthorizers += [earlierAuthorizer].compactMap(\.self)
            do throws(EndpointSecurityError) {
                try withConnection { connection throws(EndpointSecurityError) in
                    try connection.subscribe(to: [type])
                }
            } catch {
                // Requests can still arrive: ones that were queued when an
                // earlier authorization stopped, or new ones when the
                // subscription could not be taken back.
                unusedAuthorizers += [
                    router.setAuthorizer(fallbackAuthorizer(answering: fallback.response), for: type),
                ].compactMap(\.self)
                throw error
            }
            fallbacks[type] = fallback.response
        }
    }

    /// Stops deciding about one kind of event and releases the handler.
    ///
    /// Requests the handler has received still get its decision. Ones that are
    /// queued but have not reached it get the fallback. Does nothing when the
    /// client does not decide about the kind.
    ///
    /// The corresponding C function is `es_unsubscribe`.
    public func stopAuthorizing<Event: AuthorizableEvent>(_ kind: EventKind<Event>) throws(EndpointSecurityError) {
        var unusedAuthorizers: [MessageRouter.Receiver] = []
        defer {
            unusedAuthorizers.removeAll()
        }
        try changeSubscriptions { () throws(EndpointSecurityError) in
            guard let type = kind.authorizationType, let fallback = fallbacks[type] else {
                return
            }
            try withConnection { connection throws(EndpointSecurityError) in
                try connection.unsubscribe(from: [type])
            }
            let authorizer = router.setAuthorizer(fallbackAuthorizer(answering: fallback), for: type)
            unusedAuthorizers += [authorizer].compactMap(\.self)
            fallbacks[type] = nil
        }
    }

    /// Answers requests that no handler gets to see, without keeping anything
    /// alive.
    private func fallbackAuthorizer(answering response: AuthorizationResponse) -> MessageRouter.Receiver {
        { [weak self] message in
            self?.respond(to: message, with: response)
        }
    }

    private func handle<Event: AuthorizableEvent>(
        _ message: Message,
        fallback: Event.Decision,
        decide: @escaping @Sendable (EventMessage<Event>) async -> Event.Decision
    ) {
        // Holding the client keeps the connection open until the answer.
        let pending = PendingAuthorization { [self] response in
            respond(to: message, with: response)
        }
        guard let event = Event(message), let deadline = message.deadline else {
            pending.answer(fallback.response)
            return
        }
        // Not the time of the event: a request can arrive much later than that,
        // because the system asks about launches of one program one by one.
        let fallbackTime = PendingAuthorization.fallbackTime(
            receivedAt: .now, deadline: deadline, margin: answerMargin
        )
        let timeout = scheduler.schedule(at: fallbackTime) {
            pending.answerInstead(fallback.response)
        }
        pending.onAnswer { [scheduler] in
            scheduler.cancel(timeout)
        }
        let task = Task(priority: .high) {
            let decision = await decide(EventMessage(message: message, event: event))
            pending.answer(decision.response)
        }
        pending.onAnswerInstead {
            // Cancelling runs the cancellation handlers of `decide`. If one
            // blocks, it must not hold up the fallbacks of other requests.
            Self.cancellationQueue.async {
                task.cancel()
            }
        }
    }

    private func respond(to message: Message, with response: AuthorizationResponse) {
        withConnection { connection in
            // An answer fails when the system has stopped waiting for it, and
            // then there is nobody left to tell, or when Endpoint Security
            // itself fails, and then another attempt would not fare better.
            switch response.content {
            case .decision(let isAllowed):
                try? connection.respond(to: message, allowing: isAllowed, cachesResult: response.cachesResult)
            case .flags(let flags):
                try? connection.respond(to: message, allowingFlags: flags, cachesResult: response.cachesResult)
            }
        }
    }
}
