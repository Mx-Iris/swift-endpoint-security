internal import Darwin
package import EndpointSecurity
internal import os

/// A connection to Endpoint Security, one to one with the C client.
///
/// Creating a connection needs the
/// `com.apple.developer.endpoint-security.client` entitlement, root, and Full
/// Disk Access. A new connection delivers nothing until it subscribes.
///
/// All methods may be called from any thread. Deleting a C client, on the
/// other hand, requires that nothing else uses it, which is why this type
/// cannot be copied: whoever owns it when its lifetime ends is its only user
/// besides the handler. Ending the lifetime waits for a running handler to
/// return, so never do it inside the handler.
///
/// The corresponding C type is `es_client_t`.
@safe
public struct EndpointSecurityConnection: ~Copyable, @unchecked Sendable {
    package let client: OpaquePointer
    /// `nil` for a connection that is only lent to a handler.
    private let gate: HandlerGate?

    /// Subscribing takes several calls, which must not mix with others.
    private let subscriptionLock: OSAllocatedUnfairLock<Void>

    /// Which processes a connection watches.
    public struct Scope: Hashable, Sendable {
        fileprivate enum Storage: Hashable {
            case system
            case descendants
        }

        fileprivate var storage: Storage

        /// All processes.
        public static var system: Scope {
            Scope(storage: .system)
        }

        #if compiler(>=6.4) // The function first appears in the macOS 27 SDK.
        /// The processes this one has started, and the ones they start, and so
        /// on.
        ///
        /// Such a connection needs the entitlement but neither root nor Full
        /// Disk Access. It also reports what this process itself does, but
        /// never asks about that. Unless this process is root, neither it nor
        /// its descendants can run programs that change the user, such as
        /// `sudo`: the system kills them at the launch.
        ///
        /// The corresponding C function is `es_new_descendants_client`.
        @available(macOS 27.0, *)
        public static var descendants: Scope {
            Scope(storage: .descendants)
        }
        #endif
    }

    /// Connects to Endpoint Security.
    ///
    /// - Parameters:
    ///   - scope: Which processes to watch.
    ///   - handler: Receives every message, one at a time and in order,
    ///     together with the connection, to answer right away. The kernel
    ///     queues only a few thousand messages and drops further ones, so
    ///     return quickly and do the work elsewhere. An authorization request
    ///     may be answered after the handler returned, through the connection
    ///     this initializer creates, but it must be answered before
    ///     ``Message/deadline``.
    ///
    /// The corresponding C functions are `es_new_client` and
    /// `es_new_descendants_client`.
    public init(
        scope: Scope = .system,
        handler: @escaping @Sendable (borrowing EndpointSecurityConnection, Message) -> Void
    ) throws(EndpointSecurityError) {
        let gate = HandlerGate()
        let subscriptionLock = OSAllocatedUnfairLock()
        let block: es_handler_block_t = { client, message in
            gate.enter {
                // Lends the handler the client it was called for. The handler
                // cannot keep a borrowed connection, so this one cannot
                // outlive the call.
                let connection = unsafe EndpointSecurityConnection(
                    borrowing: client, subscriptionLock: subscriptionLock
                )
                unsafe handler(connection, Message(retaining: message))
            }
        }
        var client: OpaquePointer?
        var result = ES_NEW_CLIENT_RESULT_ERR_INVALID_ARGUMENT
        var functionName = "es_new_client"
        switch scope.storage {
        case .system:
            result = unsafe es_new_client(&client, block)
        case .descendants:
            functionName = "es_new_descendants_client"
            #if compiler(>=6.4)
            if #available(macOS 27.0, *) {
                result = unsafe es_new_descendants_client(&client, block)
            }
            #endif
        }
        if let error = EndpointSecurityError(result, functionName: functionName) {
            throw error
        }
        guard let client = unsafe client else {
            throw EndpointSecurityError(code: .operationFailed, functionName: functionName)
        }
        unsafe self.client = client
        self.gate = gate
        self.subscriptionLock = subscriptionLock
    }

    private init(borrowing client: OpaquePointer, subscriptionLock: OSAllocatedUnfairLock<Void>) {
        unsafe self.client = client
        gate = nil
        self.subscriptionLock = subscriptionLock
    }

    deinit {
        _ = deleteClient()
    }

    /// Deletes the client unless that has happened already or the connection
    /// does not own it.
    private func deleteClient() -> es_return_t {
        guard let gate, gate.close() else {
            return ES_RETURN_SUCCESS
        }
        return unsafe es_delete_client(client)
    }

    /// Disconnects, reporting a failure that letting the connection go out of
    /// scope would ignore.
    ///
    /// The corresponding C function is `es_delete_client`.
    public consuming func close() throws(EndpointSecurityError) {
        if let error = EndpointSecurityError(deleteClient(), functionName: "es_delete_client") {
            throw error
        }
    }

    /// Calls `body` with the C client, for functions without a Swift
    /// counterpart. Do not delete the client.
    public func withUnsafeClient<Result: ~Copyable, Failure: Error>(
        _ body: (OpaquePointer) throws(Failure) -> Result
    ) throws(Failure) -> Result {
        try unsafe body(client)
    }
}

/// Keeps a client from being deleted while its handler uses it.
private final class HandlerGate: Sendable {
    private let isClosed = OSAllocatedUnfairLock(initialState: false)

    /// Runs `body` unless the gate is closed. A message that comes too late is
    /// not lost to anybody: deleting the client ends the wait for its answer.
    func enter(_ body: () -> Void) {
        isClosed.withLockUnchecked { isClosed in
            if !isClosed {
                body()
            }
        }
    }

    /// Waits for a running handler and lets no other one start.
    ///
    /// - Returns: Whether this call closed the gate.
    func close() -> Bool {
        isClosed.withLock { isClosed in
            defer { isClosed = true }
            return !isClosed
        }
    }
}

// MARK: - Subscriptions

extension EndpointSecurityConnection {
    /// Adds `types` to the subscriptions.
    ///
    /// Only subscribe to an authorization type when every request will be
    /// answered: the process that caused it waits until then.
    ///
    /// - Throws: ``EndpointSecurityError``, with
    ///   ``EndpointSecurityError/Code/unsupportedEventType`` when the running
    ///   system does not know one of the types. The C function ignores such a
    ///   type and reports success, which would leave a client that is meant to
    ///   stop something waiting for requests that never come.
    ///
    /// The corresponding C function is `es_subscribe`.
    public func subscribe(to types: some Collection<EventType>) throws(EndpointSecurityError) {
        subscriptionLock.lock()
        defer {
            subscriptionLock.unlock()
        }
        let earlierTypes = try Set(subscriptions())
        let rawTypes = types.map(\.rawValue)
        do throws(EndpointSecurityError) {
            if let error = unsafe EndpointSecurityError(
                es_subscribe(client, rawTypes, UInt32(rawTypes.count)), functionName: "es_subscribe"
            ) {
                throw error
            }
            guard try Set(subscriptions()).isSuperset(of: types) else {
                throw EndpointSecurityError(code: .unsupportedEventType, functionName: "es_subscribe")
            }
        } catch {
            // Take back what may have been added. The caller learns why this
            // failed, which says more than a failure to clean up.
            try? removeSubscriptions(Set(types).subtracting(earlierTypes))
            throw error
        }
    }

    /// Removes `types` from the subscriptions. Messages that are already
    /// queued still arrive.
    ///
    /// The corresponding C function is `es_unsubscribe`.
    public func unsubscribe(from types: some Collection<EventType>) throws(EndpointSecurityError) {
        subscriptionLock.lock()
        defer {
            subscriptionLock.unlock()
        }
        try removeSubscriptions(types)
    }

    private func removeSubscriptions(_ types: some Collection<EventType>) throws(EndpointSecurityError) {
        let rawTypes = types.map(\.rawValue)
        if let error = unsafe EndpointSecurityError(
            es_unsubscribe(client, rawTypes, UInt32(rawTypes.count)), functionName: "es_unsubscribe"
        ) {
            throw error
        }
    }

    /// Removes all subscriptions.
    ///
    /// The corresponding C function is `es_unsubscribe_all`.
    public func unsubscribeFromAll() throws(EndpointSecurityError) {
        subscriptionLock.lock()
        defer {
            subscriptionLock.unlock()
        }
        if let error = unsafe EndpointSecurityError(es_unsubscribe_all(client), functionName: "es_unsubscribe_all") {
            throw error
        }
    }

    /// The types this connection is subscribed to.
    ///
    /// The corresponding C function is `es_subscriptions`.
    public func subscriptions() throws(EndpointSecurityError) -> [EventType] {
        var count = 0
        let (result, rawTypes) = unsafe receivePointer(to: es_event_type_t.self) { pointer in
            unsafe es_subscriptions(client, &count, pointer)
        }
        if let error = EndpointSecurityError(result, functionName: "es_subscriptions") {
            throw error
        }
        defer {
            unsafe free(rawTypes)
        }
        return unsafe UnsafeBufferPointer(start: rawTypes, count: count).map(EventType.init(rawValue:))
    }
}

// MARK: - Answers

extension EndpointSecurityConnection {
    /// Answers an authorization request of any type but
    /// ``EventType/authorizeOpen``.
    ///
    /// - Parameter cachesResult: Whether the system may answer the same
    ///   question itself from now on, which only some types support.
    ///
    /// The corresponding C function is `es_respond_auth_result`.
    public func respond(to message: Message, allowing isAllowed: Bool, cachesResult: Bool) throws(EndpointSecurityError) {
        let result = unsafe message.withUnsafePointer { pointer in
            unsafe es_respond_auth_result(
                client, pointer, isAllowed ? ES_AUTH_RESULT_ALLOW : ES_AUTH_RESULT_DENY, cachesResult
            )
        }
        if let error = EndpointSecurityError(result, functionName: "es_respond_auth_result") {
            throw error
        }
    }

    /// Answers an ``EventType/authorizeOpen`` request.
    ///
    /// - Parameters:
    ///   - flags: The open flags to allow; 0 denies and `UInt32.max` allows
    ///     everything. When caching, pass `UInt32.max` rather than the flags of
    ///     the event: later opens with other flags would be denied.
    ///   - cachesResult: Whether the system may answer the same question itself
    ///     from now on.
    ///
    /// The corresponding C function is `es_respond_flags_result`.
    public func respond(to message: Message, allowingFlags flags: UInt32, cachesResult: Bool) throws(EndpointSecurityError) {
        let result = unsafe message.withUnsafePointer { pointer in
            unsafe es_respond_flags_result(client, pointer, flags, cachesResult)
        }
        if let error = EndpointSecurityError(result, functionName: "es_respond_flags_result") {
            throw error
        }
    }

    /// Forgets the cached answers of all clients on the system.
    ///
    /// - Throws: ``EndpointSecurityError/Code/throttled`` when called too
    ///   often.
    ///
    /// The corresponding C function is `es_clear_cache`.
    public func clearCache() throws(EndpointSecurityError) {
        if let error = unsafe EndpointSecurityError(es_clear_cache(client), functionName: "es_clear_cache") {
            throw error
        }
    }
}

// MARK: - Lists

/// Calls a C function that returns memory through a pointer.
///
/// The headers call the returned pointers nonnull, but nothing says what they
/// are when there is nothing to return, so this receives them as optionals.
package func receivePointer<Value>(
    to type: Value.Type,
    from body: (UnsafeMutablePointer<UnsafeMutablePointer<Value>>) -> es_return_t
) -> (result: es_return_t, pointer: UnsafeMutablePointer<Value>?) {
    var received: UnsafeMutablePointer<Value>?
    let result = withUnsafeMutablePointer(to: &received) { optionalPointer in
        unsafe optionalPointer.withMemoryRebound(
            to: UnsafeMutablePointer<Value>.self, capacity: 1
        ) { pointer in
            unsafe body(pointer)
        }
    }
    return unsafe (result, received)
}
