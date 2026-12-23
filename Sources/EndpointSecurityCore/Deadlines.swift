#if compiler(>=6.4) // Everything here first appears in the macOS 27 SDK.
internal import EndpointSecurity

/// What the system does when an authorization request is not answered in time.
///
/// The corresponding C type is `es_deadline_miss_mode_t`.
@available(macOS 27.0, *)
public struct DeadlineMissMode: Hashable, Sendable {
    fileprivate var rawValue: UInt32

    /// Kills the client and lets the operation go ahead. The default.
    ///
    /// The corresponding C constant is `ES_DEADLINE_MISS_MODE_KILL`.
    public static var killClient: DeadlineMissMode {
        DeadlineMissMode(rawValue: ES_DEADLINE_MISS_MODE_KILL.rawValue)
    }

    /// Stops the operation. Requests that are dropped because too many wait
    /// are denied as well.
    ///
    /// The corresponding C constant is `ES_DEADLINE_MISS_MODE_FAIL_CLOSED`.
    public static var deny: DeadlineMissMode {
        DeadlineMissMode(rawValue: ES_DEADLINE_MISS_MODE_FAIL_CLOSED.rawValue)
    }

    /// Lets the operation go ahead.
    ///
    /// The corresponding C constant is `ES_DEADLINE_MISS_MODE_FAIL_OPEN`.
    public static var allow: DeadlineMissMode {
        DeadlineMissMode(rawValue: ES_DEADLINE_MISS_MODE_FAIL_OPEN.rawValue)
    }
}

@available(macOS 27.0, *)
extension EndpointSecurityConnection {
    /// What the system does when a request is not answered in time.
    ///
    /// The corresponding C function is `es_get_deadline_miss_mode`.
    public func deadlineMissMode() throws(EndpointSecurityError) -> DeadlineMissMode {
        var mode = ES_DEADLINE_MISS_MODE_KILL
        if let error = unsafe EndpointSecurityError(
            es_get_deadline_miss_mode(client, &mode), functionName: "es_get_deadline_miss_mode"
        ) {
            throw error
        }
        return DeadlineMissMode(rawValue: mode.rawValue)
    }

    /// Changes what the system does when a request is not answered in time.
    ///
    /// The corresponding C function is `es_set_deadline_miss_mode`.
    public func setDeadlineMissMode(_ mode: DeadlineMissMode) throws(EndpointSecurityError) {
        if let error = unsafe EndpointSecurityError(
            es_set_deadline_miss_mode(client, es_deadline_miss_mode_t(rawValue: mode.rawValue)),
            functionName: "es_set_deadline_miss_mode"
        ) {
            throw error
        }
    }

    /// The longest time the system allows for an answer to `type`.
    ///
    /// The corresponding C function is `es_get_deadline_max_milliseconds`.
    public func maximumAnswerTime(for type: EventType) throws(EndpointSecurityError) -> Duration {
        var milliseconds: UInt32 = 0
        if let error = unsafe EndpointSecurityError(
            es_get_deadline_max_milliseconds(client, type.rawValue, &milliseconds),
            functionName: "es_get_deadline_max_milliseconds"
        ) {
            throw error
        }
        return .milliseconds(milliseconds)
    }

    /// Shortens the time the system allows for an answer to `types`. It cannot
    /// be longer than the system's own limit.
    ///
    /// The corresponding C function is `es_set_deadline_max_milliseconds`.
    public func setMaximumAnswerTime(
        _ time: Duration, for types: some Collection<EventType>
    ) throws(EndpointSecurityError) {
        let rawTypes = types.map(\.rawValue)
        if let error = unsafe EndpointSecurityError(
            es_set_deadline_max_milliseconds(client, rawTypes, UInt32(rawTypes.count), time.wholeMilliseconds),
            functionName: "es_set_deadline_max_milliseconds"
        ) {
            throw error
        }
    }

    /// The shortest time the system allows for an answer to `type`. Only for a
    /// connection that watches its descendants.
    ///
    /// The corresponding C function is `es_get_deadline_min_milliseconds`.
    public func minimumAnswerTime(for type: EventType) throws(EndpointSecurityError) -> Duration {
        var milliseconds: UInt32 = 0
        if let error = unsafe EndpointSecurityError(
            es_get_deadline_min_milliseconds(client, type.rawValue, &milliseconds),
            functionName: "es_get_deadline_min_milliseconds"
        ) {
            throw error
        }
        return .milliseconds(milliseconds)
    }

    /// Lengthens the time the system allows for an answer to `types`, also
    /// beyond the system's own limit. Only for a connection that watches its
    /// descendants, and not for the bootstrap types.
    ///
    /// The corresponding C function is `es_set_deadline_min_milliseconds`.
    public func setMinimumAnswerTime(
        _ time: Duration, for types: some Collection<EventType>
    ) throws(EndpointSecurityError) {
        let rawTypes = types.map(\.rawValue)
        if let error = unsafe EndpointSecurityError(
            es_set_deadline_min_milliseconds(client, rawTypes, UInt32(rawTypes.count), time.wholeMilliseconds),
            functionName: "es_set_deadline_min_milliseconds"
        ) {
            throw error
        }
    }

    /// Calls `body` once the handler has received everything that has happened
    /// before this call. Do not call this in the handler.
    ///
    /// The corresponding C function is `es_sync_client`.
    public func synchronize(_ body: @escaping @Sendable () -> Void) throws(EndpointSecurityError) {
        if let error = unsafe EndpointSecurityError(es_sync_client(client, body), functionName: "es_sync_client") {
            throw error
        }
    }
}

extension Duration {
    /// The number of milliseconds, limited to what the C functions take. Rounds
    /// up: a deadline of 0 would pass before anybody can answer.
    fileprivate var wholeMilliseconds: UInt32 {
        let (seconds, attoseconds) = components
        guard seconds < Int64(UInt32.max) / 1000 else {
            return .max
        }
        let attosecondsPerMillisecond: Int64 = 1_000_000_000_000_000
        return UInt32(clamping: seconds * 1000 + (attoseconds + attosecondsPerMillisecond - 1) / attosecondsPerMillisecond)
    }
}
#endif
