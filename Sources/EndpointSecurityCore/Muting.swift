package import EndpointSecurity

/// How a muted path is compared, and with which path of an event.
///
/// The corresponding C type is `es_mute_path_type_t`.
public struct PathMatch: Hashable, Sendable {
    package var rawValue: UInt32

    private init(_ rawValue: es_mute_path_type_t) {
        self.rawValue = rawValue.rawValue
    }

    package init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    package var pathType: es_mute_path_type_t {
        es_mute_path_type_t(rawValue: rawValue)
    }

    /// The program that acts has exactly this path.
    ///
    /// The corresponding C constant is `ES_MUTE_PATH_TYPE_LITERAL`.
    public static var program: PathMatch {
        PathMatch(ES_MUTE_PATH_TYPE_LITERAL)
    }

    /// The path of the program that acts begins with this path.
    ///
    /// The corresponding C constant is `ES_MUTE_PATH_TYPE_PREFIX`.
    public static var programPrefix: PathMatch {
        PathMatch(ES_MUTE_PATH_TYPE_PREFIX)
    }

    /// The file that is acted on has exactly this path.
    ///
    /// The corresponding C constant is `ES_MUTE_PATH_TYPE_TARGET_LITERAL`.
    public static var target: PathMatch {
        PathMatch(ES_MUTE_PATH_TYPE_TARGET_LITERAL)
    }

    /// The path of the file that is acted on begins with this path.
    ///
    /// The corresponding C constant is `ES_MUTE_PATH_TYPE_TARGET_PREFIX`.
    public static var targetPrefix: PathMatch {
        PathMatch(ES_MUTE_PATH_TYPE_TARGET_PREFIX)
    }
}

/// One of the three independent kinds of muting.
///
/// The corresponding C type is `es_mute_inversion_type_t`.
public struct MutingDimension: Hashable, Sendable {
    private var storage: UInt32

    private init(_ rawValue: es_mute_inversion_type_t) {
        storage = rawValue.rawValue
    }

    package var inversionType: es_mute_inversion_type_t {
        es_mute_inversion_type_t(rawValue: storage)
    }

    /// Muting of processes by audit token.
    ///
    /// The corresponding C constant is `ES_MUTE_INVERSION_TYPE_PROCESS`.
    public static var process: MutingDimension {
        MutingDimension(ES_MUTE_INVERSION_TYPE_PROCESS)
    }

    /// Muting by the path of the program that acts.
    ///
    /// The corresponding C constant is `ES_MUTE_INVERSION_TYPE_PATH`.
    public static var programPath: MutingDimension {
        MutingDimension(ES_MUTE_INVERSION_TYPE_PATH)
    }

    /// Muting by the path of the file that is acted on.
    ///
    /// The corresponding C constant is `ES_MUTE_INVERSION_TYPE_TARGET_PATH`.
    public static var targetPath: MutingDimension {
        MutingDimension(ES_MUTE_INVERSION_TYPE_TARGET_PATH)
    }
}

/// A path that a connection mutes, and for which types.
///
/// The corresponding C type is `es_muted_path_t`.
public struct MutedPath: Hashable, Sendable {
    /// The muted path or prefix, exactly as it was muted.
    public var path: String

    /// How the path is compared.
    public var match: PathMatch

    /// The types that are muted for the path.
    public var types: [EventType]
}

/// A process that a connection mutes, and for which types.
///
/// The corresponding C type is `es_muted_process_t`.
public struct MutedProcess: Hashable, Sendable {
    /// The audit token of the muted process.
    public var auditToken: AuditToken

    /// The types that are muted for the process.
    public var types: [EventType]
}

// MARK: - Processes

extension EndpointSecurityConnection {
    /// Stops delivering what a process does.
    ///
    /// The process must be running, and is unmuted when it exits. For events that
    /// a service submits on behalf of another process, the process that asked
    /// for it counts as well.
    ///
    /// - Parameter types: The types to mute, or `nil` for all.
    ///
    /// The corresponding C functions are `es_mute_process` and
    /// `es_mute_process_events`.
    public func mute(_ process: AuditToken, for types: [EventType]? = nil) throws(EndpointSecurityError) {
        var token = process.rawValue
        let error = if let rawTypes = types?.map(\.rawValue) {
            unsafe EndpointSecurityError(
                es_mute_process_events(client, &token, rawTypes, rawTypes.count),
                functionName: "es_mute_process_events"
            )
        } else {
            unsafe EndpointSecurityError(es_mute_process(client, &token), functionName: "es_mute_process")
        }
        if let error {
            throw error
        }
    }

    /// Delivers again what a muted process does.
    ///
    /// - Parameter types: The types to unmute, or `nil` for all.
    ///
    /// The corresponding C functions are `es_unmute_process` and
    /// `es_unmute_process_events`.
    public func unmute(_ process: AuditToken, for types: [EventType]? = nil) throws(EndpointSecurityError) {
        var token = process.rawValue
        let error = if let rawTypes = types?.map(\.rawValue) {
            unsafe EndpointSecurityError(
                es_unmute_process_events(client, &token, rawTypes, rawTypes.count),
                functionName: "es_unmute_process_events"
            )
        } else {
            unsafe EndpointSecurityError(es_unmute_process(client, &token), functionName: "es_unmute_process")
        }
        if let error {
            throw error
        }
    }

    /// The processes this connection mutes.
    ///
    /// The corresponding C function is `es_muted_processes_events`.
    public func mutedProcesses() throws(EndpointSecurityError) -> [MutedProcess] {
        var list: UnsafeMutablePointer<es_muted_processes_t>?
        if let error = unsafe EndpointSecurityError(
            es_muted_processes_events(client, &list), functionName: "es_muted_processes_events"
        ) {
            throw error
        }
        guard let list = unsafe list else {
            return []
        }
        defer {
            unsafe es_release_muted_processes(list)
        }
        return unsafe UnsafeBufferPointer(start: list.pointee.processes, count: list.pointee.count).map { process in
            unsafe MutedProcess(
                auditToken: AuditToken(rawValue: process.audit_token),
                types: UnsafeBufferPointer(start: process.events, count: process.event_count)
                    .map(EventType.init(rawValue:))
            )
        }
    }
}

// MARK: - Paths

extension EndpointSecurityConnection {
    /// Stops delivering events that involve a path.
    ///
    /// Paths are compared after symbolic links are resolved, so muting `/tmp`
    /// has no effect while `/private/tmp` does.
    ///
    /// - Parameters:
    ///   - path: The path, which is compared character by character. As a
    ///     prefix `/Users/a` also covers `/Users/ab`; end it with a slash to
    ///     cover one directory. This is text because `FilePath` drops that
    ///     slash.
    ///   - match: What the path is compared with.
    ///   - types: The types to mute, or `nil` for all.
    ///
    /// The corresponding C functions are `es_mute_path` and
    /// `es_mute_path_events`.
    public func mute(
        _ path: String, matching match: PathMatch, for types: [EventType]? = nil
    ) throws(EndpointSecurityError) {
        let rawTypes = types?.map(\.rawValue)
        let result = path.withCString { cString in
            if let rawTypes {
                unsafe es_mute_path_events(client, cString, match.pathType, rawTypes, rawTypes.count)
            } else {
                unsafe es_mute_path(client, cString, match.pathType)
            }
        }
        if let error = EndpointSecurityError(
            result, functionName: types == nil ? "es_mute_path" : "es_mute_path_events"
        ) {
            throw error
        }
    }

    /// Delivers events that involve a muted path again.
    ///
    /// - Parameters:
    ///   - path: The path as it was muted. Unmuting a different one does nothing
    ///     and succeeds, even when it only lacks a slash at the end.
    ///   - match: What the path was compared with.
    ///   - types: The types to unmute, or `nil` for all.
    ///
    /// The corresponding C functions are `es_unmute_path` and
    /// `es_unmute_path_events`.
    public func unmute(
        _ path: String, matching match: PathMatch, for types: [EventType]? = nil
    ) throws(EndpointSecurityError) {
        let rawTypes = types?.map(\.rawValue)
        let result = path.withCString { cString in
            if let rawTypes {
                unsafe es_unmute_path_events(client, cString, match.pathType, rawTypes, rawTypes.count)
            } else {
                unsafe es_unmute_path(client, cString, match.pathType)
            }
        }
        if let error = EndpointSecurityError(
            result, functionName: types == nil ? "es_unmute_path" : "es_unmute_path_events"
        ) {
            throw error
        }
    }

    /// Unmutes all paths of programs, including the ones the system mutes for
    /// every new connection.
    ///
    /// Those defaults keep programs that must not wait, such as the ones the
    /// watchdog supervises, out of authorization. Without them a slow answer
    /// can stop or restart the whole Mac.
    ///
    /// The corresponding C function is `es_unmute_all_paths`.
    public func unmuteAllProgramPaths() throws(EndpointSecurityError) {
        if let error = unsafe EndpointSecurityError(es_unmute_all_paths(client), functionName: "es_unmute_all_paths") {
            throw error
        }
    }

    /// Unmutes all paths of files that are acted on, including the ones the
    /// system mutes for every new connection. Like with
    /// ``unmuteAllProgramPaths()``, do not do this while subscribed to
    /// authorization types.
    ///
    /// The corresponding C function is `es_unmute_all_target_paths`.
    public func unmuteAllTargetPaths() throws(EndpointSecurityError) {
        if let error = unsafe EndpointSecurityError(
            es_unmute_all_target_paths(client), functionName: "es_unmute_all_target_paths"
        ) {
            throw error
        }
    }

    /// The paths this connection mutes, including the ones the system mutes
    /// for every new connection.
    ///
    /// The corresponding C function is `es_muted_paths_events`.
    public func mutedPaths() throws(EndpointSecurityError) -> [MutedPath] {
        let (result, receivedList) = unsafe receivePointer(to: es_muted_paths_t.self) { pointer in
            unsafe es_muted_paths_events(client, pointer)
        }
        if let error = EndpointSecurityError(result, functionName: "es_muted_paths_events") {
            throw error
        }
        guard let list = unsafe receivedList else {
            return []
        }
        defer {
            unsafe es_release_muted_paths(list)
        }
        return unsafe UnsafeBufferPointer(start: list.pointee.paths, count: list.pointee.count).map { mutedPath in
            unsafe MutedPath(
                path: String(mutedPath.path),
                match: PathMatch(rawValue: mutedPath.type.rawValue),
                types: UnsafeBufferPointer(start: mutedPath.events, count: mutedPath.event_count)
                    .map(EventType.init(rawValue:))
            )
        }
    }
}

// MARK: - Inversion

extension EndpointSecurityConnection {
    /// Turns one kind of muting around, so that it selects what to deliver
    /// instead of what to leave out. Calling it again turns it back.
    ///
    /// Before inverting ``MutingDimension/programPath`` or
    /// ``MutingDimension/targetPath``, unmute all paths of that kind.
    /// Otherwise the system's default list becomes the selection. Do both before
    /// subscribing to any authorization type: in between, nothing keeps the
    /// programs of the default list from waiting for an answer. Inverting
    /// ``MutingDimension/process`` selects the processes muted so far.
    ///
    /// The corresponding C function is `es_invert_muting`.
    public func invertMuting(of dimension: MutingDimension) throws(EndpointSecurityError) {
        if let error = unsafe EndpointSecurityError(
            es_invert_muting(client, dimension.inversionType), functionName: "es_invert_muting"
        ) {
            throw error
        }
    }

    /// Whether one kind of muting selects what to deliver.
    ///
    /// The corresponding C function is `es_muting_inverted`.
    public func isMutingInverted(of dimension: MutingDimension) throws(EndpointSecurityError) -> Bool {
        switch unsafe es_muting_inverted(client, dimension.inversionType) {
        case ES_MUTE_INVERTED:
            true
        case ES_MUTE_NOT_INVERTED:
            false
        default:
            throw EndpointSecurityError(code: .operationFailed, functionName: "es_muting_inverted")
        }
    }
}
