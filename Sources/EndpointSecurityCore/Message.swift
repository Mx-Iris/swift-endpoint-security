public import EndpointSecurity

/// A message from Endpoint Security.
///
/// The C interface only lends a message to the handler it calls. This type
/// retains it, so a message can be stored, sent to another task and read later;
/// the memory is released with the last copy. Fields that a system older than
/// the reader's SDK does not fill in are `nil`.
///
/// The corresponding C type is `es_message_t`.
public struct Message: Sendable {
    private let storage: Storage

    /// Retains `pointer` for as long as the message is in use.
    ///
    /// The corresponding C functions are `es_retain_message` and
    /// `es_release_message`.
    @unsafe
    package init(retaining pointer: UnsafePointer<es_message_t>) {
        unsafe es_retain_message(pointer)
        unsafe storage = Storage(pointer: pointer, owner: nil)
    }

    /// Wraps memory that `owner` keeps alive and Endpoint Security knows
    /// nothing about, so that tests can make messages.
    @unsafe
    package init(fabricated pointer: UnsafePointer<es_message_t>, owner: any AnyObject & Sendable) {
        unsafe storage = Storage(pointer: pointer, owner: owner)
    }

    // The memory is immutable once Endpoint Security has handed it out, and
    // retaining and releasing are safe from any thread.
    @safe
    private final class Storage: @unchecked Sendable {
        let pointer: UnsafePointer<es_message_t>
        let owner: (any AnyObject & Sendable)?

        init(pointer: UnsafePointer<es_message_t>, owner: (any AnyObject & Sendable)?) {
            unsafe self.pointer = pointer
            self.owner = owner
        }

        deinit {
            if owner == nil {
                unsafe es_release_message(pointer)
            }
        }
    }
}

extension Message {
    /// Calls `body` with the C message.
    ///
    /// Check ``version`` before reading a field the header marks as "available
    /// only if message version >= N". The pointer, and everything reachable
    /// from it, must not be used after `body` returns.
    public func withUnsafePointer<Result, Failure: Error>(
        _ body: (UnsafePointer<es_message_t>) throws(Failure) -> Result
    ) throws(Failure) -> Result {
        defer {
            withExtendedLifetime(storage) {}
        }
        return try unsafe body(storage.pointer)
    }

    /// The version of the message's layout, which grows with the system.
    ///
    /// The corresponding C field is `version`.
    public var version: UInt32 {
        unsafe storage.pointer.pointee.version
    }

    /// The type of the event, which decides which member of `event` is valid.
    ///
    /// The corresponding C field is `event_type`.
    public var type: EventType {
        EventType(rawValue: unsafe storage.pointer.pointee.event_type)
    }

    /// Whether the operation waits for an answer.
    ///
    /// The corresponding C field is `action_type`.
    public var isAuthorizationRequest: Bool {
        unsafe storage.pointer.pointee.action_type == ES_ACTION_TYPE_AUTH
    }

    /// When the event happened, as the time since the Unix epoch.
    ///
    /// The corresponding C field is `time`.
    public var timestamp: Duration {
        let time = unsafe storage.pointer.pointee.time
        return .seconds(time.tv_sec) + .nanoseconds(time.tv_nsec)
    }

    /// When the event happened, in Mach absolute time.
    ///
    /// The corresponding C field is `mach_time`.
    public var machTime: MachAbsoluteTime {
        MachAbsoluteTime(rawValue: unsafe storage.pointer.pointee.mach_time)
    }

    /// When the system gives up waiting for an answer, or `nil` when it waits
    /// for none.
    ///
    /// By default the system then kills the client. The time allowed differs
    /// from message to message, even for one type of event.
    ///
    /// The corresponding C field is `deadline`.
    public var deadline: MachAbsoluteTime? {
        guard isAuthorizationRequest else {
            return nil
        }
        return MachAbsoluteTime(rawValue: unsafe storage.pointer.pointee.deadline)
    }

    /// What became of the operation, or `nil` for an authorization request.
    ///
    /// Operations that a client denied are reported as well; see ``isDenied``.
    ///
    /// The corresponding C field is `action.notify`.
    public var result: OperationResult? {
        guard !isAuthorizationRequest else {
            return nil
        }
        let result = unsafe storage.pointer.pointee.action.notify
        return switch result.result_type {
        case ES_RESULT_TYPE_FLAGS:
            .flags(unsafe result.result.flags)
        default:
            unsafe result.result.auth == ES_AUTH_RESULT_DENY ? .denied : .allowed
        }
    }

    /// Whether a client denied the operation, so that it did not happen. Always
    /// `false` for an authorization request.
    ///
    /// Operations that were denied are reported like all others. Check this
    /// before treating a notification as something that happened.
    public var isDenied: Bool {
        switch result {
        case nil, .allowed:
            false
        case .denied:
            true
        case .flags(let allowedFlags):
            // Opening a file fails when it asks for any flag that is not
            // allowed. No other event is answered with flags.
            if type == .notifyOpen {
                unsafe UInt32(bitPattern: storage.pointer.pointee.event.open.fflag) & ~allowedFlags != 0
            } else {
                allowedFlags == 0
            }
        }
    }

    /// The number of the message among those of its type that this client was
    /// meant to receive. A gap means that the system dropped messages.
    ///
    /// The corresponding C field is `seq_num`, available since message
    /// version 2.
    public var sequenceNumber: UInt64? {
        guard version >= 2 else {
            return nil
        }
        return unsafe storage.pointer.pointee.seq_num
    }

    /// The number of the message among all that this client was meant to
    /// receive. A gap means that the system dropped messages.
    ///
    /// The corresponding C field is `global_seq_num`, available since message
    /// version 4.
    public var globalSequenceNumber: UInt64? {
        guard version >= 4 else {
            return nil
        }
        return unsafe storage.pointer.pointee.global_seq_num
    }
}

/// What became of an operation that a notification reports.
///
/// The corresponding C type is `es_result_t`.
public enum OperationResult: Hashable, Sendable {
    /// The operation went ahead, as far as Endpoint Security is concerned.
    case allowed

    /// A client denied the operation, so it did not happen.
    case denied

    /// Clients allowed the operation with these flags at most. Opening files is
    /// reported this way, and fails when it asks for any other flag; see
    /// ``Message/isDenied``.
    case flags(UInt32)
}

extension Message: CustomStringConvertible {
    public var description: String {
        "Message(\(type), version: \(version))"
    }
}
