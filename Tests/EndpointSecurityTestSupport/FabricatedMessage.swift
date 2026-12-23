internal import Darwin
package import EndpointSecurity
package import EndpointSecurityCore

/// Builds an `es_message_t` in memory, so that code reading messages can be
/// tested without root, the entitlement or an event that is hard to cause.
///
/// Everything the message points to belongs to this object. A `Message` made
/// from it keeps the object alive.
///
/// The arguments, environment and file descriptors of an exec event live in a
/// private part of the message that only the system can fill in, so those need
/// a real event.
@safe
package final class FabricatedMessage: @unchecked Sendable {
    /// The highest message version the current SDK documents.
    package static let newestVersion: UInt32 = 11

    private let messagePointer: UnsafeMutablePointer<es_message_t>
    private var allocations: [UnsafeMutableRawPointer] = unsafe []
    private let onDeallocation: (@Sendable () -> Void)?

    package init(
        _ type: es_event_type_t,
        action: es_action_type_t = ES_ACTION_TYPE_NOTIFY,
        version: UInt32 = FabricatedMessage.newestVersion,
        onDeallocation: (@Sendable () -> Void)? = nil
    ) {
        unsafe messagePointer = Self.allocateZeroed(es_message_t.self, count: 1)
        self.onDeallocation = onDeallocation
        unsafe messagePointer.pointee.version = version
        unsafe messagePointer.pointee.event_type = type
        unsafe messagePointer.pointee.action_type = action
        unsafe messagePointer.pointee.process = process(identifier: 100, executablePath: "/usr/bin/actor")
    }

    deinit {
        for unsafe allocation in unsafe allocations {
            unsafe free(allocation)
        }
        unsafe free(messagePointer)
        onDeallocation?()
    }

    /// The message, which keeps this object alive.
    package var message: Message {
        unsafe Message(fabricated: messagePointer, owner: self)
    }

    /// Changes the C message. Only call this before reading ``message``.
    @discardableResult
    package func configure(_ body: (inout es_message_t) -> Void) -> Self {
        unsafe body(&messagePointer.pointee)
        return self
    }
}

// MARK: - Things a message points to

extension FabricatedMessage {
    /// Memory for `count` zeroed values that lives as long as the message.
    package func allocate<Value>(_ type: Value.Type, count: Int = 1) -> UnsafeMutablePointer<Value> {
        let pointer = unsafe Self.allocateZeroed(type, count: count)
        unsafe allocations.append(UnsafeMutableRawPointer(pointer))
        return unsafe pointer
    }

    package func string(_ text: String) -> es_string_token_t {
        let bytes = Array(text.utf8CString)
        let copy = unsafe allocate(CChar.self, count: bytes.count)
        unsafe copy.update(from: bytes, count: bytes.count)
        return unsafe es_string_token_t(length: bytes.count - 1, data: UnsafePointer(copy))
    }

    package func token(_ bytes: [UInt8]) -> es_token_t {
        let copy = unsafe allocate(UInt8.self, count: max(bytes.count, 1))
        unsafe copy.update(from: bytes, count: bytes.count)
        return unsafe es_token_t(size: bytes.count, data: UnsafePointer(copy))
    }

    package func file(
        path: String,
        isPathTruncated: Bool = false,
        configure: (inout es_file_t) -> Void = { _ in }
    ) -> UnsafeMutablePointer<es_file_t> {
        let file = unsafe allocate(es_file_t.self)
        unsafe file.pointee.path = string(path)
        unsafe file.pointee.path_truncated = isPathTruncated
        unsafe configure(&file.pointee)
        return unsafe file
    }

    package func process(
        identifier: pid_t,
        executablePath: String,
        configure: (inout es_process_t) -> Void = { _ in }
    ) -> UnsafeMutablePointer<es_process_t> {
        let process = unsafe allocate(es_process_t.self)
        unsafe process.pointee.audit_token = Self.auditToken(processIdentifier: identifier)
        unsafe process.pointee.executable = file(path: executablePath)
        unsafe process.pointee.signing_id = string("")
        unsafe process.pointee.team_id = string("")
        unsafe configure(&process.pointee)
        return unsafe process
    }

    /// An audit token whose fields are easy to tell apart.
    package static func auditToken(
        processIdentifier: pid_t,
        processIdentifierVersion: Int32 = 1,
        userIdentifier: uid_t = 501
    ) -> audit_token_t {
        audit_token_t(val: (
            userIdentifier, userIdentifier, 20, userIdentifier, 20,
            UInt32(bitPattern: processIdentifier), 0, UInt32(bitPattern: processIdentifierVersion)
        ))
    }

    private static func allocateZeroed<Value>(_ type: Value.Type, count: Int) -> UnsafeMutablePointer<Value> {
        // calloc aligns to 16 bytes, more than any structure here needs.
        guard let memory = unsafe calloc(count, MemoryLayout<Value>.stride) else {
            fatalError("Out of memory")
        }
        return unsafe memory.bindMemory(to: type, capacity: count)
    }
}
