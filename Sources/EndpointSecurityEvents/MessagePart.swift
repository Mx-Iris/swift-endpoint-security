internal import EndpointSecurity

/// A C structure inside a message, together with the message that keeps its
/// memory alive.
///
/// Models hold one of these and read a field when it is asked for, so handling
/// a message costs nothing for the fields nobody looks at.
struct MessagePart<Value>: @unchecked Sendable {
    let message: Message
    private let pointer: UnsafePointer<Value>

    init(_ pointer: UnsafePointer<Value>, in message: Message) {
        self.pointer = pointer
        self.message = message
    }

    /// Reads from the structure. Nothing that `body` returns may point into
    /// the message.
    func read<Result>(_ body: (UnsafePointer<Value>) -> Result) -> Result {
        defer {
            withExtendedLifetime(message) {}
        }
        return body(pointer)
    }

    /// The structure that a pointer in this structure refers to.
    func part<Other>(_ body: (UnsafePointer<Value>) -> UnsafeMutablePointer<Other>) -> MessagePart<Other> {
        MessagePart<Other>(UnsafePointer(body(pointer)), in: message)
    }

    /// The structure that a pointer in this structure refers to, if any.
    func optionalPart<Other>(_ body: (UnsafePointer<Value>) -> UnsafeMutablePointer<Other>?) -> MessagePart<Other>? {
        guard let other = body(pointer) else {
            return nil
        }
        return MessagePart<Other>(UnsafePointer(other), in: message)
    }
}

extension MessagePart {
    func string(_ body: (UnsafePointer<Value>) -> es_string_token_t) -> String {
        read { String(body($0)) }
    }

    /// The text, or `nil` when it is empty, which is how Endpoint Security
    /// writes "none".
    func nonemptyString(_ body: (UnsafePointer<Value>) -> es_string_token_t) -> String? {
        let text = string(body)
        return text.isEmpty ? nil : text
    }

    /// The texts in an array, which may be missing when it is empty.
    func strings(
        count: (UnsafePointer<Value>) -> Int,
        _ body: (UnsafePointer<Value>) -> UnsafeMutablePointer<es_string_token_t>?
    ) -> [String] {
        read { pointer in
            UnsafeBufferPointer(start: body(pointer), count: body(pointer) == nil ? 0 : count(pointer)).map { String($0) }
        }
    }

    func process(_ body: (UnsafePointer<Value>) -> UnsafeMutablePointer<es_process_t>) -> SecurityProcess {
        SecurityProcess(part(body))
    }

    func optionalProcess(_ body: (UnsafePointer<Value>) -> UnsafeMutablePointer<es_process_t>?) -> SecurityProcess? {
        optionalPart(body).map(SecurityProcess.init)
    }

    func file(_ body: (UnsafePointer<Value>) -> UnsafeMutablePointer<es_file_t>) -> SecurityFile {
        SecurityFile(part(body))
    }

    func optionalFile(_ body: (UnsafePointer<Value>) -> UnsafeMutablePointer<es_file_t>?) -> SecurityFile? {
        optionalPart(body).map(SecurityFile.init)
    }
}

extension Message {
    /// The event as `type`, or `nil` when the message is about something else.
    ///
    /// Reading a member of the C union that does not match the event type
    /// would follow pointers that are not there, so every model goes through
    /// this check.
    func event<Event>(as type: Event.Type, if kind: EventIdentity) -> MessagePart<Event>? {
        guard kind.matches(self.type) else {
            return nil
        }
        return withUnsafePointer { pointer in
            // All members of the union begin where the union begins.
            let union = UnsafeRawPointer(pointer) + MemoryLayout<es_message_t>.offset(of: \.event)!
            return MessagePart(union.assumingMemoryBound(to: type), in: self)
        }
    }

    /// Like ``event(as:if:)`` for the events added since macOS 13, whose union
    /// member is a pointer to the structure.
    func indirectEvent<Event>(as type: Event.Type, if kind: EventIdentity) -> MessagePart<Event>? {
        guard let reference = event(as: UnsafeMutablePointer<Event>.self, if: kind) else {
            return nil
        }
        return reference.part { $0.pointee }
    }
}
