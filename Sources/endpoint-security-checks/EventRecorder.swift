import EndpointSecurityCore
import Foundation

/// Collects the messages of a connection, so that a check can wait for one.
final class EventRecorder: Sendable {
    private let condition = NSCondition()
    private nonisolated(unsafe) var recordedMessages: [Message] = []

    func record(_ message: Message) {
        condition.lock()
        recordedMessages.append(message)
        condition.broadcast()
        condition.unlock()
    }

    var messages: [Message] {
        condition.withLock { recordedMessages }
    }

    /// Waits for a message that satisfies `predicate`.
    ///
    /// Messages arrive in order. To show that something was *not* delivered,
    /// cause something that is delivered afterwards, wait for that, and look
    /// at ``messages``.
    @discardableResult
    func waitForMessage(
        _ description: String, timeout: TimeInterval = 5, where predicate: (Message) -> Bool
    ) throws(CheckFailure) -> Message {
        let limit = Date(timeIntervalSinceNow: timeout)
        condition.lock()
        defer { condition.unlock() }
        while true {
            if let message = recordedMessages.first(where: predicate) {
                return message
            }
            guard condition.wait(until: limit) else {
                throw CheckFailure("did not receive \(description) within \(timeout) seconds")
            }
        }
    }
}
