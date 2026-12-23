import EndpointSecurity
import EndpointSecurityEvents
import EndpointSecurityTestSupport
import Testing

@Suite
struct SecurityEventTests {
    @Test("a message becomes the case for its type, asked or told")
    func cases() {
        let notification = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_SIGNAL).message
        let request = FabricatedMessage(ES_EVENT_TYPE_AUTH_SIGNAL, action: ES_ACTION_TYPE_AUTH).message
        for message in [notification, request] {
            guard case .signal = SecurityEvent(message) else {
                Issue.record("\(message) became \(SecurityEvent(message))")
                continue
            }
        }
    }

    @Test("a message of a type without a model keeps its type")
    func unknown() {
        let type = es_event_type_t(rawValue: 60_000)
        guard case .unknown(let unknownType) = SecurityEvent(FabricatedMessage(type).message) else {
            Issue.record("The event was not unknown.")
            return
        }
        #expect(unknownType.rawValue == type)
    }

    @Test("a model refuses a message about something else")
    func mismatch() {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_FORK).message
        #expect(SignalEvent(message) == nil)
        #expect(ExecEvent(message) == nil)
        #expect(CodeSignatureInvalidatedEvent(message) == nil)
    }

    @Test("a kind knows both of its message types")
    func kinds() {
        #expect(EventKind.signal.notificationType == .notifySignal)
        #expect(EventKind.signal.authorizationType == .authorizeSignal)
        #expect(EventKind.fork.authorizationType == nil)
        #expect(SecurityEvent.Kind.signal == SecurityEvent.Kind(EventKind.signal))
    }
}
