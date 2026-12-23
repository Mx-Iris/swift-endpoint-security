import EndpointSecurity
import EndpointSecurityCore
import EndpointSecurityTestSupport
import Testing

@Suite
struct EventTypeTests {
    @Test("every event type in the SDK headers has a static member")
    func coversTheHeaders() throws {
        let headerNames = try SDKHeader.eventTypeNames()
        try #require(headerNames.count > 100)

        // Descriptions come from the table of static members, so a type without
        // one describes itself as unknown.
        let knownCount = (0 ..< ES_EVENT_TYPE_LAST.rawValue)
            .map { EventType(rawValue: es_event_type_t(rawValue: $0)) }
            .count { !$0.description.hasPrefix("unknown") }
        #expect(knownCount == headerNames.count)
    }

    @Test("a type describes itself by the name of its static member", arguments: [
        (EventType.notifySignal, "notifySignal"),
        (.authorizeSignal, "authorizeSignal"),
        (.notifyIOKitOpen, "notifyIOKitOpen"),
        (.notifyLoginWindowSessionLock, "notifyLoginWindowSessionLock"),
    ])
    func description(type: EventType, name: String) {
        #expect(type.description == name)
    }

    @Test("a type from a newer system keeps its number")
    func unknownType() {
        let type = EventType(rawValue: es_event_type_t(rawValue: 60_000))
        #expect(type.description == "unknown(60000)")
        #expect(type != .notifyExec)
    }

    @Test("members stand for the C constant they name")
    func rawValues() {
        #expect(EventType.notifyExec.rawValue == ES_EVENT_TYPE_NOTIFY_EXEC)
        #expect(EventType.authorizeExec.rawValue == ES_EVENT_TYPE_AUTH_EXEC)
        #expect(EventType.notifyCodeSignatureInvalidated.rawValue == ES_EVENT_TYPE_NOTIFY_CS_INVALIDATED)
        #expect(EventType.notifyBackgroundTaskManagementLaunchItemAdd.rawValue == ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD)
    }
}
