import EndpointSecurity
import EndpointSecurityCore
import EndpointSecurityTestSupport
import Testing

@Suite
struct EventTypeTests {
    @Test("every event type in the SDK headers that this system has got has a static member with its value and its name")
    func coversTheHeaders() throws {
        let values = try SDKHeader.eventTypeValuesOfThisSystem()
        try #require(values.count > 100)
        let members = eventTypeMembers()
        #expect(Set(members.map(\.constantName)) == Set(values.keys))
        #expect(members.count == values.count)
        for (member, name, constantName) in members {
            #expect(member.rawValue.rawValue == values[constantName], "\(name)")
            #expect(member.description == name)
        }
    }

    @Test("a type from a newer system keeps its number")
    func unknownType() {
        let type = EventType(rawValue: es_event_type_t(rawValue: 60_000))
        #expect(type.description == "unknown(60000)")
        #expect(type != .notifyExec)
    }
}
