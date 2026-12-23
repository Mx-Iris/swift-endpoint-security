@testable import EndpointSecurityEvents
import EndpointSecurityTestSupport
import Testing

@Suite
struct CoverageTests {
    @Test("every event in the SDK headers has a model")
    func models() throws {
        let headerNames = try SDKHeader.eventTypeNames()
        let notifications = headerNames.filter { $0.hasPrefix("NOTIFY_") }
        let authorizations = headerNames.filter { $0.hasPrefix("AUTH_") }
        let models = SecurityEvent.models

        #expect(models.count == notifications.count)
        #expect(Set(models.map(\.identity.notificationType)).count == notifications.count)
        #expect(Set(models.compactMap(\.identity.authorizationType)).count == authorizations.count)
        #expect(models.allSatisfy { !$0.identity.notificationType.description.hasPrefix("unknown") })
        #expect(models.allSatisfy { $0.identity.notificationType.description.hasPrefix("notify") })
        #expect(models.compactMap(\.identity.authorizationType).allSatisfy { $0.description.hasPrefix("authorize") })
    }

    @Test("an event can be authorized exactly when the system asks about it")
    func authorizableEvents() {
        for model in SecurityEvent.models {
            #expect(
                (model.type is any AuthorizableEvent.Type) == (model.identity.authorizationType != nil),
                "\(model.type)"
            )
        }
    }
}
