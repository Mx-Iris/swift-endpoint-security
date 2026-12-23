import Darwin
import EndpointSecurity
import EndpointSecurityEvents
import EndpointSecurityTestSupport
import System
import Testing

// Every field gets a value of its own, so that reading the wrong one shows.
@Suite("FileProviderEvents read each field from the matching C field")
struct FileProviderEventFieldTests {
    @Test
    func fileProviderMaterialize() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_FILE_PROVIDER_MATERIALIZE)
        message.configure {
            $0.event.file_provider_materialize.instigator = message.process(identifier: 11, executablePath: "/instigator/1")
            $0.event.file_provider_materialize.instigator_token = FabricatedMessage.auditToken(processIdentifier: 26)
            $0.event.file_provider_materialize.source = message.file(path: "/source/3")
            $0.event.file_provider_materialize.target = message.file(path: "/target/4")
        }
        let event = try #require(FileProviderMaterializeEvent(message.message))
        #expect(event.instigator?.processIdentifier == 11)
        #expect(event.instigatorAuditToken?.processIdentifier == 26)
        #expect(event.source.path == "/source/3")
        #expect(event.target.path == "/target/4")
    }

    @Test
    func fileProviderMaterializeInOldMessage() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_FILE_PROVIDER_MATERIALIZE, version: 7)
        let event = try #require(FileProviderMaterializeEvent(message.message))
        #expect(event.instigatorAuditToken == nil)
    }

    @Test
    func fileProviderUpdate() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_FILE_PROVIDER_UPDATE)
        message.configure {
            $0.event.file_provider_update.source = message.file(path: "/source/1")
            $0.event.file_provider_update.target_path = message.string("/targetPath/2")
        }
        let event = try #require(FileProviderUpdateEvent(message.message))
        #expect(event.source.path == "/source/1")
        #expect(event.targetPath == "/targetPath/2")
    }
}
