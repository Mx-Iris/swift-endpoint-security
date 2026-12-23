import Darwin
import EndpointSecurity
import EndpointSecurityEvents
import EndpointSecurityTestSupport
import System
import Testing

// Every field gets a value of its own, so that reading the wrong one shows.
@Suite("KernelEvents read each field from the matching C field")
struct KernelEventFieldTests {
    @Test
    func kernelExtensionLoad() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_KEXTLOAD)
        message.configure {
            $0.event.kextload.identifier = message.string("/identifier/1")
        }
        let event = try #require(KernelExtensionLoadEvent(message.message))
        #expect(event.identifier == "/identifier/1")
    }

    @Test
    func kernelExtensionUnload() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_KEXTUNLOAD)
        message.configure {
            $0.event.kextunload.identifier = message.string("/identifier/1")
        }
        let event = try #require(KernelExtensionUnloadEvent(message.message))
        #expect(event.identifier == "/identifier/1")
    }

    @Test
    func ioKitOpen() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_IOKIT_OPEN)
        message.configure {
            $0.event.iokit_open.user_client_type = 7
            $0.event.iokit_open.user_client_class = message.string("/userClientClass/2")
            $0.event.iokit_open.parent_registry_id = 21
            $0.event.iokit_open.parent_path = message.string("/parentPath/4")
        }
        let event = try #require(IOKitOpenEvent(message.message))
        #expect(event.userClientType == 7)
        #expect(event.userClientClass == "/userClientClass/2")
        #expect(event.parentRegistryIdentifier == 21)
        #expect(event.parentPath == "/parentPath/4")
    }

    @Test
    func ioKitOpenInOldMessage() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_IOKIT_OPEN, version: 9)
        let event = try #require(IOKitOpenEvent(message.message))
        #expect(event.parentRegistryIdentifier == nil)
        #expect(event.parentPath == nil)
    }

    @Test
    func setTime() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_SETTIME)
        message.configure {
            _ = $0
        }
        _ = try #require(SetTimeEvent(message.message))
    }

    @Test
    func pseudoTerminalGrant() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_PTY_GRANT)
        message.configure {
            $0.event.pty_grant.dev = 7
        }
        let event = try #require(PseudoTerminalGrantEvent(message.message))
        #expect(event.device == 7)
    }

    @Test
    func pseudoTerminalClose() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_PTY_CLOSE)
        message.configure {
            $0.event.pty_close.dev = 7
        }
        let event = try #require(PseudoTerminalCloseEvent(message.message))
        #expect(event.device == 7)
    }
}
