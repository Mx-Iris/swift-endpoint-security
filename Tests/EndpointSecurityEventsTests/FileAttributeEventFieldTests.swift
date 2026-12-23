import Darwin
import EndpointSecurity
import EndpointSecurityEvents
import EndpointSecurityTestSupport
import System
import Testing

// Every field gets a value of its own, so that reading the wrong one shows.
@Suite("FileAttributeEvents read each field from the matching C field")
struct FileAttributeEventFieldTests {
    @Test
    func getattrlist() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_GETATTRLIST)
        message.configure {
            $0.event.getattrlist.attrlist.commonattr = 5
            $0.event.getattrlist.target = message.file(path: "/target/2")
        }
        let event = try #require(GetattrlistEvent(message.message))
        #expect(event.attributes.commonattr == 5)
        #expect(event.target.path == "/target/2")
    }

    @Test
    func setattrlist() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_SETATTRLIST)
        message.configure {
            $0.event.setattrlist.attrlist.commonattr = 5
            $0.event.setattrlist.target = message.file(path: "/target/2")
        }
        let event = try #require(SetattrlistEvent(message.message))
        #expect(event.attributes.commonattr == 5)
        #expect(event.target.path == "/target/2")
    }

    @Test
    func getExtendedAttribute() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_GETEXTATTR)
        message.configure {
            $0.event.getextattr.target = message.file(path: "/target/1")
            $0.event.getextattr.extattr = message.string("/attributeName/2")
        }
        let event = try #require(GetExtendedAttributeEvent(message.message))
        #expect(event.target.path == "/target/1")
        #expect(event.attributeName == "/attributeName/2")
    }

    @Test
    func setExtendedAttribute() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_SETEXTATTR)
        message.configure {
            $0.event.setextattr.target = message.file(path: "/target/1")
            $0.event.setextattr.extattr = message.string("/attributeName/2")
        }
        let event = try #require(SetExtendedAttributeEvent(message.message))
        #expect(event.target.path == "/target/1")
        #expect(event.attributeName == "/attributeName/2")
    }

    @Test
    func listExtendedAttributes() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_LISTEXTATTR)
        message.configure {
            $0.event.listextattr.target = message.file(path: "/target/1")
        }
        let event = try #require(ListExtendedAttributesEvent(message.message))
        #expect(event.target.path == "/target/1")
    }

    @Test
    func deleteExtendedAttribute() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_DELETEEXTATTR)
        message.configure {
            $0.event.deleteextattr.target = message.file(path: "/target/1")
            $0.event.deleteextattr.extattr = message.string("/attributeName/2")
        }
        let event = try #require(DeleteExtendedAttributeEvent(message.message))
        #expect(event.target.path == "/target/1")
        #expect(event.attributeName == "/attributeName/2")
    }

    @Test
    func setFlags() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_SETFLAGS)
        message.configure {
            $0.event.setflags.flags = 7
            $0.event.setflags.target = message.file(path: "/target/2")
        }
        let event = try #require(SetFlagsEvent(message.message))
        #expect(event.flags == 7)
        #expect(event.target.path == "/target/2")
    }

    @Test
    func setMode() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_SETMODE)
        message.configure {
            $0.event.setmode.mode = 7
            $0.event.setmode.target = message.file(path: "/target/2")
        }
        let event = try #require(SetModeEvent(message.message))
        #expect(event.mode == 7)
        #expect(event.target.path == "/target/2")
    }

    @Test
    func setOwner() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_SETOWNER)
        message.configure {
            $0.event.setowner.uid = 7
            $0.event.setowner.gid = 14
            $0.event.setowner.target = message.file(path: "/target/3")
        }
        let event = try #require(SetOwnerEvent(message.message))
        #expect(event.userIdentifier.rawValue == 7)
        #expect(event.groupIdentifier.rawValue == 14)
        #expect(event.target.path == "/target/3")
    }

    @Test
    func setAccessControlList() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_SETACL)
        message.configure {
            $0.event.setacl.target = message.file(path: "/target/1")
        }
        let event = try #require(SetAccessControlListEvent(message.message))
        #expect(event.target.path == "/target/1")
    }

    @Test
    func utimes() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_UTIMES)
        message.configure {
            $0.event.utimes.target = message.file(path: "/target/1")
            $0.event.utimes.atime = timespec(tv_sec: 200, tv_nsec: 5)
            $0.event.utimes.mtime = timespec(tv_sec: 300, tv_nsec: 5)
        }
        let event = try #require(UtimesEvent(message.message))
        #expect(event.target.path == "/target/1")
        #expect(event.accessTime == .seconds(200) + .nanoseconds(5))
        #expect(event.modificationTime == .seconds(300) + .nanoseconds(5))
    }
}
