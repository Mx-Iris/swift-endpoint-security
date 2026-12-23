import Darwin
import EndpointSecurity
import EndpointSecurityEvents
import EndpointSecurityTestSupport
import System
import Testing

// Every field gets a value of its own, so that reading the wrong one shows.
@Suite("MountEvents read each field from the matching C field")
struct MountEventFieldTests {
    @Test
    func mount() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_MOUNT)
        message.configure {
            let fileSystem = message.allocate(statfs.self)
            withUnsafeMutableBytes(of: &fileSystem.pointee.f_mntonname) { $0.copyBytes(from: "/Volumes/Test".utf8) }
            withUnsafeMutableBytes(of: &fileSystem.pointee.f_mntfromname) { $0.copyBytes(from: "/dev/disk9s1".utf8) }
            withUnsafeMutableBytes(of: &fileSystem.pointee.f_fstypename) { $0.copyBytes(from: "apfs".utf8) }
            fileSystem.pointee.f_flags = 1
            $0.event.mount.statfs = fileSystem
            $0.event.mount.disposition = es_mount_disposition_t(rawValue: 1)
        }
        let event = try #require(MountEvent(message.message))
        #expect(event.fileSystem.mountPoint == "/Volumes/Test")
        #expect(event.fileSystem.source == "/dev/disk9s1")
        #expect(event.fileSystem.typeName == "apfs")
        #expect(event.fileSystem.rawValue.f_flags == 1)
        #expect(event.disposition?.rawValue == 1)
    }

    @Test
    func mountInOldMessage() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_MOUNT, version: 7)
        let event = try #require(MountEvent(message.message))
        #expect(event.disposition == nil)
    }

    @Test
    func unmount() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_UNMOUNT)
        message.configure {
            let fileSystem = message.allocate(statfs.self)
            withUnsafeMutableBytes(of: &fileSystem.pointee.f_mntonname) { $0.copyBytes(from: "/Volumes/Test".utf8) }
            withUnsafeMutableBytes(of: &fileSystem.pointee.f_mntfromname) { $0.copyBytes(from: "/dev/disk9s1".utf8) }
            withUnsafeMutableBytes(of: &fileSystem.pointee.f_fstypename) { $0.copyBytes(from: "apfs".utf8) }
            fileSystem.pointee.f_flags = 1
            $0.event.unmount.statfs = fileSystem
        }
        let event = try #require(UnmountEvent(message.message))
        #expect(event.fileSystem.mountPoint == "/Volumes/Test")
        #expect(event.fileSystem.source == "/dev/disk9s1")
        #expect(event.fileSystem.typeName == "apfs")
        #expect(event.fileSystem.rawValue.f_flags == 1)
    }

    @Test
    func remount() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_REMOUNT)
        message.configure {
            let fileSystem = message.allocate(statfs.self)
            withUnsafeMutableBytes(of: &fileSystem.pointee.f_mntonname) { $0.copyBytes(from: "/Volumes/Test".utf8) }
            withUnsafeMutableBytes(of: &fileSystem.pointee.f_mntfromname) { $0.copyBytes(from: "/dev/disk9s1".utf8) }
            withUnsafeMutableBytes(of: &fileSystem.pointee.f_fstypename) { $0.copyBytes(from: "apfs".utf8) }
            fileSystem.pointee.f_flags = 1
            $0.event.remount.statfs = fileSystem
            $0.event.remount.remount_flags = 14
            $0.event.remount.disposition = es_mount_disposition_t(rawValue: 1)
        }
        let event = try #require(RemountEvent(message.message))
        #expect(event.fileSystem.mountPoint == "/Volumes/Test")
        #expect(event.fileSystem.source == "/dev/disk9s1")
        #expect(event.fileSystem.typeName == "apfs")
        #expect(event.fileSystem.rawValue.f_flags == 1)
        #expect(event.remountFlags == 14)
        #expect(event.disposition?.rawValue == 1)
    }

    @Test
    func remountInOldMessage() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_REMOUNT, version: 7)
        let event = try #require(RemountEvent(message.message))
        #expect(event.remountFlags == nil)
        #expect(event.disposition == nil)
    }
}
