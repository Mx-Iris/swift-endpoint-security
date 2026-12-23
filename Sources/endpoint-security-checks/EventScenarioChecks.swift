import Darwin
import EndpointSecurityEvents
import IOKit
import System

/// Causes as many kinds of events as ordinary calls and commands can, and
/// compares what arrives with what was done.
let eventScenarioChecks: [Check] = [
    Check(name: "file events report what was done to the files") {
        let directory = try TemporaryDirectory()
        defer { directory.remove() }
        let recording = try Recording()
        let path = { (name: String) in directory.path + "/" + name }

        let descriptor = open(path("file"), O_CREAT | O_RDWR, 0o644)
        try expect(descriptor >= 0, "cannot create a file")
        // Creating a file is not also reported as opening it.
        close(open(path("file"), O_RDWR))
        _ = write(descriptor, "text", 4)
        _ = fcntl(descriptor, F_GETFL)
        close(dup(descriptor))
        let memory = mmap(nil, 4, PROT_READ, MAP_PRIVATE, descriptor, 0)
        mprotect(memory, 4, PROT_NONE)
        munmap(memory, 4)
        close(descriptor)
        truncate(path("file"), 2)
        chmod(path("file"), 0o600)
        chown(path("file"), 501, 20)
        chflags(path("file"), UInt32(UF_NODUMP))
        setxattr(path("file"), "example.attribute", "value", 5, 0, 0)
        getxattr(path("file"), "example.attribute", nil, 0, 0, 0)
        listxattr(path("file"), nil, 0, 0)
        removexattr(path("file"), "example.attribute", 0)
        var times = [timeval(tv_sec: 1000, tv_usec: 0), timeval(tv_sec: 2000, tv_usec: 0)]
        utimes(path("file"), &times)
        var status = stat()
        stat(path("file"), &status)
        access(path("file"), R_OK)
        link(path("file"), path("hard-link"))
        clonefile(path("file"), path("clone"), 0)
        symlink("file", path("symbolic-link"))
        var buffer = [CChar](repeating: 0, count: 100)
        readlink(path("symbolic-link"), &buffer, buffer.count)
        if let stream = opendir(directory.path) {
            _ = readdir(stream)
            closedir(stream)
        }
        rename(path("file"), path("renamed"))
        rename(path("renamed"), path("clone"))
        try ChildProcess("/bin/chmod", "+a", "everyone deny delete", path("clone")).wait()
        try ChildProcess("/bin/sh", "-c", "cd \(directory.path)").wait()
        try ChildProcess("/usr/sbin/chroot", "/", "/usr/bin/true").wait()
        unlink(path("hard-link"))

        let events = try await recording.finish()
        let isAt = { (file: SecurityFile, name: String) in file.path.string == path(name) }
        events.expect("create") { if case .create(let event) = $0 { event.destination.path.string == path("file") } else { false } }
        events.expect("open") { if case .open(let event) = $0 { isAt(event.file, "file") && event.flags.isSuperset(of: [.read, .write]) } else { false } }
        events.expect("write") { if case .write(let event) = $0 { isAt(event.target, "file") } else { false } }
        events.expect("fcntl") { if case .fcntl(let event) = $0 { isAt(event.target, "file") && event.command == F_GETFL } else { false } }
        events.expect("dup") { if case .dup(let event) = $0 { isAt(event.target, "file") } else { false } }
        events.expect("mmap") { if case .mmap(let event) = $0 { isAt(event.source, "file") && event.protection == PROT_READ } else { false } }
        events.expect("mprotect") { if case .mprotect(let event) = $0 { event.address == UInt64(UInt(bitPattern: memory)) && event.protection == PROT_NONE } else { false } }
        events.expect("close") { if case .close(let event) = $0 { isAt(event.target, "file") && event.isModified } else { false } }
        events.expect("truncate") { if case .truncate(let event) = $0 { isAt(event.target, "file") } else { false } }
        events.expect("setmode") { if case .setMode(let event) = $0 { isAt(event.target, "file") && event.mode & 0o777 == 0o600 } else { false } }
        events.expect("setowner") { if case .setOwner(let event) = $0 { isAt(event.target, "file") && event.userIdentifier.rawValue == 501 && event.groupIdentifier.rawValue == 20 } else { false } }
        events.expect("setflags") { if case .setFlags(let event) = $0 { isAt(event.target, "file") && event.flags & UInt32(UF_NODUMP) != 0 } else { false } }
        events.expect("setextattr") { if case .setExtendedAttribute(let event) = $0 { isAt(event.target, "file") && event.attributeName == "example.attribute" } else { false } }
        events.expect("getextattr") { if case .getExtendedAttribute(let event) = $0 { isAt(event.target, "file") && event.attributeName == "example.attribute" } else { false } }
        events.expect("listextattr") { if case .listExtendedAttributes(let event) = $0 { isAt(event.target, "file") } else { false } }
        events.expect("deleteextattr") { if case .deleteExtendedAttribute(let event) = $0 { isAt(event.target, "file") && event.attributeName == "example.attribute" } else { false } }
        events.expect("utimes") { if case .utimes(let event) = $0 { isAt(event.target, "file") && event.accessTime == .seconds(1000) && event.modificationTime == .seconds(2000) } else { false } }
        events.expect("stat") { if case .stat(let event) = $0 { isAt(event.target, "file") } else { false } }
        events.expect("access") { if case .access(let event) = $0 { isAt(event.target, "file") && event.mode & R_OK != 0 } else { false } }
        events.expect("lookup") { if case .lookup(let event) = $0 { event.relativeTarget.hasSuffix("file") } else { false } }
        events.expect("link") { if case .link(let event) = $0 { isAt(event.source, "file") && event.targetDirectory.path.string == directory.path && event.targetName == "hard-link" } else { false } }
        events.expect("clone") { if case .clone(let event) = $0 { isAt(event.source, "file") && event.targetName == "clone" } else { false } }
        events.expect("readlink") { if case .readlink(let event) = $0 { isAt(event.source, "symbolic-link") } else { false } }
        events.expect("readdir") { if case .readdir(let event) = $0 { event.target.path.string == directory.path } else { false } }
        events.expect("rename to a new name") { if case .rename(let event) = $0, case .new = event.destination { isAt(event.source, "file") && event.destination.path.string == path("renamed") } else { false } }
        events.expect("rename over a file") { if case .rename(let event) = $0, case .existing = event.destination { event.destination.path.string == path("clone") } else { false } }
        events.expect("setacl") { if case .setAccessControlList(let event) = $0 { isAt(event.target, "clone") && event.accessControlListText?.contains("deny:delete") == true } else { false } }
        events.expect("chdir") { if case .chdir(let event) = $0 { event.target.path.string == directory.path } else { false } }
        events.expect("chroot") { if case .chroot(let event) = $0 { event.target.path == "/" } else { false } }
        events.expect("unlink") { if case .unlink(let event) = $0 { event.parentDirectory.path.string == directory.path } else { false } }
        try events.verify()
    },
    Check(name: "mounting reports the file system and where it is stored") {
        let directory = try TemporaryDirectory()
        defer { directory.remove() }
        let image = directory.path + "/image.dmg"
        let mountPoint = directory.path + "/mounted"
        mkdir(mountPoint, 0o755)
        try expectEqual(
            ChildProcess("/usr/bin/hdiutil", "create", "-quiet", "-size", "5m", "-fs", "HFS+", "-volname", "Checks", image).wait(),
            .exited(status: 0), "creating a disk image"
        )
        let recording = try Recording()
        try expectEqual(
            ChildProcess("/usr/bin/hdiutil", "attach", "-quiet", "-nobrowse", "-mountpoint", mountPoint, image).wait(),
            .exited(status: 0), "mounting"
        )
        try ChildProcess("/sbin/mount", "-u", "-o", "rdonly", mountPoint).wait()
        try expectEqual(ChildProcess("/usr/bin/hdiutil", "detach", "-quiet", mountPoint).wait(), .exited(status: 0), "unmounting")
        let events = try await recording.finish()
        events.expect("mount") { if case .mount(let event) = $0 { event.fileSystem.mountPoint.string == mountPoint && event.fileSystem.typeName == "hfs" && event.disposition == .virtual } else { false } }
        events.expect("remount") { if case .remount(let event) = $0 { event.fileSystem.mountPoint.string == mountPoint } else { false } }
        events.expect("unmount") { if case .unmount(let event) = $0 { event.fileSystem.mountPoint.string == mountPoint } else { false } }
        try events.verify()
    },
    Check(name: "sockets, terminals, services and drivers are reported") {
        let directory = try TemporaryDirectory()
        defer { directory.remove() }
        let recording = try Recording()
        let path = directory.path + "/socket"
        try expect(connectSocket(at: path), "cannot connect to a socket")
        var primary: Int32 = 0
        var secondary: Int32 = 0
        openpty(&primary, &secondary, nil, nil, nil)
        var terminal = stat()
        fstat(primary, &terminal)
        let terminalDevice = terminal.st_rdev
        close(secondary)
        close(primary)
        // Sets the clock to the time it shows already.
        var now = timeval()
        gettimeofday(&now, nil)
        settimeofday(&now, nil)
        let service = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOPMrootDomain"))
        var connection: io_connect_t = 0
        try expectEqual(IOServiceOpen(service, mach_task_self_, 0, &connection), KERN_SUCCESS, "opening a driver")
        IOServiceClose(connection)
        IOObjectRelease(service)
        let events = try await recording.finish()
        events.expect("uipc_bind") { if case .unixDomainSocketBind(let event) = $0 { event.directory.path.string == directory.path && event.name == "socket" } else { false } }
        events.expect("uipc_connect") { if case .unixDomainSocketConnect(let event) = $0 { event.file.path.string == path && event.domain == AF_UNIX && event.type == SOCK_STREAM } else { false } }
        events.expect("pty_grant") { if case .pseudoTerminalGrant(let event) = $0 { event.device == terminalDevice } else { false } }
        events.expect("pty_close") { if case .pseudoTerminalClose(let event) = $0 { event.device == terminalDevice } else { false } }
        events.expect("settime") { if case .setTime = $0 { true } else { false } }
        events.expect("xpc_connect") { if case .xpcConnect(let event) = $0 { !event.serviceName.isEmpty } else { false } }
        events.expect("iokit_open") { if case .ioKitOpen(let event) = $0 { event.userClientClass == "RootDomainUserClient" } else { false } }
        try events.verify()
    },
    Check(name: "logins, sudo and rights are reported") {
        let recording = try Recording()
        try ChildProcess("/usr/bin/sudo", "-n", "/usr/bin/true").wait()
        try ChildProcess("/usr/bin/su", "daemon", "-c", "true").wait()
        try ChildProcess("/usr/bin/dscl", ".", "-authonly", "root", "certainly-wrong").wait()
        try ChildProcess("/usr/bin/security", "authorize", "system.privilege.admin").wait()
        try ChildProcess(
            "/usr/bin/ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "ConnectTimeout=3", "endpoint-security-nobody@localhost", "true"
        ).wait()
        let events = try await recording.finish()
        events.expect("sudo") { if case .sudo(let event) = $0 { event.isSuccessful && event.rejection == nil && event.command?.contains("true") == true && event.targetUserIdentifier == .root } else { false } }
        events.expect("su") { if case .su(let event) = $0 { event.isSuccessful && event.originalUserIdentifier == .root && event.targetUserName == "daemon" && event.targetUserIdentifier?.rawValue == 1 } else { false } }
        events.expect("authentication") { if case .authentication(let event) = $0, case .openDirectory(let method) = event.method { !event.isSuccessful && method.recordName == "root" && method.nodeName == "/Local/Default" } else { false } }
        events.expect("authorization_petition") { if case .authorizationPetition(let event) = $0 { event.rights.contains("system.privilege.admin") } else { false } }
        events.expect("authorization_judgement") { if case .authorizationJudgement(let event) = $0 { event.results.contains { $0.rightName == "system.privilege.admin" } } else { false } }
        events.expect("openssh_login") { if case .openSSHLogin(let event) = $0 { !event.isSuccessful && event.userName == "endpoint-security-nobody" && event.userIdentifier == nil } else { false } }
        try events.verify()
    },
    Check(name: "changes of users and groups are reported") {
        let user = "escheckuser"
        let group = "escheckgroup"
        let removeRecords = {
            for path in ["/Users/\(user)", "/Groups/\(group)"] {
                _ = try? ChildProcess("/usr/bin/dscl", "-q", ".", "-delete", path).wait()
            }
        }
        removeRecords()
        defer { removeRecords() }
        let recording = try Recording()
        for arguments in [
            ["-create", "/Groups/\(group)"],
            ["-create", "/Groups/\(group)", "PrimaryGroupID", "7654"],
            ["-create", "/Users/\(user)"],
            ["-create", "/Users/\(user)", "RealName", "First"],
            ["-append", "/Users/\(user)", "RealName", "Second"],
            ["-delete", "/Users/\(user)", "RealName", "Second"],
            ["-passwd", "/Users/\(user)", "a-Password-1"],
        ] {
            try ChildProcess("/usr/bin/dscl", arguments: ["-q", "."] + arguments).wait()
        }
        try ChildProcess("/usr/sbin/dseditgroup", "-o", "edit", "-a", "root", "-t", "user", group).wait()
        try ChildProcess("/usr/sbin/dseditgroup", "-o", "edit", "-d", "root", "-t", "user", group).wait()
        try ChildProcess("/usr/bin/pwpolicy", "-u", user, "-disableuser").wait()
        try ChildProcess("/usr/bin/pwpolicy", "-u", user, "-enableuser").wait()
        removeRecords()
        let events = try await recording.finish()
        // The UUID that every Mac gives to root.
        let rootUUID: [UInt8] = [0xFF, 0xFF, 0xEE, 0xEE, 0xDD, 0xDD, 0xCC, 0xCC, 0xBB, 0xBB, 0xAA, 0xAA, 0, 0, 0, 0]
        events.expect("od_create_group") { if case .openDirectoryCreateGroup(let event) = $0 { event.groupName == group && event.errorCode == 0 && event.nodeName == "/Local/Default" } else { false } }
        events.expect("od_create_user") { if case .openDirectoryCreateUser(let event) = $0 { event.userName == user && event.instigatorAuditToken != nil } else { false } }
        events.expect("od_attribute_set") { if case .openDirectoryAttributeSet(let event) = $0 { event.recordName == user && event.attributeName.hasSuffix("RealName") && event.attributeValues == ["First"] && event.recordType == .user } else { false } }
        events.expect("od_attribute_value_add") { if case .openDirectoryAttributeValueAdd(let event) = $0 { event.recordName == user && event.attributeValue == "Second" } else { false } }
        events.expect("od_attribute_value_remove") { if case .openDirectoryAttributeValueRemove(let event) = $0 { event.recordName == user && event.attributeValue == "Second" } else { false } }
        events.expect("od_modify_password") { if case .openDirectoryModifyPassword(let event) = $0 { event.accountName == user && event.accountType == .user } else { false } }
        events.expect("od_group_add") { if case .openDirectoryGroupAdd(let event) = $0 { event.groupName == group && event.member == .userUUID(rootUUID) } else { false } }
        events.expect("od_group_remove") { if case .openDirectoryGroupRemove(let event) = $0 { event.groupName == group && event.member == .userUUID(rootUUID) } else { false } }
        events.expect("od_disable_user") { if case .openDirectoryDisableUser(let event) = $0 { event.userName == user } else { false } }
        events.expect("od_enable_user") { if case .openDirectoryEnableUser(let event) = $0 { event.userName == user } else { false } }
        events.expect("od_delete_user") { if case .openDirectoryDeleteUser(let event) = $0 { event.userName == user } else { false } }
        events.expect("od_delete_group") { if case .openDirectoryDeleteGroup(let event) = $0 { event.groupName == group } else { false } }
        try events.verify()
    },
]

/// The events of all kinds that arrive while a check does something.
private struct Recording {
    private let events: Notifications<SecurityEvent>

    /// Kinds that some recording has received, to name the ones that nothing
    /// here causes.
    static let seenTypes = LockedValue<Set<EventType>>([])

    init() throws {
        let client = try EndpointSecurityClient(configuration: .init(mutesCurrentProcess: false))
        let knownKinds = client.withConnection { connection in
            SecurityEvent.modeledKinds.filter { kind in
                defer { try? connection.unsubscribe(from: [kind.notificationType]) }
                return (try? connection.subscribe(to: [kind.notificationType])) != nil
            }
        }
        events = try client.notifications(of: Set(knownKinds), bufferingNewest: 1_000_000)
    }

    /// Waits until everything that has happened so far has arrived.
    func finish() async throws -> RecordedEvents {
        // Events arrive in order, so this launch comes last. A moment later,
        // because some events are submitted by services after the fact.
        try await Task.sleep(for: .milliseconds(500))
        let marker = "end-of-recording"
        try ChildProcess("/usr/bin/true", marker).wait()
        var received: [SecurityEvent] = []
        for await message in events {
            received.append(message.event)
            Self.seenTypes.withValue { [type = message.message.type] in _ = $0.insert(type) }
            if case .unknown(let type) = message.event {
                throw CheckFailure("\(type) has no model")
            }
            if case .exec(let event) = message.event, event.arguments.contains(marker) {
                break
            }
        }
        return RecordedEvents(received)
    }
}

/// What a recording received, compared with what was expected.
private final class RecordedEvents {
    private let events: [SecurityEvent]
    private var missingNames: [String] = []

    init(_ events: [SecurityEvent]) {
        self.events = events
    }

    func expect(_ name: String, where predicate: (SecurityEvent) -> Bool) {
        if !events.contains(where: predicate) {
            missingNames.append(name)
        }
    }

    func verify() throws(CheckFailure) {
        guard missingNames.isEmpty else {
            throw CheckFailure("no matching event for \(missingNames.joined(separator: ", ")) among \(events.count)")
        }
    }
}

/// The kinds that no check has seen, by name.
func namesOfUnseenKinds() -> [String] {
    let seenTypes = Recording.seenTypes.withValue { $0 }
    return SecurityEvent.modeledKinds.map(\.notificationType).filter { !seenTypes.contains($0) }.map(\.description).sorted()
}

private struct TemporaryDirectory {
    let path: String

    init() throws(CheckFailure) {
        var template = Array("/private/tmp/endpoint-security-checks.XXXXXX".utf8CString)
        guard let path = mkdtemp(&template) else {
            throw CheckFailure("mkdtemp failed")
        }
        self.path = String(cString: path)
    }

    func remove() {
        _ = try? ChildProcess("/bin/rm", "-rf", path).wait()
    }
}

private func connectSocket(at path: String) -> Bool {
    var address = sockaddr_un()
    address.sun_family = sa_family_t(AF_UNIX)
    withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: path.utf8) }
    let server = socket(AF_UNIX, SOCK_STREAM, 0)
    let client = socket(AF_UNIX, SOCK_STREAM, 0)
    defer {
        close(server)
        close(client)
    }
    return withUnsafePointer(to: &address) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { pointer in
            let length = socklen_t(MemoryLayout<sockaddr_un>.size)
            return bind(server, pointer, length) == 0 && listen(server, 1) == 0 && connect(client, pointer, length) == 0
        }
    }
}
