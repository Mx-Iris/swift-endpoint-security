import EndpointSecurity
import EndpointSecurityEvents
import EndpointSecurityTestSupport
import System
import Testing

/// A fork event whose child is the process under test.
private func makeProcess(
    version: UInt32 = FabricatedMessage.newestVersion,
    configure: (FabricatedMessage, inout es_process_t) -> Void = { _, _ in }
) throws -> SecurityProcess {
    let fabricated = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_FORK, version: version)
    let child = fabricated.process(identifier: 200, executablePath: "/bin/child") { configure(fabricated, &$0) }
    fabricated.configure { $0.event.fork.child = child }
    return try #require(ForkEvent(fabricated.message)).child
}

@Suite
struct SecurityProcessTests {
    @Test("identity comes from the audit tokens")
    func identity() throws {
        let process = try makeProcess { _, process in
            process.audit_token = FabricatedMessage.auditToken(
                processIdentifier: 200, processIdentifierVersion: 7, userIdentifier: 502
            )
            process.parent_audit_token = FabricatedMessage.auditToken(processIdentifier: 20)
            process.responsible_audit_token = FabricatedMessage.auditToken(processIdentifier: 2)
            process.ppid = 20
            process.original_ppid = 21
            process.group_id = 22
            process.session_id = 23
        }
        #expect(process.processIdentifier == 200)
        #expect(process.auditToken.processIdentifierVersion == 7)
        #expect(process.auditToken.effectiveUserIdentifier.rawValue == 502)
        #expect(process.parentAuditToken?.processIdentifier == 20)
        #expect(process.responsibleAuditToken?.processIdentifier == 2)
        #expect(process.parentProcessIdentifier == 20)
        #expect(process.originalParentProcessIdentifier == 21)
        #expect(process.processGroupIdentifier == 22)
        #expect(process.sessionIdentifier == 23)
    }

    @Test("the program and the terminal are files")
    func files() throws {
        let process = try makeProcess { message, process in
            process.executable = message.file(path: "/bin/\u{4E2D}", isPathTruncated: true) { $0.stat.st_size = 12 }
            process.tty = message.file(path: "/dev/ttys001")
        }
        #expect(process.executable.path == "/bin/\u{4E2D}")
        #expect(process.executable.isPathTruncated)
        #expect(process.executable.status.st_size == 12)
        #expect(process.terminal?.path == "/dev/ttys001")
    }

    @Test("the code signature is described", arguments: [true, false])
    func codeSignature(isPlatformBinary: Bool) throws {
        let process = try makeProcess { message, process in
            process.signing_id = message.string("com.example.tool")
            process.team_id = message.string("ABCDE12345")
            process.codesigning_flags = 0x2001_0001
            process.is_platform_binary = isPlatformBinary
            process.is_es_client = !isPlatformBinary
            process.cdhash.0 = 0xAB
            process.cdhash.19 = 0xCD
            process.cs_validation_category = ES_CS_VALIDATION_CATEGORY_DEVELOPER_ID
            #if compiler(>=6.4) // The field first appears in the macOS 27 SDK.
            process.cdhash_full = message.token([1, 2, 3])
            #endif
        }
        #expect(process.signingIdentifier == "com.example.tool")
        #expect(process.teamIdentifier == "ABCDE12345")
        #expect(process.codeSigningFlags == [.valid, .hardenedRuntime, .signed])
        #expect(process.isPlatformBinary == isPlatformBinary)
        #expect(process.isEndpointSecurityClient == !isPlatformBinary)
        #expect(process.codeDirectoryHash.count == 20)
        #expect(process.codeDirectoryHash.first == 0xAB)
        #expect(process.codeDirectoryHash.last == 0xCD)
        #expect(process.codeSigningCategory == .developerID)
        #if compiler(>=6.4)
        #expect(process.fullCodeDirectoryHash == [1, 2, 3])
        #endif
    }

    @Test("a program without a signature has no identifiers")
    func unsigned() throws {
        let process = try makeProcess()
        #expect(process.signingIdentifier == nil)
        #expect(process.teamIdentifier == nil)
    }

    @Test("the start time keeps its microseconds")
    func startTime() throws {
        let process = try makeProcess { _, process in
            process.start_time = timeval(tv_sec: 1_700_000_000, tv_usec: 1500)
        }
        #expect(process.startTime == .microseconds(1_700_000_000_001_500))
    }

    @Test("fields newer than the message are nil")
    func oldMessage() throws {
        let process = try makeProcess(version: 1) { message, process in
            // An old system leaves whatever is in memory here.
            process.tty = UnsafeMutablePointer(bitPattern: 0xDEAD_BEEF)
        }
        #expect(process.terminal == nil)
        #expect(process.startTime == nil)
        #expect(process.parentAuditToken == nil)
        #expect(process.responsibleAuditToken == nil)
        #expect(process.codeSigningCategory == nil)
        #expect(process.fullCodeDirectoryHash == nil)
    }
}
