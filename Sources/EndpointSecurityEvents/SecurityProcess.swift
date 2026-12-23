internal import EndpointSecurity

/// A process that acts in an event or is acted on.
///
/// Everything describes the process at the time of the event; it may have
/// exited since. To act on the process, use ``auditToken`` rather than
/// ``processIdentifier``, which the system may have given to another process.
///
/// The corresponding C type is `es_process_t`.
public struct SecurityProcess: Sendable {
    private let process: MessagePart<es_process_t>

    init(_ process: MessagePart<es_process_t>) {
        self.process = process
    }

    private var version: UInt32 {
        process.message.version
    }
}

// MARK: - Identity

extension SecurityProcess {
    /// The token that names exactly this execution of the program.
    ///
    /// The corresponding C field is `audit_token`.
    public var auditToken: AuditToken {
        AuditToken(rawValue: process.read { $0.pointee.audit_token })
    }

    /// The process identifier, taken from ``auditToken``.
    public var processIdentifier: ProcessIdentifier {
        auditToken.processIdentifier
    }

    /// The token of the parent process, available since message version 4.
    ///
    /// The corresponding C field is `parent_audit_token`.
    public var parentAuditToken: AuditToken? {
        guard version >= 4 else {
            return nil
        }
        return AuditToken(rawValue: process.read { $0.pointee.parent_audit_token })
    }

    /// The identifier of the parent process.
    ///
    /// The corresponding C field is `ppid`.
    public var parentProcessIdentifier: ProcessIdentifier {
        ProcessIdentifier(rawValue: process.read { $0.pointee.ppid })
    }

    /// The identifier of the process that created this one, which stays the
    /// same when the process gets a new parent.
    ///
    /// The corresponding C field is `original_ppid`.
    public var originalParentProcessIdentifier: ProcessIdentifier {
        ProcessIdentifier(rawValue: process.read { $0.pointee.original_ppid })
    }

    /// The token of the process responsible for this one, such as the app that
    /// started a helper, or its own token when there is none. Available since
    /// message version 4.
    ///
    /// The corresponding C field is `responsible_audit_token`.
    public var responsibleAuditToken: AuditToken? {
        guard version >= 4 else {
            return nil
        }
        return AuditToken(rawValue: process.read { $0.pointee.responsible_audit_token })
    }

    /// The process group.
    ///
    /// The corresponding C field is `group_id`.
    public var processGroupIdentifier: ProcessIdentifier {
        ProcessIdentifier(rawValue: process.read { $0.pointee.group_id })
    }

    /// The POSIX session.
    ///
    /// The corresponding C field is `session_id`.
    public var sessionIdentifier: ProcessIdentifier {
        ProcessIdentifier(rawValue: process.read { $0.pointee.session_id })
    }

    /// When the process was forked, as the time since the Unix epoch.
    /// Available since message version 3.
    ///
    /// The corresponding C field is `start_time`.
    public var startTime: Duration? {
        guard version >= 3 else {
            return nil
        }
        let time = process.read { $0.pointee.start_time }
        return .seconds(time.tv_sec) + .microseconds(Int64(time.tv_usec))
    }

    /// The program the process runs.
    ///
    /// The corresponding C field is `executable`.
    public var executable: SecurityFile {
        process.file { $0.pointee.executable }
    }

    /// The terminal of the process's session, if it has one. Available since
    /// message version 2.
    ///
    /// The corresponding C field is `tty`.
    public var terminal: SecurityFile? {
        guard version >= 2 else {
            return nil
        }
        return process.optionalFile { $0.pointee.tty }
    }
}

// MARK: - Code signature

extension SecurityProcess {
    /// The signing identifier, usually the bundle identifier, or `nil` when
    /// the program is not signed.
    ///
    /// Anybody can sign with any identifier. It says who made the program only
    /// together with ``teamIdentifier`` or ``isPlatformBinary``.
    ///
    /// The corresponding C field is `signing_id`.
    public var signingIdentifier: String? {
        process.nonemptyString { $0.pointee.signing_id }
    }

    /// The identifier of the developer team that signed the program, or `nil`
    /// for programs from Apple and ones signed ad hoc.
    ///
    /// The corresponding C field is `team_id`.
    public var teamIdentifier: String? {
        process.nonemptyString { $0.pointee.team_id }
    }

    /// Whether the program is part of macOS.
    ///
    /// The corresponding C field is `is_platform_binary`.
    public var isPlatformBinary: Bool {
        process.read { $0.pointee.is_platform_binary }
    }

    /// Whether the program has the Endpoint Security entitlement.
    ///
    /// Two clients that react to each other can go around in circles, so be
    /// careful with events of such a process.
    ///
    /// The corresponding C field is `is_es_client`.
    public var isEndpointSecurityClient: Bool {
        process.read { $0.pointee.is_es_client }
    }

    /// The state of the code signature so far. Pages of the program that have
    /// not been read yet are not verified yet.
    ///
    /// The corresponding C field is `codesigning_flags`.
    public var codeSigningFlags: CodeSigningFlags {
        CodeSigningFlags(rawValue: process.read { $0.pointee.codesigning_flags })
    }

    /// The policy that accepted the program's signature, available since
    /// message version 10.
    ///
    /// The corresponding C field is `cs_validation_category`.
    public var codeSigningCategory: CodeSigningCategory? {
        guard version >= 10 else {
            return nil
        }
        return CodeSigningCategory(rawValue: process.read { $0.pointee.cs_validation_category.rawValue })
    }

    /// The first 20 bytes of the hash of the code directory, which identifies
    /// the exact build of the program. All zero when it is not signed.
    ///
    /// The corresponding C field is `cdhash`.
    public var codeDirectoryHash: [UInt8] {
        process.read { process in
            withUnsafeBytes(of: process.pointee.cdhash) { Array($0) }
        }
    }

    /// The whole hash of the code directory, whose length depends on the
    /// algorithm. Available since message version 11.
    ///
    /// The corresponding C field is `cdhash_full`.
    public var fullCodeDirectoryHash: [UInt8]? {
        #if compiler(>=6.4) // The field first appears in the macOS 27 SDK.
        guard version >= 11 else {
            return nil
        }
        return process.read { [UInt8]($0.pointee.cdhash_full) }
        #else
        return nil
        #endif
    }
}

extension SecurityProcess: CustomStringConvertible {
    public var description: String {
        "\(executable.path) (\(processIdentifier))"
    }
}
