/// The flags a file is opened with, in the form the kernel uses.
///
/// They differ from the argument of `open` in one point: instead of
/// `O_RDONLY`, `O_WRONLY` and `O_RDWR` there is one flag for reading and one
/// for writing. Flags without a member here keep their bit in ``rawValue``.
public struct OpenFlags: OptionSet, Hashable, Sendable {
    public var rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    /// The file is read.
    ///
    /// The corresponding C constant is `FREAD`.
    public static var read: OpenFlags {
        OpenFlags(rawValue: 0x1)
    }

    /// The file is written.
    ///
    /// The corresponding C constant is `FWRITE`.
    public static var write: OpenFlags {
        OpenFlags(rawValue: 0x2)
    }

    /// Reading and writing do not wait.
    ///
    /// The corresponding C constant is `O_NONBLOCK`.
    public static var nonblocking: OpenFlags {
        OpenFlags(rawValue: 0x4)
    }

    /// Writing adds to the end.
    ///
    /// The corresponding C constant is `O_APPEND`.
    public static var append: OpenFlags {
        OpenFlags(rawValue: 0x8)
    }

    /// The file is locked for reading.
    ///
    /// The corresponding C constant is `O_SHLOCK`.
    public static var sharedLock: OpenFlags {
        OpenFlags(rawValue: 0x10)
    }

    /// The file is locked for writing.
    ///
    /// The corresponding C constant is `O_EXLOCK`.
    public static var exclusiveLock: OpenFlags {
        OpenFlags(rawValue: 0x20)
    }

    /// A symbolic link is not followed.
    ///
    /// The corresponding C constant is `O_NOFOLLOW`.
    public static var noFollow: OpenFlags {
        OpenFlags(rawValue: 0x100)
    }

    /// The file is created when it does not exist.
    ///
    /// The corresponding C constant is `O_CREAT`.
    public static var create: OpenFlags {
        OpenFlags(rawValue: 0x200)
    }

    /// The contents are discarded.
    ///
    /// The corresponding C constant is `O_TRUNC`.
    public static var truncate: OpenFlags {
        OpenFlags(rawValue: 0x400)
    }

    /// Creating fails when the file exists.
    ///
    /// The corresponding C constant is `O_EXCL`.
    public static var exclusive: OpenFlags {
        OpenFlags(rawValue: 0x800)
    }

    /// The file is only watched.
    ///
    /// The corresponding C constant is `O_EVTONLY`.
    public static var eventsOnly: OpenFlags {
        OpenFlags(rawValue: 0x8000)
    }

    /// A terminal does not become the controlling one.
    ///
    /// The corresponding C constant is `O_NOCTTY`.
    public static var noControllingTerminal: OpenFlags {
        OpenFlags(rawValue: 0x20000)
    }

    /// Opening fails unless it is a directory.
    ///
    /// The corresponding C constant is `O_DIRECTORY`.
    public static var directory: OpenFlags {
        OpenFlags(rawValue: 0x100000)
    }

    /// A symbolic link itself is opened.
    ///
    /// The corresponding C constant is `O_SYMLINK`.
    public static var symbolicLink: OpenFlags {
        OpenFlags(rawValue: 0x200000)
    }

    /// The descriptor is closed when another program starts.
    ///
    /// The corresponding C constant is `O_CLOEXEC`.
    public static var closeOnExec: OpenFlags {
        OpenFlags(rawValue: 0x1000000)
    }
}

/// How a file may be opened, for ``OpenEvent``.
public struct OpenAuthorizationDecision: AuthorizationAnswer {
    private var flags: UInt32
    private var cachesResult: Bool

    /// Lets the process open the file.
    public static var allow: OpenAuthorizationDecision {
        allow(cachesResult: false)
    }

    /// Stops the process from opening the file.
    public static var deny: OpenAuthorizationDecision {
        deny(cachesResult: false)
    }

    /// Lets the process open the file.
    ///
    /// - Parameter cachesResult: Whether the system may allow the same program
    ///   to open the same file itself from now on.
    public static func allow(cachesResult: Bool) -> OpenAuthorizationDecision {
        OpenAuthorizationDecision(flags: .max, cachesResult: cachesResult)
    }

    /// Stops the process from opening the file.
    ///
    /// - Parameter cachesResult: Whether the system may stop the same program
    ///   from opening the same file itself from now on.
    public static func deny(cachesResult: Bool) -> OpenAuthorizationDecision {
        OpenAuthorizationDecision(flags: 0, cachesResult: cachesResult)
    }

    /// Lets the process open the file if it asks for no other flags than these.
    ///
    /// The flags are not taken away from the request: opening fails altogether
    /// when it asks for any other one, also a harmless one like
    /// ``OpenFlags/closeOnExec``. To allow reading in general, look at
    /// ``OpenEvent/flags`` and deny when they contain ``OpenFlags/write``.
    ///
    /// - Parameter cachesResult: Whether the system may decide by the same
    ///   flags itself from now on.
    public static func allow(only flags: OpenFlags, cachesResult: Bool = false) -> OpenAuthorizationDecision {
        OpenAuthorizationDecision(flags: flags.rawValue, cachesResult: cachesResult)
    }

    public var response: AuthorizationResponse {
        AuthorizationResponse(content: .flags(flags), cachesResult: cachesResult)
    }
}
