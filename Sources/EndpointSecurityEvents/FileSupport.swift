public import Darwin
internal import EndpointSecurity
public import System

/// Where a file is created or moved to.
///
/// The corresponding C type is `es_destination_type_t`.
public enum FileDestination: Sendable {
    /// A file that exists: the new file after it was created, or the one that
    /// is replaced.
    case existing(SecurityFile)

    /// A name in a directory where nothing exists yet.
    case new(directory: SecurityFile, name: String)

    /// The path of the destination.
    public var path: FilePath {
        switch self {
        case .existing(let file):
            return file.path
        case .new(let directory, let name):
            var path = directory.path
            path.append(name)
            return path
        }
    }
}

/// A file system that is mounted.
///
/// The corresponding C type is `statfs`.
public struct MountedFileSystem: RawRepresentable, Sendable {
    /// The C structure.
    public var rawValue: statfs

    public init(rawValue: statfs) {
        self.rawValue = rawValue
    }

    init(_ rawValue: statfs) {
        self.init(rawValue: rawValue)
    }

    /// The directory it is mounted on.
    ///
    /// The corresponding C field is `f_mntonname`.
    public var mountPoint: FilePath {
        FilePath(Self.string(rawValue.f_mntonname))
    }

    /// What is mounted, such as a device or a network address.
    ///
    /// The corresponding C field is `f_mntfromname`.
    public var source: String {
        Self.string(rawValue.f_mntfromname)
    }

    /// The type, such as `apfs`.
    ///
    /// The corresponding C field is `f_fstypename`.
    public var typeName: String {
        Self.string(rawValue.f_fstypename)
    }

    private static func string<Characters>(_ characters: Characters) -> String {
        withUnsafeBytes(of: characters) { bytes in
            String(decoding: bytes.prefix { $0 != 0 }, as: UTF8.self)
        }
    }
}

/// Where a file system is stored.
///
/// The corresponding C type is `es_mount_disposition_t`.
public struct MountDisposition: RawRepresentable, Hashable, Sendable {
    public var rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    /// External storage.
    ///
    /// The corresponding C constant is `ES_MOUNT_DISPOSITION_EXTERNAL`.
    public static var external: MountDisposition {
        MountDisposition(rawValue: ES_MOUNT_DISPOSITION_EXTERNAL.rawValue)
    }

    /// Internal storage.
    ///
    /// The corresponding C constant is `ES_MOUNT_DISPOSITION_INTERNAL`.
    public static var `internal`: MountDisposition {
        MountDisposition(rawValue: ES_MOUNT_DISPOSITION_INTERNAL.rawValue)
    }

    /// A network share.
    ///
    /// The corresponding C constant is `ES_MOUNT_DISPOSITION_NETWORK`.
    public static var network: MountDisposition {
        MountDisposition(rawValue: ES_MOUNT_DISPOSITION_NETWORK.rawValue)
    }

    /// A disk image or a file.
    ///
    /// The corresponding C constant is `ES_MOUNT_DISPOSITION_VIRTUAL`.
    public static var virtual: MountDisposition {
        MountDisposition(rawValue: ES_MOUNT_DISPOSITION_VIRTUAL.rawValue)
    }

    /// Another view of a directory, as app translocation uses.
    ///
    /// The corresponding C constant is `ES_MOUNT_DISPOSITION_NULLFS`.
    public static var nullFileSystem: MountDisposition {
        MountDisposition(rawValue: ES_MOUNT_DISPOSITION_NULLFS.rawValue)
    }

    /// The system could not tell.
    ///
    /// The corresponding C constant is `ES_MOUNT_DISPOSITION_UNKNOWN`.
    public static var unknown: MountDisposition {
        MountDisposition(rawValue: ES_MOUNT_DISPOSITION_UNKNOWN.rawValue)
    }
}

extension Duration {
    init(_ time: timespec) {
        self = .seconds(time.tv_sec) + .nanoseconds(time.tv_nsec)
    }
}

/// The entries of `accessControlList` as text.
///
/// The functions of `sys/acl.h` may change the list they are given, and the
/// one in a message must not change, so they get a copy. The header asks for
/// this way of copying: `acl_dup` would read beyond the end.
func accessControlListDescription(_ accessControlList: acl_t?) -> String? {
    guard let accessControlList else {
        return nil
    }
    let byteCount = acl_size(accessControlList)
    guard byteCount > 0 else {
        return nil
    }
    return withUnsafeTemporaryAllocation(byteCount: byteCount, alignment: 16) { buffer in
        guard acl_copy_ext(buffer.baseAddress!, accessControlList, byteCount) == byteCount,
              let copy = acl_copy_int(buffer.baseAddress!)
        else {
            return nil
        }
        defer {
            acl_free(UnsafeMutableRawPointer(copy))
        }
        guard let text = acl_to_text(copy, nil) else {
            return nil
        }
        defer {
            acl_free(text)
        }
        return String(cString: text)
    }
}
