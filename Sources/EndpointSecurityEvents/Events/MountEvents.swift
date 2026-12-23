internal import EndpointSecurity

/// A process mounts a file system.
///
/// The corresponding C type is `es_event_mount_t`.
public struct MountEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_mount_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_mount_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The file system, with its mount point and its source.
    ///
    /// The corresponding C field is `statfs`.
    public var fileSystem: MountedFileSystem {
        MountedFileSystem(event.read { $0.pointee.statfs.pointee })
    }

    /// Where the file system is stored. Available
    /// since message version 8.
    ///
    /// The corresponding C field is `disposition`.
    public var disposition: MountDisposition? {
        guard event.message.version >= 8 else {
            return nil
        }
        return MountDisposition(rawValue: event.read { $0.pointee.disposition.rawValue })
    }
}

/// A process unmounts a file system.
///
/// The corresponding C type is `es_event_unmount_t`.
public struct UnmountEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_unmount_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_unmount_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The file system, with its mount point and its source.
    ///
    /// The corresponding C field is `statfs`.
    public var fileSystem: MountedFileSystem {
        MountedFileSystem(event.read { $0.pointee.statfs.pointee })
    }
}

/// A process mounts a file system again with other options.
///
/// The corresponding C type is `es_event_remount_t`.
public struct RemountEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_remount_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_remount_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The file system, with its mount point and its source.
    ///
    /// The corresponding C field is `statfs`.
    public var fileSystem: MountedFileSystem {
        MountedFileSystem(event.read { $0.pointee.statfs.pointee })
    }

    /// The new flags, made of the `MNT_` constants. Available
    /// since message version 8.
    ///
    /// The corresponding C field is `remount_flags`.
    public var remountFlags: UInt64? {
        guard event.message.version >= 8 else {
            return nil
        }
        return event.read { $0.pointee.remount_flags }
    }

    /// Where the file system is stored. Available
    /// since message version 8.
    ///
    /// The corresponding C field is `disposition`.
    public var disposition: MountDisposition? {
        guard event.message.version >= 8 else {
            return nil
        }
        return MountDisposition(rawValue: event.read { $0.pointee.disposition.rawValue })
    }
}
