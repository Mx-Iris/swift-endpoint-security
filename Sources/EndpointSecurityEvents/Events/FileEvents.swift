public import Darwin
internal import EndpointSecurity

/// A process opens a file.
///
/// The corresponding C type is `es_event_open_t`.
public struct OpenEvent: AuthorizableEvent {
    public typealias Decision = OpenAuthorizationDecision

    private let event: MessagePart<es_event_open_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_open_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The flags the file is opened with, in the form the kernel uses.
    ///
    /// The corresponding C field is `fflag`.
    public var flags: OpenFlags {
        OpenFlags(rawValue: UInt32(bitPattern: event.read { $0.pointee.fflag }))
    }

    /// The file.
    ///
    /// The corresponding C field is `file`.
    public var file: SecurityFile {
        event.file { $0.pointee.file }
    }
}

/// A process closes a file.
///
/// The corresponding C type is `es_event_close_t`.
public struct CloseEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_close_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_close_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// Whether system calls changed the file. Changes through mapped memory do
    /// not count; see ``wasMappedWritable``.
    ///
    /// The corresponding C field is `modified`.
    public var isModified: Bool {
        event.read { $0.pointee.modified }
    }

    /// The file.
    ///
    /// The corresponding C field is `target`.
    public var target: SecurityFile {
        event.file { $0.pointee.target }
    }

    /// Whether the file was ever mapped into memory for writing, which does not
    /// mean that anything was written. Available
    /// since message version 6.
    ///
    /// The corresponding C field is `was_mapped_writable`.
    public var wasMappedWritable: Bool? {
        guard event.message.version >= 6 else {
            return nil
        }
        return event.read { $0.pointee.was_mapped_writable }
    }
}

/// A process creates a file, a directory or another file system object. One
/// call can be reported more than once.
///
/// The corresponding C type is `es_event_create_t`.
public struct CreateEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_create_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_create_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// Where the file is created.
    ///
    /// The corresponding C fields are `destination_type` and `destination`.
    public var destination: FileDestination {
        event.read { pointer in
            if pointer.pointee.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE {
                .existing(event.file { $0.pointee.destination.existing_file })
            } else {
                .new(
                    directory: event.file { $0.pointee.destination.new_path.dir },
                    name: String(pointer.pointee.destination.new_path.filename)
                )
            }
        }
    }

    /// The permissions the object is created with, or `nil` when it exists
    /// already and has them in its status.
    ///
    /// The corresponding C field is `destination.new_path.mode`.
    public var mode: mode_t? {
        event.read { event in
            event.pointee.destination_type == ES_DESTINATION_TYPE_NEW_PATH ? event.pointee.destination.new_path.mode : nil
        }
    }

    /// The access control list the object is created with, as text, or `nil`
    /// without one. Available since message version 2.
    ///
    /// The corresponding C field is `acl`.
    public var accessControlListText: String? {
        guard event.message.version >= 2 else {
            return nil
        }
        return event.read { accessControlListDescription($0.pointee.acl) }
    }
}

/// A process writes to a file.
///
/// The corresponding C type is `es_event_write_t`.
public struct WriteEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_write_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_write_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The file.
    ///
    /// The corresponding C field is `target`.
    public var target: SecurityFile {
        event.file { $0.pointee.target }
    }
}

/// A process changes the size of a file.
///
/// The corresponding C type is `es_event_truncate_t`.
public struct TruncateEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_truncate_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_truncate_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The file.
    ///
    /// The corresponding C field is `target`.
    public var target: SecurityFile {
        event.file { $0.pointee.target }
    }
}

/// A process renames or moves a file. One call can be reported more than once.
///
/// The corresponding C type is `es_event_rename_t`.
public struct RenameEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_rename_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_rename_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The file under its old name.
    ///
    /// The corresponding C field is `source`.
    public var source: SecurityFile {
        event.file { $0.pointee.source }
    }

    /// Where the file ends up.
    ///
    /// The corresponding C fields are `destination_type` and `destination`.
    public var destination: FileDestination {
        event.read { pointer in
            if pointer.pointee.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE {
                .existing(event.file { $0.pointee.destination.existing_file })
            } else {
                .new(
                    directory: event.file { $0.pointee.destination.new_path.dir },
                    name: String(pointer.pointee.destination.new_path.filename)
                )
            }
        }
    }
}

/// A process deletes a file. One call can be reported more than once.
///
/// The corresponding C type is `es_event_unlink_t`.
public struct UnlinkEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_unlink_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_unlink_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The file that is deleted.
    ///
    /// The corresponding C field is `target`.
    public var target: SecurityFile {
        event.file { $0.pointee.target }
    }

    /// The directory the file is in.
    ///
    /// The corresponding C field is `parent_dir`.
    public var parentDirectory: SecurityFile {
        event.file { $0.pointee.parent_dir }
    }
}

/// A process creates a hard link.
///
/// The corresponding C type is `es_event_link_t`.
public struct LinkEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_link_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_link_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The file that gets another name.
    ///
    /// The corresponding C field is `source`.
    public var source: SecurityFile {
        event.file { $0.pointee.source }
    }

    /// The directory of the new name.
    ///
    /// The corresponding C field is `target_dir`.
    public var targetDirectory: SecurityFile {
        event.file { $0.pointee.target_dir }
    }

    /// The new name.
    ///
    /// The corresponding C field is `target_filename`.
    public var targetName: String {
        event.string { $0.pointee.target_filename }
    }
}

/// A process clones a file, so that both copies share their storage.
///
/// The corresponding C type is `es_event_clone_t`.
public struct CloneEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_clone_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_clone_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The file that is cloned.
    ///
    /// The corresponding C field is `source`.
    public var source: SecurityFile {
        event.file { $0.pointee.source }
    }

    /// The directory of the clone.
    ///
    /// The corresponding C field is `target_dir`.
    public var targetDirectory: SecurityFile {
        event.file { $0.pointee.target_dir }
    }

    /// The name of the clone.
    ///
    /// The corresponding C field is `target_name`.
    public var targetName: String {
        event.string { $0.pointee.target_name }
    }
}

/// A process calls the `copyfile` system call, which is not the library function
/// of the same name.
///
/// The corresponding C type is `es_event_copyfile_t`.
public struct CopyfileEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_copyfile_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_copyfile_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The file that is copied.
    ///
    /// The corresponding C field is `source`.
    public var source: SecurityFile {
        event.file { $0.pointee.source }
    }

    /// The file that is overwritten, if there is one.
    ///
    /// The corresponding C field is `target_file`.
    public var existingTarget: SecurityFile? {
        event.optionalFile { $0.pointee.target_file }
    }

    /// The directory of the copy.
    ///
    /// The corresponding C field is `target_dir`.
    public var targetDirectory: SecurityFile {
        event.file { $0.pointee.target_dir }
    }

    /// The name of the copy.
    ///
    /// The corresponding C field is `target_name`.
    public var targetName: String {
        event.string { $0.pointee.target_name }
    }

    /// The mode argument of the call.
    ///
    /// The corresponding C field is `mode`.
    public var mode: mode_t {
        event.read { $0.pointee.mode }
    }

    /// The flags argument of the call.
    ///
    /// The corresponding C field is `flags`.
    public var flags: Int32 {
        event.read { $0.pointee.flags }
    }
}

/// A process swaps the contents of two files.
///
/// The corresponding C type is `es_event_exchangedata_t`.
public struct ExchangedataEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_exchangedata_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_exchangedata_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The first file.
    ///
    /// The corresponding C field is `file1`.
    public var firstFile: SecurityFile {
        event.file { $0.pointee.file1 }
    }

    /// The second file.
    ///
    /// The corresponding C field is `file2`.
    public var secondFile: SecurityFile {
        event.file { $0.pointee.file2 }
    }
}

/// A process looks up a path.
///
/// The corresponding C type is `es_event_lookup_t`.
public struct LookupEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_lookup_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_lookup_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The directory the lookup starts in.
    ///
    /// The corresponding C field is `source_dir`.
    public var sourceDirectory: SecurityFile {
        event.file { $0.pointee.source_dir }
    }

    /// The path relative to ``sourceDirectory``, as the process passed it. This
    /// is text because `FilePath` drops a slash at the end, which decides
    /// whether a symbolic link is followed.
    ///
    /// The corresponding C field is `relative_target`.
    public var relativeTarget: String {
        event.string { $0.pointee.relative_target }
    }
}

/// A process lists a directory.
///
/// The corresponding C type is `es_event_readdir_t`.
public struct ReaddirEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_readdir_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_readdir_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The directory.
    ///
    /// The corresponding C field is `target`.
    public var target: SecurityFile {
        event.file { $0.pointee.target }
    }
}

/// A process resolves a symbolic link, by itself or while it looks up a path.
///
/// The corresponding C type is `es_event_readlink_t`.
public struct ReadlinkEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_readlink_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_readlink_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The symbolic link.
    ///
    /// The corresponding C field is `source`.
    public var source: SecurityFile {
        event.file { $0.pointee.source }
    }
}

/// A process asks for the status of a file.
///
/// The corresponding C type is `es_event_stat_t`.
public struct StatEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_stat_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_stat_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The file.
    ///
    /// The corresponding C field is `target`.
    public var target: SecurityFile {
        event.file { $0.pointee.target }
    }
}

/// A process asks whether it may access a file.
///
/// The corresponding C type is `es_event_access_t`.
public struct AccessEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_access_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_access_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The access in question, made of `R_OK`, `W_OK` and `X_OK`.
    ///
    /// The corresponding C field is `mode`.
    public var mode: Int32 {
        event.read { $0.pointee.mode }
    }

    /// The file.
    ///
    /// The corresponding C field is `target`.
    public var target: SecurityFile {
        event.file { $0.pointee.target }
    }
}

/// A process changes its working directory.
///
/// The corresponding C type is `es_event_chdir_t`.
public struct ChdirEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_chdir_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_chdir_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The new working directory.
    ///
    /// The corresponding C field is `target`.
    public var target: SecurityFile {
        event.file { $0.pointee.target }
    }
}

/// A process changes its root directory.
///
/// The corresponding C type is `es_event_chroot_t`.
public struct ChrootEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_chroot_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_chroot_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The new root directory.
    ///
    /// The corresponding C field is `target`.
    public var target: SecurityFile {
        event.file { $0.pointee.target }
    }
}

/// A process duplicates a file descriptor.
///
/// The corresponding C type is `es_event_dup_t`.
public struct DupEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_dup_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_dup_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The file the descriptor refers to.
    ///
    /// The corresponding C field is `target`.
    public var target: SecurityFile {
        event.file { $0.pointee.target }
    }
}

/// A process calls `fcntl`.
///
/// The corresponding C type is `es_event_fcntl_t`.
public struct FcntlEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_fcntl_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_fcntl_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The file the descriptor refers to.
    ///
    /// The corresponding C field is `target`.
    public var target: SecurityFile {
        event.file { $0.pointee.target }
    }

    /// The command, one of the `F_` constants.
    ///
    /// The corresponding C field is `cmd`.
    public var command: Int32 {
        event.read { $0.pointee.cmd }
    }
}

/// A process maps a file into memory.
///
/// The corresponding C type is `es_event_mmap_t`.
public struct MmapEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_mmap_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_mmap_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The access to the memory, made of `PROT_READ`, `PROT_WRITE` and
    /// `PROT_EXEC`.
    ///
    /// The corresponding C field is `protection`.
    public var protection: Int32 {
        event.read { $0.pointee.protection }
    }

    /// The most access the memory can be given later, as far as it is decided at
    /// this point.
    ///
    /// The corresponding C field is `max_protection`.
    public var maximumProtection: Int32 {
        event.read { $0.pointee.max_protection }
    }

    /// The flags argument of the call, made of the `MAP_` constants.
    ///
    /// The corresponding C field is `flags`.
    public var flags: Int32 {
        event.read { $0.pointee.flags }
    }

    /// The position in the file where the mapping begins.
    ///
    /// The corresponding C field is `file_pos`.
    public var filePosition: UInt64 {
        event.read { $0.pointee.file_pos }
    }

    /// The file.
    ///
    /// The corresponding C field is `source`.
    public var source: SecurityFile {
        event.file { $0.pointee.source }
    }
}

/// A process changes the access to a part of its memory.
///
/// The corresponding C type is `es_event_mprotect_t`.
public struct MprotectEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_mprotect_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_mprotect_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The new access, made of `PROT_READ`, `PROT_WRITE` and `PROT_EXEC`.
    ///
    /// The corresponding C field is `protection`.
    public var protection: Int32 {
        event.read { $0.pointee.protection }
    }

    /// The address where the memory begins.
    ///
    /// The corresponding C field is `address`.
    public var address: UInt64 {
        event.read { $0.pointee.address }
    }

    /// The size of the memory in bytes.
    ///
    /// The corresponding C field is `size`.
    public var byteCount: UInt64 {
        event.read { $0.pointee.size }
    }
}

/// A process asks for the path of a file by its number.
///
/// The corresponding C type is `es_event_fsgetpath_t`.
public struct FsgetpathEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_fsgetpath_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_fsgetpath_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The file.
    ///
    /// The corresponding C field is `target`.
    public var target: SecurityFile {
        event.file { $0.pointee.target }
    }
}

/// A process searches a volume.
///
/// The corresponding C type is `es_event_searchfs_t`.
public struct SearchfsEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_searchfs_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_searchfs_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The attributes the search looks at.
    ///
    /// The corresponding C field is `attrlist`.
    public var attributes: attrlist {
        event.read { $0.pointee.attrlist }
    }

    /// The volume.
    ///
    /// The corresponding C field is `target`.
    public var target: SecurityFile {
        event.file { $0.pointee.target }
    }
}
