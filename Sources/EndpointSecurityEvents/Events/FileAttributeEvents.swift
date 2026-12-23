public import Darwin
internal import EndpointSecurity

/// A process reads attributes of a file with `getattrlist`.
///
/// The corresponding C type is `es_event_getattrlist_t`.
public struct GetattrlistEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_getattrlist_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_getattrlist_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The attributes that are read.
    ///
    /// The corresponding C field is `attrlist`.
    public var attributes: attrlist {
        event.read { $0.pointee.attrlist }
    }

    /// The file.
    ///
    /// The corresponding C field is `target`.
    public var target: SecurityFile {
        event.file { $0.pointee.target }
    }
}

/// A process changes attributes of a file with `setattrlist`.
///
/// The corresponding C type is `es_event_setattrlist_t`.
public struct SetattrlistEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_setattrlist_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_setattrlist_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The attributes that are changed.
    ///
    /// The corresponding C field is `attrlist`.
    public var attributes: attrlist {
        event.read { $0.pointee.attrlist }
    }

    /// The file.
    ///
    /// The corresponding C field is `target`.
    public var target: SecurityFile {
        event.file { $0.pointee.target }
    }
}

/// A process reads an extended attribute.
///
/// The corresponding C type is `es_event_getextattr_t`.
public struct GetExtendedAttributeEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_getextattr_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_getextattr_t.self, if: Self.identity) else {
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

    /// The name of the attribute.
    ///
    /// The corresponding C field is `extattr`.
    public var attributeName: String {
        event.string { $0.pointee.extattr }
    }
}

/// A process sets an extended attribute.
///
/// The corresponding C type is `es_event_setextattr_t`.
public struct SetExtendedAttributeEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_setextattr_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_setextattr_t.self, if: Self.identity) else {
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

    /// The name of the attribute.
    ///
    /// The corresponding C field is `extattr`.
    public var attributeName: String {
        event.string { $0.pointee.extattr }
    }
}

/// A process lists the extended attributes of a file.
///
/// The corresponding C type is `es_event_listextattr_t`.
public struct ListExtendedAttributesEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_listextattr_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_listextattr_t.self, if: Self.identity) else {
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

/// A process deletes an extended attribute.
///
/// The corresponding C type is `es_event_deleteextattr_t`.
public struct DeleteExtendedAttributeEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_deleteextattr_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_deleteextattr_t.self, if: Self.identity) else {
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

    /// The name of the attribute.
    ///
    /// The corresponding C field is `extattr`.
    public var attributeName: String {
        event.string { $0.pointee.extattr }
    }
}

/// A process changes the flags of a file, such as `UF_HIDDEN`.
///
/// The corresponding C type is `es_event_setflags_t`.
public struct SetFlagsEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_setflags_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_setflags_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The new flags. The status of ``target`` has the old ones.
    ///
    /// The corresponding C field is `flags`.
    public var flags: UInt32 {
        event.read { $0.pointee.flags }
    }

    /// The file.
    ///
    /// The corresponding C field is `target`.
    public var target: SecurityFile {
        event.file { $0.pointee.target }
    }
}

/// A process changes the permissions of a file.
///
/// The corresponding C type is `es_event_setmode_t`.
public struct SetModeEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_setmode_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_setmode_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The new mode. The status of ``target`` has the old one.
    ///
    /// The corresponding C field is `mode`.
    public var mode: mode_t {
        event.read { $0.pointee.mode }
    }

    /// The file.
    ///
    /// The corresponding C field is `target`.
    public var target: SecurityFile {
        event.file { $0.pointee.target }
    }
}

/// A process changes the owner of a file.
///
/// The corresponding C type is `es_event_setowner_t`.
public struct SetOwnerEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_setowner_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_setowner_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The new owner. The status of ``target`` has the old one.
    ///
    /// The corresponding C field is `uid`.
    public var userIdentifier: UserIdentifier {
        UserIdentifier(rawValue: event.read { $0.pointee.uid })
    }

    /// The new group. The status of ``target`` has the old one.
    ///
    /// The corresponding C field is `gid`.
    public var groupIdentifier: GroupIdentifier {
        GroupIdentifier(rawValue: event.read { $0.pointee.gid })
    }

    /// The file.
    ///
    /// The corresponding C field is `target`.
    public var target: SecurityFile {
        event.file { $0.pointee.target }
    }
}

/// A process sets or clears the access control list of a file.
///
/// The corresponding C type is `es_event_setacl_t`.
public struct SetAccessControlListEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_setacl_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_setacl_t.self, if: Self.identity) else {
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

    /// The new access control list as text, or `nil` when it is cleared.
    ///
    /// The corresponding C field is `acl`.
    public var accessControlListText: String? {
        event.read { event in
            event.pointee.set_or_clear == ES_SET ? accessControlListDescription(event.pointee.acl.set) : nil
        }
    }
}

/// A process changes the times of a file.
///
/// The corresponding C type is `es_event_utimes_t`.
public struct UtimesEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_utimes_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_utimes_t.self, if: Self.identity) else {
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

    /// The new time of the last access, since the Unix epoch.
    ///
    /// The corresponding C field is `atime`.
    public var accessTime: Duration {
        Duration(event.read { $0.pointee.atime })
    }

    /// The new time of the last modification, since the Unix epoch.
    ///
    /// The corresponding C field is `mtime`.
    public var modificationTime: Duration {
        Duration(event.read { $0.pointee.mtime })
    }
}
