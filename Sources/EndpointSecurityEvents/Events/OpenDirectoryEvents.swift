internal import EndpointSecurity
public import System

/// A member is added to a group, even when it was one already.
///
/// The corresponding C type is `es_event_od_group_add_t`.
public struct OpenDirectoryGroupAddEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_od_group_add_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_od_group_add_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The process that asked for this, or `nil` when it has already exited.
    ///
    /// The corresponding C field is `instigator`.
    public var instigator: SecurityProcess? {
        event.optionalProcess { $0.pointee.instigator }
    }

    /// The audit token of the process that asked for this. Available
    /// since message version 8.
    ///
    /// The corresponding C field is `instigator_token`.
    public var instigatorAuditToken: AuditToken? {
        guard event.message.version >= 8 else {
            return nil
        }
        return AuditToken(rawValue: event.read { $0.pointee.instigator_token })
    }

    /// Zero when the operation succeeded, otherwise one of the constants of `odconstants.h`.
    ///
    /// The corresponding C field is `error_code`.
    public var errorCode: Int32 {
        event.read { $0.pointee.error_code }
    }

    /// The group.
    ///
    /// The corresponding C field is `group_name`.
    public var groupName: String {
        event.string { $0.pointee.group_name }
    }

    /// The member.
    ///
    /// The corresponding C field is `member`.
    public var member: DirectoryMember {
        DirectoryMember(event.read { $0.pointee.member.pointee })
    }

    /// The directory node that is changed, such as `/Local/Default`.
    ///
    /// The corresponding C field is `node_name`.
    public var nodeName: String {
        event.string { $0.pointee.node_name }
    }

    /// The path of the local database, for the node `/Local/Default`.
    ///
    /// The corresponding C field is `db_path`.
    public var databasePath: FilePath? {
        event.nonemptyString { $0.pointee.db_path }.map { FilePath($0) }
    }
}

/// A member is removed from a group, even when it was none.
///
/// The corresponding C type is `es_event_od_group_remove_t`.
public struct OpenDirectoryGroupRemoveEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_od_group_remove_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_od_group_remove_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The process that asked for this, or `nil` when it has already exited.
    ///
    /// The corresponding C field is `instigator`.
    public var instigator: SecurityProcess? {
        event.optionalProcess { $0.pointee.instigator }
    }

    /// The audit token of the process that asked for this. Available
    /// since message version 8.
    ///
    /// The corresponding C field is `instigator_token`.
    public var instigatorAuditToken: AuditToken? {
        guard event.message.version >= 8 else {
            return nil
        }
        return AuditToken(rawValue: event.read { $0.pointee.instigator_token })
    }

    /// Zero when the operation succeeded, otherwise one of the constants of `odconstants.h`.
    ///
    /// The corresponding C field is `error_code`.
    public var errorCode: Int32 {
        event.read { $0.pointee.error_code }
    }

    /// The group.
    ///
    /// The corresponding C field is `group_name`.
    public var groupName: String {
        event.string { $0.pointee.group_name }
    }

    /// The member.
    ///
    /// The corresponding C field is `member`.
    public var member: DirectoryMember {
        DirectoryMember(event.read { $0.pointee.member.pointee })
    }

    /// The directory node that is changed, such as `/Local/Default`.
    ///
    /// The corresponding C field is `node_name`.
    public var nodeName: String {
        event.string { $0.pointee.node_name }
    }

    /// The path of the local database, for the node `/Local/Default`.
    ///
    /// The corresponding C field is `db_path`.
    public var databasePath: FilePath? {
        event.nonemptyString { $0.pointee.db_path }.map { FilePath($0) }
    }
}

/// The members of a group are replaced.
///
/// The corresponding C type is `es_event_od_group_set_t`.
public struct OpenDirectoryGroupSetEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_od_group_set_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_od_group_set_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The process that asked for this, or `nil` when it has already exited.
    ///
    /// The corresponding C field is `instigator`.
    public var instigator: SecurityProcess? {
        event.optionalProcess { $0.pointee.instigator }
    }

    /// The audit token of the process that asked for this. Available
    /// since message version 8.
    ///
    /// The corresponding C field is `instigator_token`.
    public var instigatorAuditToken: AuditToken? {
        guard event.message.version >= 8 else {
            return nil
        }
        return AuditToken(rawValue: event.read { $0.pointee.instigator_token })
    }

    /// Zero when the operation succeeded, otherwise one of the constants of `odconstants.h`.
    ///
    /// The corresponding C field is `error_code`.
    public var errorCode: Int32 {
        event.read { $0.pointee.error_code }
    }

    /// The group.
    ///
    /// The corresponding C field is `group_name`.
    public var groupName: String {
        event.string { $0.pointee.group_name }
    }

    /// The new members.
    ///
    /// The corresponding C field is `members`.
    public var members: [DirectoryMember] {
        event.read { DirectoryMember.members($0.pointee.members.pointee) }
    }

    /// The directory node that is changed, such as `/Local/Default`.
    ///
    /// The corresponding C field is `node_name`.
    public var nodeName: String {
        event.string { $0.pointee.node_name }
    }

    /// The path of the local database, for the node `/Local/Default`.
    ///
    /// The corresponding C field is `db_path`.
    public var databasePath: FilePath? {
        event.nonemptyString { $0.pointee.db_path }.map { FilePath($0) }
    }
}

/// The password of an account is changed.
///
/// The corresponding C type is `es_event_od_modify_password_t`.
public struct OpenDirectoryModifyPasswordEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_od_modify_password_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_od_modify_password_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The process that asked for this, or `nil` when it has already exited.
    ///
    /// The corresponding C field is `instigator`.
    public var instigator: SecurityProcess? {
        event.optionalProcess { $0.pointee.instigator }
    }

    /// The audit token of the process that asked for this. Available
    /// since message version 8.
    ///
    /// The corresponding C field is `instigator_token`.
    public var instigatorAuditToken: AuditToken? {
        guard event.message.version >= 8 else {
            return nil
        }
        return AuditToken(rawValue: event.read { $0.pointee.instigator_token })
    }

    /// Zero when the operation succeeded, otherwise one of the constants of `odconstants.h`.
    ///
    /// The corresponding C field is `error_code`.
    public var errorCode: Int32 {
        event.read { $0.pointee.error_code }
    }

    /// The kind of account.
    ///
    /// The corresponding C field is `account_type`.
    public var accountType: DirectoryAccountType {
        DirectoryAccountType(rawValue: event.read { $0.pointee.account_type.rawValue })
    }

    /// The account.
    ///
    /// The corresponding C field is `account_name`.
    public var accountName: String {
        event.string { $0.pointee.account_name }
    }

    /// The directory node that is changed, such as `/Local/Default`.
    ///
    /// The corresponding C field is `node_name`.
    public var nodeName: String {
        event.string { $0.pointee.node_name }
    }

    /// The path of the local database, for the node `/Local/Default`.
    ///
    /// The corresponding C field is `db_path`.
    public var databasePath: FilePath? {
        event.nonemptyString { $0.pointee.db_path }.map { FilePath($0) }
    }
}

/// A user account is disabled.
///
/// The corresponding C type is `es_event_od_disable_user_t`.
public struct OpenDirectoryDisableUserEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_od_disable_user_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_od_disable_user_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The process that asked for this, or `nil` when it has already exited.
    ///
    /// The corresponding C field is `instigator`.
    public var instigator: SecurityProcess? {
        event.optionalProcess { $0.pointee.instigator }
    }

    /// The audit token of the process that asked for this. Available
    /// since message version 8.
    ///
    /// The corresponding C field is `instigator_token`.
    public var instigatorAuditToken: AuditToken? {
        guard event.message.version >= 8 else {
            return nil
        }
        return AuditToken(rawValue: event.read { $0.pointee.instigator_token })
    }

    /// Zero when the operation succeeded, otherwise one of the constants of `odconstants.h`.
    ///
    /// The corresponding C field is `error_code`.
    public var errorCode: Int32 {
        event.read { $0.pointee.error_code }
    }

    /// The user.
    ///
    /// The corresponding C field is `user_name`.
    public var userName: String {
        event.string { $0.pointee.user_name }
    }

    /// The directory node that is changed, such as `/Local/Default`.
    ///
    /// The corresponding C field is `node_name`.
    public var nodeName: String {
        event.string { $0.pointee.node_name }
    }

    /// The path of the local database, for the node `/Local/Default`.
    ///
    /// The corresponding C field is `db_path`.
    public var databasePath: FilePath? {
        event.nonemptyString { $0.pointee.db_path }.map { FilePath($0) }
    }
}

/// A user account is enabled.
///
/// The corresponding C type is `es_event_od_enable_user_t`.
public struct OpenDirectoryEnableUserEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_od_enable_user_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_od_enable_user_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The process that asked for this, or `nil` when it has already exited.
    ///
    /// The corresponding C field is `instigator`.
    public var instigator: SecurityProcess? {
        event.optionalProcess { $0.pointee.instigator }
    }

    /// The audit token of the process that asked for this. Available
    /// since message version 8.
    ///
    /// The corresponding C field is `instigator_token`.
    public var instigatorAuditToken: AuditToken? {
        guard event.message.version >= 8 else {
            return nil
        }
        return AuditToken(rawValue: event.read { $0.pointee.instigator_token })
    }

    /// Zero when the operation succeeded, otherwise one of the constants of `odconstants.h`.
    ///
    /// The corresponding C field is `error_code`.
    public var errorCode: Int32 {
        event.read { $0.pointee.error_code }
    }

    /// The user.
    ///
    /// The corresponding C field is `user_name`.
    public var userName: String {
        event.string { $0.pointee.user_name }
    }

    /// The directory node that is changed, such as `/Local/Default`.
    ///
    /// The corresponding C field is `node_name`.
    public var nodeName: String {
        event.string { $0.pointee.node_name }
    }

    /// The path of the local database, for the node `/Local/Default`.
    ///
    /// The corresponding C field is `db_path`.
    public var databasePath: FilePath? {
        event.nonemptyString { $0.pointee.db_path }.map { FilePath($0) }
    }
}

/// A value is added to an attribute of a directory record.
///
/// The corresponding C type is `es_event_od_attribute_value_add_t`.
public struct OpenDirectoryAttributeValueAddEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_od_attribute_value_add_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_od_attribute_value_add_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The process that asked for this, or `nil` when it has already exited.
    ///
    /// The corresponding C field is `instigator`.
    public var instigator: SecurityProcess? {
        event.optionalProcess { $0.pointee.instigator }
    }

    /// The audit token of the process that asked for this. Available
    /// since message version 8.
    ///
    /// The corresponding C field is `instigator_token`.
    public var instigatorAuditToken: AuditToken? {
        guard event.message.version >= 8 else {
            return nil
        }
        return AuditToken(rawValue: event.read { $0.pointee.instigator_token })
    }

    /// Zero when the operation succeeded, otherwise one of the constants of `odconstants.h`.
    ///
    /// The corresponding C field is `error_code`.
    public var errorCode: Int32 {
        event.read { $0.pointee.error_code }
    }

    /// The kind of record.
    ///
    /// The corresponding C field is `record_type`.
    public var recordType: DirectoryRecordType {
        DirectoryRecordType(rawValue: event.read { $0.pointee.record_type.rawValue })
    }

    /// The record.
    ///
    /// The corresponding C field is `record_name`.
    public var recordName: String {
        event.string { $0.pointee.record_name }
    }

    /// The attribute.
    ///
    /// The corresponding C field is `attribute_name`.
    public var attributeName: String {
        event.string { $0.pointee.attribute_name }
    }

    /// The value.
    ///
    /// The corresponding C field is `attribute_value`.
    public var attributeValue: String {
        event.string { $0.pointee.attribute_value }
    }

    /// The directory node that is changed, such as `/Local/Default`.
    ///
    /// The corresponding C field is `node_name`.
    public var nodeName: String {
        event.string { $0.pointee.node_name }
    }

    /// The path of the local database, for the node `/Local/Default`.
    ///
    /// The corresponding C field is `db_path`.
    public var databasePath: FilePath? {
        event.nonemptyString { $0.pointee.db_path }.map { FilePath($0) }
    }
}

/// A value is removed from an attribute of a directory record, even when it was
/// not there.
///
/// The corresponding C type is `es_event_od_attribute_value_remove_t`.
public struct OpenDirectoryAttributeValueRemoveEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_od_attribute_value_remove_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_od_attribute_value_remove_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The process that asked for this, or `nil` when it has already exited.
    ///
    /// The corresponding C field is `instigator`.
    public var instigator: SecurityProcess? {
        event.optionalProcess { $0.pointee.instigator }
    }

    /// The audit token of the process that asked for this. Available
    /// since message version 8.
    ///
    /// The corresponding C field is `instigator_token`.
    public var instigatorAuditToken: AuditToken? {
        guard event.message.version >= 8 else {
            return nil
        }
        return AuditToken(rawValue: event.read { $0.pointee.instigator_token })
    }

    /// Zero when the operation succeeded, otherwise one of the constants of `odconstants.h`.
    ///
    /// The corresponding C field is `error_code`.
    public var errorCode: Int32 {
        event.read { $0.pointee.error_code }
    }

    /// The kind of record.
    ///
    /// The corresponding C field is `record_type`.
    public var recordType: DirectoryRecordType {
        DirectoryRecordType(rawValue: event.read { $0.pointee.record_type.rawValue })
    }

    /// The record.
    ///
    /// The corresponding C field is `record_name`.
    public var recordName: String {
        event.string { $0.pointee.record_name }
    }

    /// The attribute.
    ///
    /// The corresponding C field is `attribute_name`.
    public var attributeName: String {
        event.string { $0.pointee.attribute_name }
    }

    /// The value.
    ///
    /// The corresponding C field is `attribute_value`.
    public var attributeValue: String {
        event.string { $0.pointee.attribute_value }
    }

    /// The directory node that is changed, such as `/Local/Default`.
    ///
    /// The corresponding C field is `node_name`.
    public var nodeName: String {
        event.string { $0.pointee.node_name }
    }

    /// The path of the local database, for the node `/Local/Default`.
    ///
    /// The corresponding C field is `db_path`.
    public var databasePath: FilePath? {
        event.nonemptyString { $0.pointee.db_path }.map { FilePath($0) }
    }
}

/// All values of an attribute of a directory record are replaced.
///
/// The corresponding C type is `es_event_od_attribute_set_t`.
public struct OpenDirectoryAttributeSetEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_od_attribute_set_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_od_attribute_set_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The process that asked for this, or `nil` when it has already exited.
    ///
    /// The corresponding C field is `instigator`.
    public var instigator: SecurityProcess? {
        event.optionalProcess { $0.pointee.instigator }
    }

    /// The audit token of the process that asked for this. Available
    /// since message version 8.
    ///
    /// The corresponding C field is `instigator_token`.
    public var instigatorAuditToken: AuditToken? {
        guard event.message.version >= 8 else {
            return nil
        }
        return AuditToken(rawValue: event.read { $0.pointee.instigator_token })
    }

    /// Zero when the operation succeeded, otherwise one of the constants of `odconstants.h`.
    ///
    /// The corresponding C field is `error_code`.
    public var errorCode: Int32 {
        event.read { $0.pointee.error_code }
    }

    /// The kind of record.
    ///
    /// The corresponding C field is `record_type`.
    public var recordType: DirectoryRecordType {
        DirectoryRecordType(rawValue: event.read { $0.pointee.record_type.rawValue })
    }

    /// The record.
    ///
    /// The corresponding C field is `record_name`.
    public var recordName: String {
        event.string { $0.pointee.record_name }
    }

    /// The attribute.
    ///
    /// The corresponding C field is `attribute_name`.
    public var attributeName: String {
        event.string { $0.pointee.attribute_name }
    }

    /// The new values, which can be none.
    ///
    /// The corresponding C field is `attribute_values`.
    public var attributeValues: [String] {
        event.strings(count: { $0.pointee.attribute_value_count }, { $0.pointee.attribute_values })
    }

    /// The directory node that is changed, such as `/Local/Default`.
    ///
    /// The corresponding C field is `node_name`.
    public var nodeName: String {
        event.string { $0.pointee.node_name }
    }

    /// The path of the local database, for the node `/Local/Default`.
    ///
    /// The corresponding C field is `db_path`.
    public var databasePath: FilePath? {
        event.nonemptyString { $0.pointee.db_path }.map { FilePath($0) }
    }
}

/// A user account is created.
///
/// The corresponding C type is `es_event_od_create_user_t`.
public struct OpenDirectoryCreateUserEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_od_create_user_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_od_create_user_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The process that asked for this, or `nil` when it has already exited.
    ///
    /// The corresponding C field is `instigator`.
    public var instigator: SecurityProcess? {
        event.optionalProcess { $0.pointee.instigator }
    }

    /// The audit token of the process that asked for this. Available
    /// since message version 8.
    ///
    /// The corresponding C field is `instigator_token`.
    public var instigatorAuditToken: AuditToken? {
        guard event.message.version >= 8 else {
            return nil
        }
        return AuditToken(rawValue: event.read { $0.pointee.instigator_token })
    }

    /// Zero when the operation succeeded, otherwise one of the constants of `odconstants.h`.
    ///
    /// The corresponding C field is `error_code`.
    public var errorCode: Int32 {
        event.read { $0.pointee.error_code }
    }

    /// The user.
    ///
    /// The corresponding C field is `user_name`.
    public var userName: String {
        event.string { $0.pointee.user_name }
    }

    /// The directory node that is changed, such as `/Local/Default`.
    ///
    /// The corresponding C field is `node_name`.
    public var nodeName: String {
        event.string { $0.pointee.node_name }
    }

    /// The path of the local database, for the node `/Local/Default`.
    ///
    /// The corresponding C field is `db_path`.
    public var databasePath: FilePath? {
        event.nonemptyString { $0.pointee.db_path }.map { FilePath($0) }
    }
}

/// A group is created.
///
/// The corresponding C type is `es_event_od_create_group_t`.
public struct OpenDirectoryCreateGroupEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_od_create_group_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_od_create_group_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The process that asked for this, or `nil` when it has already exited.
    ///
    /// The corresponding C field is `instigator`.
    public var instigator: SecurityProcess? {
        event.optionalProcess { $0.pointee.instigator }
    }

    /// The audit token of the process that asked for this. Available
    /// since message version 8.
    ///
    /// The corresponding C field is `instigator_token`.
    public var instigatorAuditToken: AuditToken? {
        guard event.message.version >= 8 else {
            return nil
        }
        return AuditToken(rawValue: event.read { $0.pointee.instigator_token })
    }

    /// Zero when the operation succeeded, otherwise one of the constants of `odconstants.h`.
    ///
    /// The corresponding C field is `error_code`.
    public var errorCode: Int32 {
        event.read { $0.pointee.error_code }
    }

    /// The group.
    ///
    /// The corresponding C field is `group_name`.
    public var groupName: String {
        event.string { $0.pointee.group_name }
    }

    /// The directory node that is changed, such as `/Local/Default`.
    ///
    /// The corresponding C field is `node_name`.
    public var nodeName: String {
        event.string { $0.pointee.node_name }
    }

    /// The path of the local database, for the node `/Local/Default`.
    ///
    /// The corresponding C field is `db_path`.
    public var databasePath: FilePath? {
        event.nonemptyString { $0.pointee.db_path }.map { FilePath($0) }
    }
}

/// A user account is deleted.
///
/// The corresponding C type is `es_event_od_delete_user_t`.
public struct OpenDirectoryDeleteUserEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_od_delete_user_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_od_delete_user_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The process that asked for this, or `nil` when it has already exited.
    ///
    /// The corresponding C field is `instigator`.
    public var instigator: SecurityProcess? {
        event.optionalProcess { $0.pointee.instigator }
    }

    /// The audit token of the process that asked for this. Available
    /// since message version 8.
    ///
    /// The corresponding C field is `instigator_token`.
    public var instigatorAuditToken: AuditToken? {
        guard event.message.version >= 8 else {
            return nil
        }
        return AuditToken(rawValue: event.read { $0.pointee.instigator_token })
    }

    /// Zero when the operation succeeded, otherwise one of the constants of `odconstants.h`.
    ///
    /// The corresponding C field is `error_code`.
    public var errorCode: Int32 {
        event.read { $0.pointee.error_code }
    }

    /// The user.
    ///
    /// The corresponding C field is `user_name`.
    public var userName: String {
        event.string { $0.pointee.user_name }
    }

    /// The directory node that is changed, such as `/Local/Default`.
    ///
    /// The corresponding C field is `node_name`.
    public var nodeName: String {
        event.string { $0.pointee.node_name }
    }

    /// The path of the local database, for the node `/Local/Default`.
    ///
    /// The corresponding C field is `db_path`.
    public var databasePath: FilePath? {
        event.nonemptyString { $0.pointee.db_path }.map { FilePath($0) }
    }
}

/// A group is deleted.
///
/// The corresponding C type is `es_event_od_delete_group_t`.
public struct OpenDirectoryDeleteGroupEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_od_delete_group_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_od_delete_group_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The process that asked for this, or `nil` when it has already exited.
    ///
    /// The corresponding C field is `instigator`.
    public var instigator: SecurityProcess? {
        event.optionalProcess { $0.pointee.instigator }
    }

    /// The audit token of the process that asked for this. Available
    /// since message version 8.
    ///
    /// The corresponding C field is `instigator_token`.
    public var instigatorAuditToken: AuditToken? {
        guard event.message.version >= 8 else {
            return nil
        }
        return AuditToken(rawValue: event.read { $0.pointee.instigator_token })
    }

    /// Zero when the operation succeeded, otherwise one of the constants of `odconstants.h`.
    ///
    /// The corresponding C field is `error_code`.
    public var errorCode: Int32 {
        event.read { $0.pointee.error_code }
    }

    /// The group.
    ///
    /// The corresponding C field is `group_name`.
    public var groupName: String {
        event.string { $0.pointee.group_name }
    }

    /// The directory node that is changed, such as `/Local/Default`.
    ///
    /// The corresponding C field is `node_name`.
    public var nodeName: String {
        event.string { $0.pointee.node_name }
    }

    /// The path of the local database, for the node `/Local/Default`.
    ///
    /// The corresponding C field is `db_path`.
    public var databasePath: FilePath? {
        event.nonemptyString { $0.pointee.db_path }.map { FilePath($0) }
    }
}
