internal import Darwin
internal import EndpointSecurity

/// A program that starts by itself: a login item, launch agent or launch
/// daemon.
///
/// The corresponding C type is `es_btm_launch_item_t`.
public struct LaunchItem: Hashable, Sendable {
    /// The kind of item.
    public var type: LaunchItemType

    /// Whether the item is only a property list, without an app that
    /// registered it.
    public var isLegacy: Bool

    /// Whether an organization manages the item.
    public var isManaged: Bool

    /// The user the item runs for.
    public var userIdentifier: UserIdentifier

    /// The URL of the item.
    public var url: String

    /// The URL of the app the item belongs to, if any.
    public var appURL: String?

    /// Creates an item.
    public init(
        type: LaunchItemType, isLegacy: Bool, isManaged: Bool, userIdentifier: UserIdentifier, url: String,
        appURL: String?
    ) {
        self.type = type
        self.isLegacy = isLegacy
        self.isManaged = isManaged
        self.userIdentifier = userIdentifier
        self.url = url
        self.appURL = appURL
    }

    init(_ item: es_btm_launch_item_t) {
        self.init(
            type: LaunchItemType(rawValue: item.item_type.rawValue),
            isLegacy: item.legacy,
            isManaged: item.managed,
            userIdentifier: UserIdentifier(rawValue: item.uid),
            url: String(item.item_url),
            appURL: item.app_url.length == 0 ? nil : String(item.app_url)
        )
    }
}

/// A kind of program that starts by itself.
///
/// The corresponding C type is `es_btm_item_type_t`.
public struct LaunchItemType: RawRepresentable, Hashable, Sendable {
    public var rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    /// An item the user added.
    ///
    /// The corresponding C constant is `ES_BTM_ITEM_TYPE_USER_ITEM`.
    public static var userItem: LaunchItemType {
        LaunchItemType(rawValue: ES_BTM_ITEM_TYPE_USER_ITEM.rawValue)
    }

    /// An app.
    ///
    /// The corresponding C constant is `ES_BTM_ITEM_TYPE_APP`.
    public static var app: LaunchItemType {
        LaunchItemType(rawValue: ES_BTM_ITEM_TYPE_APP.rawValue)
    }

    /// A login item.
    ///
    /// The corresponding C constant is `ES_BTM_ITEM_TYPE_LOGIN_ITEM`.
    public static var loginItem: LaunchItemType {
        LaunchItemType(rawValue: ES_BTM_ITEM_TYPE_LOGIN_ITEM.rawValue)
    }

    /// A launch agent.
    ///
    /// The corresponding C constant is `ES_BTM_ITEM_TYPE_AGENT`.
    public static var agent: LaunchItemType {
        LaunchItemType(rawValue: ES_BTM_ITEM_TYPE_AGENT.rawValue)
    }

    /// A launch daemon.
    ///
    /// The corresponding C constant is `ES_BTM_ITEM_TYPE_DAEMON`.
    public static var daemon: LaunchItemType {
        LaunchItemType(rawValue: ES_BTM_ITEM_TYPE_DAEMON.rawValue)
    }
}

/// A configuration profile.
///
/// The corresponding C type is `es_profile_t`.
public struct ConfigurationProfile: Hashable, Sendable {
    /// The identifier.
    public var identifier: String

    /// The UUID.
    public var uuid: String

    /// Who installed the profile.
    public var source: ConfigurationProfileSource

    /// The organization that made the profile.
    public var organization: String

    /// The name shown to the user.
    public var displayName: String

    /// Whom the profile applies to.
    public var scope: String

    /// Creates a profile.
    public init(
        identifier: String, uuid: String, source: ConfigurationProfileSource, organization: String,
        displayName: String, scope: String
    ) {
        self.identifier = identifier
        self.uuid = uuid
        self.source = source
        self.organization = organization
        self.displayName = displayName
        self.scope = scope
    }

    init(_ profile: es_profile_t) {
        self.init(
            identifier: String(profile.identifier),
            uuid: String(profile.uuid),
            source: ConfigurationProfileSource(rawValue: profile.install_source.rawValue),
            organization: String(profile.organization),
            displayName: String(profile.display_name),
            scope: String(profile.scope)
        )
    }
}

/// Who installed a configuration profile.
///
/// The corresponding C type is `es_profile_source_t`.
public struct ConfigurationProfileSource: RawRepresentable, Hashable, Sendable {
    public var rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    /// The organization that manages the Mac.
    ///
    /// The corresponding C constant is `ES_PROFILE_SOURCE_MANAGED`.
    public static var managed: ConfigurationProfileSource {
        ConfigurationProfileSource(rawValue: ES_PROFILE_SOURCE_MANAGED.rawValue)
    }

    /// Somebody by hand.
    ///
    /// The corresponding C constant is `ES_PROFILE_SOURCE_INSTALL`.
    public static var manual: ConfigurationProfileSource {
        ConfigurationProfileSource(rawValue: ES_PROFILE_SOURCE_INSTALL.rawValue)
    }
}

/// The signature of a file.
///
/// The corresponding C type is `es_signed_file_info_t`.
public struct SignedFileInformation: Hashable, Sendable {
    /// The first 20 bytes of the hash of the code directory.
    public var codeDirectoryHash: [UInt8]

    /// The signing identifier.
    public var signingIdentifier: String

    /// The identifier of the developer team, or `nil` without one.
    public var teamIdentifier: String?

    init(_ information: es_signed_file_info_t) {
        codeDirectoryHash = withUnsafeBytes(of: information.cdhash) { Array($0) }
        signingIdentifier = String(information.signing_id)
        teamIdentifier = information.team_id.length == 0 ? nil : String(information.team_id)
    }
}

/// A member of a group in a directory.
///
/// The corresponding C type is `es_od_member_id_t`.
public enum DirectoryMember: Hashable, Sendable {
    /// A user, by name.
    case userName(String)

    /// A user, by the 16 bytes of a UUID.
    case userUUID([UInt8])

    /// Another group, by the 16 bytes of a UUID.
    case groupUUID([UInt8])

    init(_ member: es_od_member_id_t) {
        self = if member.member_type == ES_OD_MEMBER_TYPE_USER_NAME {
            .userName(String(member.member_value.name))
        } else {
            Self.member(member.member_type, withUnsafeBytes(of: member.member_value.uuid) { Array($0) })
        }
    }

    static func members(_ list: es_od_member_id_array_t) -> [DirectoryMember] {
        guard list.member_count > 0 else {
            return []
        }
        return if list.member_type == ES_OD_MEMBER_TYPE_USER_NAME {
            UnsafeBufferPointer(start: list.member_array.names, count: list.member_count)
                .map { .userName(String($0)) }
        } else {
            UnsafeBufferPointer(start: list.member_array.uuids, count: list.member_count).map { uuid in
                member(list.member_type, withUnsafeBytes(of: uuid) { Array($0) })
            }
        }
    }

    private static func member(_ type: es_od_member_type_t, _ uuid: [UInt8]) -> DirectoryMember {
        type == ES_OD_MEMBER_TYPE_GROUP_UUID ? .groupUUID(uuid) : .userUUID(uuid)
    }
}

/// A kind of account in a directory.
///
/// The corresponding C type is `es_od_account_type_t`.
public struct DirectoryAccountType: RawRepresentable, Hashable, Sendable {
    public var rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    /// A user.
    ///
    /// The corresponding C constant is `ES_OD_ACCOUNT_TYPE_USER`.
    public static var user: DirectoryAccountType {
        DirectoryAccountType(rawValue: ES_OD_ACCOUNT_TYPE_USER.rawValue)
    }

    /// A computer.
    ///
    /// The corresponding C constant is `ES_OD_ACCOUNT_TYPE_COMPUTER`.
    public static var computer: DirectoryAccountType {
        DirectoryAccountType(rawValue: ES_OD_ACCOUNT_TYPE_COMPUTER.rawValue)
    }
}

/// A kind of record in a directory.
///
/// The corresponding C type is `es_od_record_type_t`.
public struct DirectoryRecordType: RawRepresentable, Hashable, Sendable {
    public var rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    /// A user.
    ///
    /// The corresponding C constant is `ES_OD_RECORD_TYPE_USER`.
    public static var user: DirectoryRecordType {
        DirectoryRecordType(rawValue: ES_OD_RECORD_TYPE_USER.rawValue)
    }

    /// A group.
    ///
    /// The corresponding C constant is `ES_OD_RECORD_TYPE_GROUP`.
    public static var group: DirectoryRecordType {
        DirectoryRecordType(rawValue: ES_OD_RECORD_TYPE_GROUP.rawValue)
    }
}
