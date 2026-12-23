internal import EndpointSecurity
public import System

/// Somebody proves who they are, or fails to.
///
/// The corresponding C type is `es_event_authentication_t`.
public struct AuthenticationEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_authentication_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_authentication_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// Whether the proof was accepted.
    ///
    /// The corresponding C field is `success`.
    public var isSuccessful: Bool {
        event.read { $0.pointee.success }
    }

    /// How somebody proved who they are.
    ///
    /// The corresponding C fields are `type` and `data`.
    public var method: AuthenticationMethod {
        event.read { pointer in
            switch pointer.pointee.type {
            case ES_AUTHENTICATION_TYPE_OD:
                .openDirectory(OpenDirectoryAuthentication(event.part { $0.pointee.data.od }))
            case ES_AUTHENTICATION_TYPE_TOUCHID:
                .touchID(TouchIDAuthentication(event.part { $0.pointee.data.touchid }))
            case ES_AUTHENTICATION_TYPE_TOKEN:
                .token(TokenAuthentication(event.part { $0.pointee.data.token }))
            case ES_AUTHENTICATION_TYPE_AUTO_UNLOCK:
                .autoUnlock(AutoUnlockAuthentication(event.part { $0.pointee.data.auto_unlock }))
            default:
                .unknown(pointer.pointee.type.rawValue)
            }
        }
    }
}

/// How somebody proved who they are.
///
/// macOS adds methods, and this library adds cases for them in minor versions.
/// Always write a `default` case.
///
/// The corresponding C type is `es_authentication_type_t`.
#if hasAttribute(nonexhaustive)
@nonexhaustive
#endif
public enum AuthenticationMethod: Sendable {
    /// With a password that a directory checked.
    case openDirectory(OpenDirectoryAuthentication)

    /// With Touch ID.
    case touchID(TouchIDAuthentication)

    /// With a smart card or another cryptographic token.
    case token(TokenAuthentication)

    /// With an Apple Watch.
    case autoUnlock(AutoUnlockAuthentication)

    /// In a way this version of the library does not know.
    case unknown(UInt32)
}

/// A password that a directory checked.
///
/// The corresponding C type is `es_event_authentication_od_t`.
public struct OpenDirectoryAuthentication: Sendable {
    private let event: MessagePart<es_event_authentication_od_t>

    init(_ event: MessagePart<es_event_authentication_od_t>) {
        self.event = event
    }

    /// The process that asked for the proof, or `nil` when it has already
    /// exited.
    ///
    /// The corresponding C field is `instigator`.
    public var instigator: SecurityProcess? {
        event.optionalProcess { $0.pointee.instigator }
    }

    /// The audit token of the process that asked for the proof. Available
    /// since message version 8.
    ///
    /// The corresponding C field is `instigator_token`.
    public var instigatorAuditToken: AuditToken? {
        guard event.message.version >= 8 else {
            return nil
        }
        return AuditToken(rawValue: event.read { $0.pointee.instigator_token })
    }

    /// The kind of record, such as `Users`.
    ///
    /// The corresponding C field is `record_type`.
    public var recordType: String {
        event.string { $0.pointee.record_type }
    }

    /// The name of the record, such as the user name.
    ///
    /// The corresponding C field is `record_name`.
    public var recordName: String {
        event.string { $0.pointee.record_name }
    }

    /// The directory node, such as `/Local/Default`.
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

/// A finger on the Touch ID sensor.
///
/// The corresponding C type is `es_event_authentication_touchid_t`.
public struct TouchIDAuthentication: Sendable {
    private let event: MessagePart<es_event_authentication_touchid_t>

    init(_ event: MessagePart<es_event_authentication_touchid_t>) {
        self.event = event
    }

    /// The process that asked for the proof, or `nil` when it has already
    /// exited.
    ///
    /// The corresponding C field is `instigator`.
    public var instigator: SecurityProcess? {
        event.optionalProcess { $0.pointee.instigator }
    }

    /// The audit token of the process that asked for the proof. Available
    /// since message version 8.
    ///
    /// The corresponding C field is `instigator_token`.
    public var instigatorAuditToken: AuditToken? {
        guard event.message.version >= 8 else {
            return nil
        }
        return AuditToken(rawValue: event.read { $0.pointee.instigator_token })
    }

    /// What the sensor was asked.
    ///
    /// The corresponding C field is `touchid_mode`.
    public var mode: TouchIDMode {
        TouchIDMode(rawValue: event.read { $0.pointee.touchid_mode.rawValue })
    }

    /// The user the finger belongs to, or `nil` when it was not recognized.
    ///
    /// The corresponding C field is `uid`.
    public var userIdentifier: UserIdentifier? {
        event.read { $0.pointee.has_uid ? UserIdentifier(rawValue: $0.pointee.uid.uid) : nil }
    }
}

/// What the Touch ID sensor was asked.
///
/// The corresponding C type is `es_touchid_mode_t`.
public struct TouchIDMode: RawRepresentable, Hashable, Sendable {
    public var rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    /// Whether the finger belongs to a certain user.
    ///
    /// The corresponding C constant is `ES_TOUCHID_MODE_VERIFICATION`.
    public static var verification: TouchIDMode {
        TouchIDMode(rawValue: ES_TOUCHID_MODE_VERIFICATION.rawValue)
    }

    /// Whose finger it is.
    ///
    /// The corresponding C constant is `ES_TOUCHID_MODE_IDENTIFICATION`.
    public static var identification: TouchIDMode {
        TouchIDMode(rawValue: ES_TOUCHID_MODE_IDENTIFICATION.rawValue)
    }
}

/// A smart card or another cryptographic token.
///
/// The corresponding C type is `es_event_authentication_token_t`.
public struct TokenAuthentication: Sendable {
    private let event: MessagePart<es_event_authentication_token_t>

    init(_ event: MessagePart<es_event_authentication_token_t>) {
        self.event = event
    }

    /// The process that asked for the proof, or `nil` when it has already
    /// exited.
    ///
    /// The corresponding C field is `instigator`.
    public var instigator: SecurityProcess? {
        event.optionalProcess { $0.pointee.instigator }
    }

    /// The audit token of the process that asked for the proof. Available
    /// since message version 8.
    ///
    /// The corresponding C field is `instigator_token`.
    public var instigatorAuditToken: AuditToken? {
        guard event.message.version >= 8 else {
            return nil
        }
        return AuditToken(rawValue: event.read { $0.pointee.instigator_token })
    }

    /// The hash of the public key.
    ///
    /// The corresponding C field is `pubkey_hash`.
    public var publicKeyHash: String {
        event.string { $0.pointee.pubkey_hash }
    }

    /// The identifier of the token.
    ///
    /// The corresponding C field is `token_id`.
    public var tokenIdentifier: String {
        event.string { $0.pointee.token_id }
    }

    /// The Kerberos principal, if there is one.
    ///
    /// The corresponding C field is `kerberos_principal`.
    public var kerberosPrincipal: String? {
        event.nonemptyString { $0.pointee.kerberos_principal }
    }
}

/// An Apple Watch.
///
/// The corresponding C type is `es_event_authentication_auto_unlock_t`.
public struct AutoUnlockAuthentication: Sendable {
    private let event: MessagePart<es_event_authentication_auto_unlock_t>

    init(_ event: MessagePart<es_event_authentication_auto_unlock_t>) {
        self.event = event
    }

    /// The user.
    ///
    /// The corresponding C field is `username`.
    public var userName: String {
        event.string { $0.pointee.username }
    }

    /// What the watch was used for.
    ///
    /// The corresponding C field is `type`.
    public var purpose: AutoUnlockPurpose {
        AutoUnlockPurpose(rawValue: event.read { $0.pointee.type.rawValue })
    }
}

/// What an Apple Watch was used for.
///
/// The corresponding C type is `es_auto_unlock_type_t`.
public struct AutoUnlockPurpose: RawRepresentable, Hashable, Sendable {
    public var rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    /// Unlocking the Mac.
    ///
    /// The corresponding C constant is `ES_AUTO_UNLOCK_MACHINE_UNLOCK`.
    public static var unlock: AutoUnlockPurpose {
        AutoUnlockPurpose(rawValue: ES_AUTO_UNLOCK_MACHINE_UNLOCK.rawValue)
    }

    /// Approving a request.
    ///
    /// The corresponding C constant is `ES_AUTO_UNLOCK_AUTH_PROMPT`.
    public static var authorization: AutoUnlockPurpose {
        AutoUnlockPurpose(rawValue: ES_AUTO_UNLOCK_AUTH_PROMPT.rawValue)
    }
}
