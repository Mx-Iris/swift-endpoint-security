internal import EndpointSecurity
public import System

/// The login window logs a user in.
///
/// The corresponding C type is `es_event_lw_session_login_t`.
public struct LoginWindowSessionLoginEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_lw_session_login_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_lw_session_login_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The short name of the user.
    ///
    /// The corresponding C field is `username`.
    public var userName: String {
        event.string { $0.pointee.username }
    }

    /// The identifier of the graphical session.
    ///
    /// The corresponding C field is `graphical_session_id`.
    public var graphicalSessionIdentifier: UInt32 {
        event.read { $0.pointee.graphical_session_id }
    }
}

/// The login window logs a user out.
///
/// The corresponding C type is `es_event_lw_session_logout_t`.
public struct LoginWindowSessionLogoutEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_lw_session_logout_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_lw_session_logout_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The short name of the user.
    ///
    /// The corresponding C field is `username`.
    public var userName: String {
        event.string { $0.pointee.username }
    }

    /// The identifier of the graphical session.
    ///
    /// The corresponding C field is `graphical_session_id`.
    public var graphicalSessionIdentifier: UInt32 {
        event.read { $0.pointee.graphical_session_id }
    }
}

/// The screen of a session is locked.
///
/// The corresponding C type is `es_event_lw_session_lock_t`.
public struct LoginWindowSessionLockEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_lw_session_lock_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_lw_session_lock_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The short name of the user.
    ///
    /// The corresponding C field is `username`.
    public var userName: String {
        event.string { $0.pointee.username }
    }

    /// The identifier of the graphical session.
    ///
    /// The corresponding C field is `graphical_session_id`.
    public var graphicalSessionIdentifier: UInt32 {
        event.read { $0.pointee.graphical_session_id }
    }
}

/// The screen of a session is unlocked.
///
/// The corresponding C type is `es_event_lw_session_unlock_t`.
public struct LoginWindowSessionUnlockEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_lw_session_unlock_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_lw_session_unlock_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The short name of the user.
    ///
    /// The corresponding C field is `username`.
    public var userName: String {
        event.string { $0.pointee.username }
    }

    /// The identifier of the graphical session.
    ///
    /// The corresponding C field is `graphical_session_id`.
    public var graphicalSessionIdentifier: UInt32 {
        event.read { $0.pointee.graphical_session_id }
    }
}

/// Somebody connects with Screen Sharing.
///
/// The corresponding C type is `es_event_screensharing_attach_t`.
public struct ScreenSharingAttachEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_screensharing_attach_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_screensharing_attach_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// Whether the connection was accepted.
    ///
    /// The corresponding C field is `success`.
    public var isSuccessful: Bool {
        event.read { $0.pointee.success }
    }

    /// The kind of ``sourceAddress``.
    ///
    /// The corresponding C field is `source_address_type`.
    public var sourceAddressType: NetworkAddressType {
        NetworkAddressType(rawValue: event.read { $0.pointee.source_address_type.rawValue })
    }

    /// The address the connection comes from, if it is known.
    ///
    /// The corresponding C field is `source_address`.
    public var sourceAddress: String? {
        event.nonemptyString { $0.pointee.source_address }
    }

    /// The Apple Account of the viewer, when the connection uses one.
    ///
    /// The corresponding C field is `viewer_appleid`.
    public var viewerAppleAccount: String? {
        event.nonemptyString { $0.pointee.viewer_appleid }
    }

    /// How the viewer proved who they are.
    ///
    /// The corresponding C field is `authentication_type`.
    public var authenticationType: String {
        event.string { $0.pointee.authentication_type }
    }

    /// The user name the viewer gave, if any.
    ///
    /// The corresponding C field is `authentication_username`.
    public var authenticationUserName: String? {
        event.nonemptyString { $0.pointee.authentication_username }
    }

    /// The user of the session that is shared, if somebody is logged in.
    ///
    /// The corresponding C field is `session_username`.
    public var sessionUserName: String? {
        event.nonemptyString { $0.pointee.session_username }
    }

    /// Whether the session existed before.
    ///
    /// The corresponding C field is `existing_session`.
    public var isExistingSession: Bool {
        event.read { $0.pointee.existing_session }
    }

    /// The identifier of the graphical session.
    ///
    /// The corresponding C field is `graphical_session_id`.
    public var graphicalSessionIdentifier: UInt32 {
        event.read { $0.pointee.graphical_session_id }
    }
}

/// A Screen Sharing connection ends.
///
/// The corresponding C type is `es_event_screensharing_detach_t`.
public struct ScreenSharingDetachEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_screensharing_detach_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_screensharing_detach_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The kind of ``sourceAddress``.
    ///
    /// The corresponding C field is `source_address_type`.
    public var sourceAddressType: NetworkAddressType {
        NetworkAddressType(rawValue: event.read { $0.pointee.source_address_type.rawValue })
    }

    /// The address the connection comes from, if it is known.
    ///
    /// The corresponding C field is `source_address`.
    public var sourceAddress: String? {
        event.nonemptyString { $0.pointee.source_address }
    }

    /// The Apple Account of the viewer, when the connection uses one.
    ///
    /// The corresponding C field is `viewer_appleid`.
    public var viewerAppleAccount: String? {
        event.nonemptyString { $0.pointee.viewer_appleid }
    }

    /// The identifier of the graphical session.
    ///
    /// The corresponding C field is `graphical_session_id`.
    public var graphicalSessionIdentifier: UInt32 {
        event.read { $0.pointee.graphical_session_id }
    }
}

/// Somebody logs in with `ssh`. One connection counts once, however many
/// sessions it carries.
///
/// The corresponding C type is `es_event_openssh_login_t`.
public struct OpenSSHLoginEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_openssh_login_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_openssh_login_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// Whether the login succeeded.
    ///
    /// The corresponding C field is `success`.
    public var isSuccessful: Bool {
        event.read { $0.pointee.success }
    }

    /// Why the login succeeded or failed.
    ///
    /// The corresponding C field is `result_type`.
    public var result: OpenSSHLoginResult {
        OpenSSHLoginResult(rawValue: event.read { $0.pointee.result_type.rawValue })
    }

    /// The kind of ``sourceAddress``.
    ///
    /// The corresponding C field is `source_address_type`.
    public var sourceAddressType: NetworkAddressType {
        NetworkAddressType(rawValue: event.read { $0.pointee.source_address_type.rawValue })
    }

    /// The address the connection comes from, if it is known.
    ///
    /// The corresponding C field is `source_address`.
    public var sourceAddress: String? {
        event.nonemptyString { $0.pointee.source_address }
    }

    /// The user name of the login.
    ///
    /// The corresponding C field is `username`.
    public var userName: String {
        event.string { $0.pointee.username }
    }

    /// The user, or `nil` when there is no such user.
    ///
    /// The corresponding C fields are `has_uid` and `uid`.
    public var userIdentifier: UserIdentifier? {
        event.read { event in
            event.pointee.has_uid ? UserIdentifier(rawValue: event.pointee.uid.uid) : nil
        }
    }
}

/// An `ssh` connection ends.
///
/// The corresponding C type is `es_event_openssh_logout_t`.
public struct OpenSSHLogoutEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_openssh_logout_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_openssh_logout_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The kind of ``sourceAddress``.
    ///
    /// The corresponding C field is `source_address_type`.
    public var sourceAddressType: NetworkAddressType {
        NetworkAddressType(rawValue: event.read { $0.pointee.source_address_type.rawValue })
    }

    /// The address the connection comes from, if it is known.
    ///
    /// The corresponding C field is `source_address`.
    public var sourceAddress: String? {
        event.nonemptyString { $0.pointee.source_address }
    }

    /// The user name of the login.
    ///
    /// The corresponding C field is `username`.
    public var userName: String {
        event.string { $0.pointee.username }
    }

    /// The user.
    ///
    /// The corresponding C field is `uid`.
    public var userIdentifier: UserIdentifier {
        UserIdentifier(rawValue: event.read { $0.pointee.uid })
    }
}

/// Somebody logs in through `/usr/bin/login`.
///
/// The corresponding C type is `es_event_login_login_t`.
public struct LoginLoginEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_login_login_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_login_login_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// Whether the login succeeded.
    ///
    /// The corresponding C field is `success`.
    public var isSuccessful: Bool {
        event.read { $0.pointee.success }
    }

    /// Why the login failed, if it did.
    ///
    /// The corresponding C field is `failure_message`.
    public var failureMessage: String? {
        event.nonemptyString { $0.pointee.failure_message }
    }

    /// The user name of the login.
    ///
    /// The corresponding C field is `username`.
    public var userName: String {
        event.string { $0.pointee.username }
    }

    /// The user, or `nil` when there is no such user.
    ///
    /// The corresponding C fields are `has_uid` and `uid`.
    public var userIdentifier: UserIdentifier? {
        event.read { event in
            event.pointee.has_uid ? UserIdentifier(rawValue: event.pointee.uid.uid) : nil
        }
    }
}

/// A login through `/usr/bin/login` ends.
///
/// The corresponding C type is `es_event_login_logout_t`.
public struct LoginLogoutEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_login_logout_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_login_logout_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The user name of the login.
    ///
    /// The corresponding C field is `username`.
    public var userName: String {
        event.string { $0.pointee.username }
    }

    /// The user.
    ///
    /// The corresponding C field is `uid`.
    public var userIdentifier: UserIdentifier {
        UserIdentifier(rawValue: event.read { $0.pointee.uid })
    }
}

/// Somebody uses `su`. Mistakes such as wrong arguments are not reported.
///
/// The corresponding C type is `es_event_su_t`.
public struct SuEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_su_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_su_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// Whether `su` allowed it.
    ///
    /// The corresponding C field is `success`.
    public var isSuccessful: Bool {
        event.read { $0.pointee.success }
    }

    /// Why it was refused, if it was.
    ///
    /// The corresponding C field is `failure_message`.
    public var failureMessage: String? {
        event.nonemptyString { $0.pointee.failure_message }
    }

    /// The user who runs `su`.
    ///
    /// The corresponding C field is `from_uid`.
    public var originalUserIdentifier: UserIdentifier {
        UserIdentifier(rawValue: event.read { $0.pointee.from_uid })
    }

    /// The name of the user who runs `su`.
    ///
    /// The corresponding C field is `from_username`.
    public var originalUserName: String {
        event.string { $0.pointee.from_username }
    }

    /// The user to become, or `nil` when that was refused.
    ///
    /// The corresponding C fields are `has_to_uid` and `to_uid`.
    public var targetUserIdentifier: UserIdentifier? {
        event.read { event in
            event.pointee.has_to_uid ? UserIdentifier(rawValue: event.pointee.to_uid.uid) : nil
        }
    }

    /// The name of the user to become, unless that was refused.
    ///
    /// The corresponding C field is `to_username`.
    public var targetUserName: String? {
        event.nonemptyString { $0.pointee.to_username }
    }

    /// The shell that is started, unless that was refused.
    ///
    /// The corresponding C field is `shell`.
    public var shell: FilePath? {
        event.nonemptyString { $0.pointee.shell }.map { FilePath($0) }
    }

    /// The arguments of the shell.
    ///
    /// The corresponding C field is `argv`.
    public var arguments: [String] {
        event.strings(count: { $0.pointee.argc }, { $0.pointee.argv })
    }

    /// The environment of the shell, one `NAME=value` per element.
    ///
    /// The corresponding C field is `env`.
    public var environment: [String] {
        event.strings(count: { $0.pointee.env_count }, { $0.pointee.env })
    }
}

/// Somebody uses `sudo`.
///
/// The corresponding C type is `es_event_sudo_t`.
public struct SudoEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_sudo_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_sudo_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// Whether `sudo` allowed it.
    ///
    /// The corresponding C field is `success`.
    public var isSuccessful: Bool {
        event.read { $0.pointee.success }
    }

    /// Why it was refused, or `nil` when it was allowed.
    ///
    /// The corresponding C field is `reject_info`.
    public var rejection: SudoRejection? {
        event.read { event in
            event.pointee.reject_info.map { SudoRejection($0.pointee) }
        }
    }

    /// The user who runs `sudo`, if known.
    ///
    /// The corresponding C fields are `has_from_uid` and `from_uid`.
    public var originalUserIdentifier: UserIdentifier? {
        event.read { event in
            event.pointee.has_from_uid ? UserIdentifier(rawValue: event.pointee.from_uid.uid) : nil
        }
    }

    /// The name of the user who runs `sudo`, if known.
    ///
    /// The corresponding C field is `from_username`.
    public var originalUserName: String? {
        event.nonemptyString { $0.pointee.from_username }
    }

    /// The user to become, unless that was refused.
    ///
    /// The corresponding C fields are `has_to_uid` and `to_uid`.
    public var targetUserIdentifier: UserIdentifier? {
        event.read { event in
            event.pointee.has_to_uid ? UserIdentifier(rawValue: event.pointee.to_uid.uid) : nil
        }
    }

    /// The name of the user to become, unless that was refused.
    ///
    /// The corresponding C field is `to_username`.
    public var targetUserName: String? {
        event.nonemptyString { $0.pointee.to_username }
    }

    /// The command to run.
    ///
    /// The corresponding C field is `command`.
    public var command: String? {
        event.nonemptyString { $0.pointee.command }
    }
}
