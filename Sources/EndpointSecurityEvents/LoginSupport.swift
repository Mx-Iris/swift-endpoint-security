internal import EndpointSecurity

/// The kind of address a connection comes from.
///
/// The corresponding C type is `es_address_type_t`.
public struct NetworkAddressType: RawRepresentable, Hashable, Sendable {
    public var rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    /// The address is not known.
    ///
    /// The corresponding C constant is `ES_ADDRESS_TYPE_NONE`.
    public static var none: NetworkAddressType {
        NetworkAddressType(rawValue: ES_ADDRESS_TYPE_NONE.rawValue)
    }

    /// An IPv4 address.
    ///
    /// The corresponding C constant is `ES_ADDRESS_TYPE_IPV4`.
    public static var ipv4: NetworkAddressType {
        NetworkAddressType(rawValue: ES_ADDRESS_TYPE_IPV4.rawValue)
    }

    /// An IPv6 address.
    ///
    /// The corresponding C constant is `ES_ADDRESS_TYPE_IPV6`.
    public static var ipv6: NetworkAddressType {
        NetworkAddressType(rawValue: ES_ADDRESS_TYPE_IPV6.rawValue)
    }

    /// The path of a Unix-domain socket.
    ///
    /// The corresponding C constant is `ES_ADDRESS_TYPE_NAMED_SOCKET`.
    public static var namedSocket: NetworkAddressType {
        NetworkAddressType(rawValue: ES_ADDRESS_TYPE_NAMED_SOCKET.rawValue)
    }
}

/// Why an `ssh` login succeeded or failed.
///
/// The corresponding C type is `es_openssh_login_result_type_t`.
public struct OpenSSHLoginResult: RawRepresentable, Hashable, Sendable {
    public var rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    /// There were too many attempts.
    ///
    /// The corresponding C constant is `ES_OPENSSH_LOGIN_EXCEED_MAXTRIES`.
    public static var tooManyAttempts: OpenSSHLoginResult {
        OpenSSHLoginResult(rawValue: ES_OPENSSH_LOGIN_EXCEED_MAXTRIES.rawValue)
    }

    /// Root may not log in.
    ///
    /// The corresponding C constant is `ES_OPENSSH_LOGIN_ROOT_DENIED`.
    public static var rootDenied: OpenSSHLoginResult {
        OpenSSHLoginResult(rawValue: ES_OPENSSH_LOGIN_ROOT_DENIED.rawValue)
    }

    /// The login succeeded.
    ///
    /// The corresponding C constant is `ES_OPENSSH_AUTH_SUCCESS`.
    public static var success: OpenSSHLoginResult {
        OpenSSHLoginResult(rawValue: ES_OPENSSH_AUTH_SUCCESS.rawValue)
    }

    /// Logging in without proof failed.
    ///
    /// The corresponding C constant is `ES_OPENSSH_AUTH_FAIL_NONE`.
    public static var noneFailed: OpenSSHLoginResult {
        OpenSSHLoginResult(rawValue: ES_OPENSSH_AUTH_FAIL_NONE.rawValue)
    }

    /// The password was wrong.
    ///
    /// The corresponding C constant is `ES_OPENSSH_AUTH_FAIL_PASSWD`.
    public static var passwordFailed: OpenSSHLoginResult {
        OpenSSHLoginResult(rawValue: ES_OPENSSH_AUTH_FAIL_PASSWD.rawValue)
    }

    /// The answers to the questions were wrong.
    ///
    /// The corresponding C constant is `ES_OPENSSH_AUTH_FAIL_KBDINT`.
    public static var keyboardInteractiveFailed: OpenSSHLoginResult {
        OpenSSHLoginResult(rawValue: ES_OPENSSH_AUTH_FAIL_KBDINT.rawValue)
    }

    /// The key was not accepted.
    ///
    /// The corresponding C constant is `ES_OPENSSH_AUTH_FAIL_PUBKEY`.
    public static var publicKeyFailed: OpenSSHLoginResult {
        OpenSSHLoginResult(rawValue: ES_OPENSSH_AUTH_FAIL_PUBKEY.rawValue)
    }

    /// The host was not accepted.
    ///
    /// The corresponding C constant is `ES_OPENSSH_AUTH_FAIL_HOSTBASED`.
    public static var hostBasedFailed: OpenSSHLoginResult {
        OpenSSHLoginResult(rawValue: ES_OPENSSH_AUTH_FAIL_HOSTBASED.rawValue)
    }

    /// The Kerberos ticket was not accepted.
    ///
    /// The corresponding C constant is `ES_OPENSSH_AUTH_FAIL_GSSAPI`.
    public static var kerberosFailed: OpenSSHLoginResult {
        OpenSSHLoginResult(rawValue: ES_OPENSSH_AUTH_FAIL_GSSAPI.rawValue)
    }

    /// There is no such user.
    ///
    /// The corresponding C constant is `ES_OPENSSH_INVALID_USER`.
    public static var invalidUser: OpenSSHLoginResult {
        OpenSSHLoginResult(rawValue: ES_OPENSSH_INVALID_USER.rawValue)
    }
}

/// Why `sudo` refused a command.
///
/// The corresponding C type is `es_sudo_reject_info_t`.
public struct SudoRejection: Hashable, Sendable {
    /// The `sudo` plugin that refused.
    public var pluginName: String

    /// The kind of plugin.
    public var pluginType: SudoPluginType

    /// The reason.
    public var message: String

    init(_ rejection: es_sudo_reject_info_t) {
        pluginName = String(rejection.plugin_name)
        pluginType = SudoPluginType(rawValue: rejection.plugin_type.rawValue)
        message = String(rejection.failure_message)
    }
}

/// A kind of `sudo` plugin.
///
/// The corresponding C type is `es_sudo_plugin_type_t`.
public struct SudoPluginType: RawRepresentable, Hashable, Sendable {
    public var rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    /// The kind is not known.
    ///
    /// The corresponding C constant is `ES_SUDO_PLUGIN_TYPE_UNKNOWN`.
    public static var unknown: SudoPluginType {
        SudoPluginType(rawValue: ES_SUDO_PLUGIN_TYPE_UNKNOWN.rawValue)
    }

    /// `sudo` itself.
    ///
    /// The corresponding C constant is `ES_SUDO_PLUGIN_TYPE_FRONT_END`.
    public static var frontEnd: SudoPluginType {
        SudoPluginType(rawValue: ES_SUDO_PLUGIN_TYPE_FRONT_END.rawValue)
    }

    /// Decides who may do what.
    ///
    /// The corresponding C constant is `ES_SUDO_PLUGIN_TYPE_POLICY`.
    public static var policy: SudoPluginType {
        SudoPluginType(rawValue: ES_SUDO_PLUGIN_TYPE_POLICY.rawValue)
    }

    /// Records the session.
    ///
    /// The corresponding C constant is `ES_SUDO_PLUGIN_TYPE_IO`.
    public static var inputAndOutput: SudoPluginType {
        SudoPluginType(rawValue: ES_SUDO_PLUGIN_TYPE_IO.rawValue)
    }

    /// Records the decisions.
    ///
    /// The corresponding C constant is `ES_SUDO_PLUGIN_TYPE_AUDIT`.
    public static var audit: SudoPluginType {
        SudoPluginType(rawValue: ES_SUDO_PLUGIN_TYPE_AUDIT.rawValue)
    }

    /// Asks somebody else.
    ///
    /// The corresponding C constant is `ES_SUDO_PLUGIN_TYPE_APPROVAL`.
    public static var approval: SudoPluginType {
        SudoPluginType(rawValue: ES_SUDO_PLUGIN_TYPE_APPROVAL.rawValue)
    }
}

/// The decision about one right of Authorization Services.
///
/// The corresponding C type is `es_authorization_result_t`.
public struct AuthorizationRightResult: Hashable, Sendable {
    /// The name of the right.
    public var rightName: String

    /// How the right is decided.
    public var ruleClass: AuthorizationRuleClass

    /// Whether the right was granted.
    public var isGranted: Bool

    init(_ result: es_authorization_result_t) {
        rightName = String(result.right_name)
        ruleClass = AuthorizationRuleClass(rawValue: result.rule_class.rawValue)
        isGranted = result.granted
    }
}

/// How a right of Authorization Services is decided.
///
/// The corresponding C type is `es_authorization_rule_class_t`.
public struct AuthorizationRuleClass: RawRepresentable, Hashable, Sendable {
    public var rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    /// By who the user is.
    ///
    /// The corresponding C constant is `ES_AUTHORIZATION_RULE_CLASS_USER`.
    public static var user: AuthorizationRuleClass {
        AuthorizationRuleClass(rawValue: ES_AUTHORIZATION_RULE_CLASS_USER.rawValue)
    }

    /// By a tree of other rules.
    ///
    /// The corresponding C constant is `ES_AUTHORIZATION_RULE_CLASS_RULE`.
    public static var rule: AuthorizationRuleClass {
        AuthorizationRuleClass(rawValue: ES_AUTHORIZATION_RULE_CLASS_RULE.rawValue)
    }

    /// By plugins.
    ///
    /// The corresponding C constant is `ES_AUTHORIZATION_RULE_CLASS_MECHANISM`.
    public static var mechanism: AuthorizationRuleClass {
        AuthorizationRuleClass(rawValue: ES_AUTHORIZATION_RULE_CLASS_MECHANISM.rawValue)
    }

    /// Always granted.
    ///
    /// The corresponding C constant is `ES_AUTHORIZATION_RULE_CLASS_ALLOW`.
    public static var allow: AuthorizationRuleClass {
        AuthorizationRuleClass(rawValue: ES_AUTHORIZATION_RULE_CLASS_ALLOW.rawValue)
    }

    /// Always denied.
    ///
    /// The corresponding C constant is `ES_AUTHORIZATION_RULE_CLASS_DENY`.
    public static var deny: AuthorizationRuleClass {
        AuthorizationRuleClass(rawValue: ES_AUTHORIZATION_RULE_CLASS_DENY.rawValue)
    }

    /// The right is not known.
    ///
    /// The corresponding C constant is `ES_AUTHORIZATION_RULE_CLASS_UNKNOWN`.
    public static var unknown: AuthorizationRuleClass {
        AuthorizationRuleClass(rawValue: ES_AUTHORIZATION_RULE_CLASS_UNKNOWN.rawValue)
    }

    /// The right is not valid.
    ///
    /// The corresponding C constant is `ES_AUTHORIZATION_RULE_CLASS_INVALID`.
    public static var invalid: AuthorizationRuleClass {
        AuthorizationRuleClass(rawValue: ES_AUTHORIZATION_RULE_CLASS_INVALID.rawValue)
    }
}

/// How a privacy permission names its program.
///
/// The corresponding C type is `es_tcc_identity_type_t`.
public struct TCCIdentityType: RawRepresentable, Hashable, Sendable {
    public var rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    /// By bundle identifier.
    ///
    /// The corresponding C constant is `ES_TCC_IDENTITY_TYPE_BUNDLE_ID`.
    public static var bundleIdentifier: TCCIdentityType {
        TCCIdentityType(rawValue: ES_TCC_IDENTITY_TYPE_BUNDLE_ID.rawValue)
    }

    /// By the path of the program.
    ///
    /// The corresponding C constant is `ES_TCC_IDENTITY_TYPE_EXECUTABLE_PATH`.
    public static var executablePath: TCCIdentityType {
        TCCIdentityType(rawValue: ES_TCC_IDENTITY_TYPE_EXECUTABLE_PATH.rawValue)
    }

    /// By the identifier of a policy.
    ///
    /// The corresponding C constant is `ES_TCC_IDENTITY_TYPE_POLICY_ID`.
    public static var policyIdentifier: TCCIdentityType {
        TCCIdentityType(rawValue: ES_TCC_IDENTITY_TYPE_POLICY_ID.rawValue)
    }

    /// By the identifier of a file provider domain.
    ///
    /// The corresponding C constant is `ES_TCC_IDENTITY_TYPE_FILE_PROVIDER_DOMAIN_ID`.
    public static var fileProviderDomainIdentifier: TCCIdentityType {
        TCCIdentityType(rawValue: ES_TCC_IDENTITY_TYPE_FILE_PROVIDER_DOMAIN_ID.rawValue)
    }
}

/// What happens to a privacy permission.
///
/// The corresponding C type is `es_tcc_event_type_t`.
public struct TCCChange: RawRepresentable, Hashable, Sendable {
    public var rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    /// The system does not say.
    ///
    /// The corresponding C constant is `ES_TCC_EVENT_TYPE_UNKNOWN`.
    public static var unknown: TCCChange {
        TCCChange(rawValue: ES_TCC_EVENT_TYPE_UNKNOWN.rawValue)
    }

    /// It is decided for the first time.
    ///
    /// The corresponding C constant is `ES_TCC_EVENT_TYPE_CREATE`.
    public static var create: TCCChange {
        TCCChange(rawValue: ES_TCC_EVENT_TYPE_CREATE.rawValue)
    }

    /// It is changed.
    ///
    /// The corresponding C constant is `ES_TCC_EVENT_TYPE_MODIFY`.
    public static var modify: TCCChange {
        TCCChange(rawValue: ES_TCC_EVENT_TYPE_MODIFY.rawValue)
    }

    /// It is forgotten.
    ///
    /// The corresponding C constant is `ES_TCC_EVENT_TYPE_DELETE`.
    public static var delete: TCCChange {
        TCCChange(rawValue: ES_TCC_EVENT_TYPE_DELETE.rawValue)
    }
}

/// What a privacy permission allows.
///
/// The corresponding C type is `es_tcc_authorization_right_t`.
public struct TCCRight: RawRepresentable, Hashable, Sendable {
    public var rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    /// Nothing.
    ///
    /// The corresponding C constant is `ES_TCC_AUTHORIZATION_RIGHT_DENIED`.
    public static var denied: TCCRight {
        TCCRight(rawValue: ES_TCC_AUTHORIZATION_RIGHT_DENIED.rawValue)
    }

    /// Not decided yet.
    ///
    /// The corresponding C constant is `ES_TCC_AUTHORIZATION_RIGHT_UNKNOWN`.
    public static var unknown: TCCRight {
        TCCRight(rawValue: ES_TCC_AUTHORIZATION_RIGHT_UNKNOWN.rawValue)
    }

    /// Everything.
    ///
    /// The corresponding C constant is `ES_TCC_AUTHORIZATION_RIGHT_ALLOWED`.
    public static var allowed: TCCRight {
        TCCRight(rawValue: ES_TCC_AUTHORIZATION_RIGHT_ALLOWED.rawValue)
    }

    /// A part, such as some photos.
    ///
    /// The corresponding C constant is `ES_TCC_AUTHORIZATION_RIGHT_LIMITED`.
    public static var limited: TCCRight {
        TCCRight(rawValue: ES_TCC_AUTHORIZATION_RIGHT_LIMITED.rawValue)
    }

    /// Adding items, and changing those.
    ///
    /// The corresponding C constant is `ES_TCC_AUTHORIZATION_RIGHT_ADD_MODIFY_ADDED`.
    public static var addOrModifyAdded: TCCRight {
        TCCRight(rawValue: ES_TCC_AUTHORIZATION_RIGHT_ADD_MODIFY_ADDED.rawValue)
    }

    /// Everything until the process exits.
    ///
    /// The corresponding C constant is `ES_TCC_AUTHORIZATION_RIGHT_SESSION_PID`.
    public static var session: TCCRight {
        TCCRight(rawValue: ES_TCC_AUTHORIZATION_RIGHT_SESSION_PID.rawValue)
    }

    /// The user asked for more information.
    ///
    /// The corresponding C constant is `ES_TCC_AUTHORIZATION_RIGHT_LEARN_MORE`.
    public static var learnMore: TCCRight {
        TCCRight(rawValue: ES_TCC_AUTHORIZATION_RIGHT_LEARN_MORE.rawValue)
    }
}

/// Why a privacy permission changes.
///
/// The corresponding C type is `es_tcc_authorization_reason_t`.
public struct TCCReason: RawRepresentable, Hashable, Sendable {
    public var rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    /// No reason is given.
    ///
    /// The corresponding C constant is `ES_TCC_AUTHORIZATION_REASON_NONE`.
    public static var none: TCCReason {
        TCCReason(rawValue: ES_TCC_AUTHORIZATION_REASON_NONE.rawValue)
    }

    /// An error happened.
    ///
    /// The corresponding C constant is `ES_TCC_AUTHORIZATION_REASON_ERROR`.
    public static var error: TCCReason {
        TCCReason(rawValue: ES_TCC_AUTHORIZATION_REASON_ERROR.rawValue)
    }

    /// The user answered a prompt.
    ///
    /// The corresponding C constant is `ES_TCC_AUTHORIZATION_REASON_USER_CONSENT`.
    public static var userConsent: TCCReason {
        TCCReason(rawValue: ES_TCC_AUTHORIZATION_REASON_USER_CONSENT.rawValue)
    }

    /// The user changed it in System Settings.
    ///
    /// The corresponding C constant is `ES_TCC_AUTHORIZATION_REASON_USER_SET`.
    public static var userSet: TCCReason {
        TCCReason(rawValue: ES_TCC_AUTHORIZATION_REASON_USER_SET.rawValue)
    }

    /// A process of the system changed it.
    ///
    /// The corresponding C constant is `ES_TCC_AUTHORIZATION_REASON_SYSTEM_SET`.
    public static var systemSet: TCCReason {
        TCCReason(rawValue: ES_TCC_AUTHORIZATION_REASON_SYSTEM_SET.rawValue)
    }

    /// The policy of the service.
    ///
    /// The corresponding C constant is `ES_TCC_AUTHORIZATION_REASON_SERVICE_POLICY`.
    public static var servicePolicy: TCCReason {
        TCCReason(rawValue: ES_TCC_AUTHORIZATION_REASON_SERVICE_POLICY.rawValue)
    }

    /// The policy of the organization that manages the Mac.
    ///
    /// The corresponding C constant is `ES_TCC_AUTHORIZATION_REASON_MDM_POLICY`.
    public static var managementPolicy: TCCReason {
        TCCReason(rawValue: ES_TCC_AUTHORIZATION_REASON_MDM_POLICY.rawValue)
    }

    /// A policy that overrides the one of the service.
    ///
    /// The corresponding C constant is `ES_TCC_AUTHORIZATION_REASON_SERVICE_OVERRIDE_POLICY`.
    public static var serviceOverridePolicy: TCCReason {
        TCCReason(rawValue: ES_TCC_AUTHORIZATION_REASON_SERVICE_OVERRIDE_POLICY.rawValue)
    }

    /// The app does not say what it needs the permission for.
    ///
    /// The corresponding C constant is `ES_TCC_AUTHORIZATION_REASON_MISSING_USAGE_STRING`.
    public static var missingUsageDescription: TCCReason {
        TCCReason(rawValue: ES_TCC_AUTHORIZATION_REASON_MISSING_USAGE_STRING.rawValue)
    }

    /// Nobody answered the prompt.
    ///
    /// The corresponding C constant is `ES_TCC_AUTHORIZATION_REASON_PROMPT_TIMEOUT`.
    public static var promptTimeout: TCCReason {
        TCCReason(rawValue: ES_TCC_AUTHORIZATION_REASON_PROMPT_TIMEOUT.rawValue)
    }

    /// The app asked without wanting a prompt.
    ///
    /// The corresponding C constant is `ES_TCC_AUTHORIZATION_REASON_PREFLIGHT_UNKNOWN`.
    public static var preflightUnknown: TCCReason {
        TCCReason(rawValue: ES_TCC_AUTHORIZATION_REASON_PREFLIGHT_UNKNOWN.rawValue)
    }

    /// The program has an entitlement for it.
    ///
    /// The corresponding C constant is `ES_TCC_AUTHORIZATION_REASON_ENTITLED`.
    public static var entitled: TCCReason {
        TCCReason(rawValue: ES_TCC_AUTHORIZATION_REASON_ENTITLED.rawValue)
    }

    /// The policy for this kind of app.
    ///
    /// The corresponding C constant is `ES_TCC_AUTHORIZATION_REASON_APP_TYPE_POLICY`.
    public static var appTypePolicy: TCCReason {
        TCCReason(rawValue: ES_TCC_AUTHORIZATION_REASON_APP_TYPE_POLICY.rawValue)
    }

    /// The user cancelled the prompt.
    ///
    /// The corresponding C constant is `ES_TCC_AUTHORIZATION_REASON_PROMPT_CANCEL`.
    public static var promptCancelled: TCCReason {
        TCCReason(rawValue: ES_TCC_AUTHORIZATION_REASON_PROMPT_CANCEL.rawValue)
    }
}
