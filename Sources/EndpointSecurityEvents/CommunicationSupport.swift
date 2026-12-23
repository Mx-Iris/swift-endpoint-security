internal import EndpointSecurity

/// The domain of an XPC service.
///
/// The corresponding C type is `es_xpc_domain_type_t`.
public struct XPCDomainType: RawRepresentable, Hashable, Sendable {
    public var rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    /// The whole system.
    ///
    /// The corresponding C constant is `ES_XPC_DOMAIN_TYPE_SYSTEM`.
    public static var system: XPCDomainType {
        XPCDomainType(rawValue: ES_XPC_DOMAIN_TYPE_SYSTEM.rawValue)
    }

    /// A user.
    ///
    /// The corresponding C constant is `ES_XPC_DOMAIN_TYPE_USER`.
    public static var user: XPCDomainType {
        XPCDomainType(rawValue: ES_XPC_DOMAIN_TYPE_USER.rawValue)
    }

    /// A user who is logged in.
    ///
    /// The corresponding C constant is `ES_XPC_DOMAIN_TYPE_USER_LOGIN`.
    public static var userLogin: XPCDomainType {
        XPCDomainType(rawValue: ES_XPC_DOMAIN_TYPE_USER_LOGIN.rawValue)
    }

    /// A session.
    ///
    /// The corresponding C constant is `ES_XPC_DOMAIN_TYPE_SESSION`.
    public static var session: XPCDomainType {
        XPCDomainType(rawValue: ES_XPC_DOMAIN_TYPE_SESSION.rawValue)
    }

    /// A process.
    ///
    /// The corresponding C constant is `ES_XPC_DOMAIN_TYPE_PID`.
    public static var process: XPCDomainType {
        XPCDomainType(rawValue: ES_XPC_DOMAIN_TYPE_PID.rawValue)
    }

    /// A service manager.
    ///
    /// The corresponding C constant is `ES_XPC_DOMAIN_TYPE_MANAGER`.
    public static var manager: XPCDomainType {
        XPCDomainType(rawValue: ES_XPC_DOMAIN_TYPE_MANAGER.rawValue)
    }

    /// A port.
    ///
    /// The corresponding C constant is `ES_XPC_DOMAIN_TYPE_PORT`.
    public static var port: XPCDomainType {
        XPCDomainType(rawValue: ES_XPC_DOMAIN_TYPE_PORT.rawValue)
    }

    /// A graphical session.
    ///
    /// The corresponding C constant is `ES_XPC_DOMAIN_TYPE_GUI`.
    public static var graphical: XPCDomainType {
        XPCDomainType(rawValue: ES_XPC_DOMAIN_TYPE_GUI.rawValue)
    }
}

/// Who receives the messages to a service of `launchd`.
///
/// The corresponding C type is `es_bootstrap_target_type_t`.
public enum BootstrapTarget: Sendable {
    /// A running process, which is `nil` when it has exited meanwhile.
    case process(SecurityProcess?, auditToken: AuditToken, jobLabel: String)

    /// A job that `launchd` starts on demand, with the signature it requires
    /// of the program. An identifier is `nil` when the requirement does not
    /// mention it or there is no requirement.
    case job(label: String, teamIdentifier: String?, signingIdentifier: String?)
}
