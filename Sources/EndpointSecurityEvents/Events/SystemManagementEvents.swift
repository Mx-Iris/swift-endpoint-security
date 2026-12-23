internal import EndpointSecurity
public import System

/// XProtect finds malware.
///
/// The corresponding C type is `es_event_xp_malware_detected_t`.
public struct XProtectMalwareDetectedEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_xp_malware_detected_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_xp_malware_detected_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The version of the XProtect signatures.
    ///
    /// The corresponding C field is `signature_version`.
    public var signatureVersion: String {
        event.string { $0.pointee.signature_version }
    }

    /// What was found.
    ///
    /// The corresponding C field is `malware_identifier`.
    public var malwareIdentifier: String {
        event.string { $0.pointee.malware_identifier }
    }

    /// Links the events that belong together.
    ///
    /// The corresponding C field is `incident_identifier`.
    public var incidentIdentifier: String {
        event.string { $0.pointee.incident_identifier }
    }

    /// Where it was found, which can be a legitimate file with a malicious
    /// part.
    ///
    /// The corresponding C field is `detected_path`.
    public var detectedPath: FilePath {
        FilePath(event.string { $0.pointee.detected_path })
    }

    /// The malicious program, when ``detectedPath`` is an app. Available
    /// since message version 10.
    ///
    /// The corresponding C field is `detected_executable`.
    public var detectedExecutable: FilePath? {
        guard event.message.version >= 10 else {
            return nil
        }
        return event.nonemptyString { $0.pointee.detected_executable }.map { FilePath($0) }
    }
}

/// XProtect removes malware, or tries to.
///
/// The corresponding C type is `es_event_xp_malware_remediated_t`.
public struct XProtectMalwareRemediatedEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_xp_malware_remediated_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_xp_malware_remediated_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The version of the XProtect signatures.
    ///
    /// The corresponding C field is `signature_version`.
    public var signatureVersion: String {
        event.string { $0.pointee.signature_version }
    }

    /// What was found.
    ///
    /// The corresponding C field is `malware_identifier`.
    public var malwareIdentifier: String {
        event.string { $0.pointee.malware_identifier }
    }

    /// Links the events that belong together.
    ///
    /// The corresponding C field is `incident_identifier`.
    public var incidentIdentifier: String {
        event.string { $0.pointee.incident_identifier }
    }

    /// What was done, such as `path_delete`.
    ///
    /// The corresponding C field is `action_type`.
    public var action: String {
        event.string { $0.pointee.action_type }
    }

    /// Whether it worked.
    ///
    /// The corresponding C field is `success`.
    public var isSuccessful: Bool {
        event.read { $0.pointee.success }
    }

    /// Why it worked or failed.
    ///
    /// The corresponding C field is `result_description`.
    public var resultDescription: String {
        event.string { $0.pointee.result_description }
    }

    /// The path that was dealt with, if any. The file can still exist.
    ///
    /// The corresponding C field is `remediated_path`.
    public var remediatedPath: FilePath? {
        event.nonemptyString { $0.pointee.remediated_path }.map { FilePath($0) }
    }

    /// The process that was dealt with, if any.
    ///
    /// The corresponding C field is `remediated_process_audit_token`.
    public var remediatedProcessAuditToken: AuditToken? {
        event.read { $0.pointee.remediated_process_audit_token?.pointee }.map(AuditToken.init(rawValue:))
    }
}

/// A login item, launch agent or launch daemon becomes known. An item can be
/// reported again without having changed.
///
/// The corresponding C type is `es_event_btm_launch_item_add_t`.
public struct BackgroundTaskManagementLaunchItemAddEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_btm_launch_item_add_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_btm_launch_item_add_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The process that adds the item, or `nil` when it is not known.
    ///
    /// The corresponding C field is `instigator`.
    public var instigator: SecurityProcess? {
        event.optionalProcess { $0.pointee.instigator }
    }

    /// The audit token of ``instigator``. Available
    /// since message version 8.
    ///
    /// The corresponding C field is `instigator_token`.
    public var instigatorAuditToken: AuditToken? {
        guard event.message.version >= 8 else {
            return nil
        }
        return event.read { $0.pointee.instigator_token?.pointee }.map(AuditToken.init(rawValue:))
    }

    /// The app that registers the item, if there is one.
    ///
    /// The corresponding C field is `app`.
    public var app: SecurityProcess? {
        event.optionalProcess { $0.pointee.app }
    }

    /// The audit token of ``app``. Available
    /// since message version 8.
    ///
    /// The corresponding C field is `app_token`.
    public var appAuditToken: AuditToken? {
        guard event.message.version >= 8 else {
            return nil
        }
        return event.read { $0.pointee.app_token?.pointee }.map(AuditToken.init(rawValue:))
    }

    /// The item.
    ///
    /// The corresponding C field is `item`.
    public var item: LaunchItem {
        LaunchItem(event.read { $0.pointee.item.pointee })
    }

    /// The program of the item. A relative path is relative to the app.
    ///
    /// The corresponding C field is `executable_path`.
    public var executablePath: FilePath? {
        event.nonemptyString { $0.pointee.executable_path }.map { FilePath($0) }
    }
}

/// A login item, launch agent or launch daemon is removed.
///
/// The corresponding C type is `es_event_btm_launch_item_remove_t`.
public struct BackgroundTaskManagementLaunchItemRemoveEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_btm_launch_item_remove_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_btm_launch_item_remove_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The process that removes the item, or `nil` when it is not known.
    ///
    /// The corresponding C field is `instigator`.
    public var instigator: SecurityProcess? {
        event.optionalProcess { $0.pointee.instigator }
    }

    /// The audit token of ``instigator``. Available
    /// since message version 8.
    ///
    /// The corresponding C field is `instigator_token`.
    public var instigatorAuditToken: AuditToken? {
        guard event.message.version >= 8 else {
            return nil
        }
        return event.read { $0.pointee.instigator_token?.pointee }.map(AuditToken.init(rawValue:))
    }

    /// The app that registered the item, if there is one.
    ///
    /// The corresponding C field is `app`.
    public var app: SecurityProcess? {
        event.optionalProcess { $0.pointee.app }
    }

    /// The audit token of ``app``. Available
    /// since message version 8.
    ///
    /// The corresponding C field is `app_token`.
    public var appAuditToken: AuditToken? {
        guard event.message.version >= 8 else {
            return nil
        }
        return event.read { $0.pointee.app_token?.pointee }.map(AuditToken.init(rawValue:))
    }

    /// The item.
    ///
    /// The corresponding C field is `item`.
    public var item: LaunchItem {
        LaunchItem(event.read { $0.pointee.item.pointee })
    }
}

/// A configuration profile is installed or updated.
///
/// The corresponding C type is `es_event_profile_add_t`.
public struct ProfileAddEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_profile_add_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_profile_add_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The process that installs the profile, or `nil` when it has already exited.
    ///
    /// The corresponding C field is `instigator`.
    public var instigator: SecurityProcess? {
        event.optionalProcess { $0.pointee.instigator }
    }

    /// The audit token of the process that installs the profile. Available
    /// since message version 8.
    ///
    /// The corresponding C field is `instigator_token`.
    public var instigatorAuditToken: AuditToken? {
        guard event.message.version >= 8 else {
            return nil
        }
        return AuditToken(rawValue: event.read { $0.pointee.instigator_token })
    }

    /// Whether the profile replaces an installed one.
    ///
    /// The corresponding C field is `is_update`.
    public var isUpdate: Bool {
        event.read { $0.pointee.is_update }
    }

    /// The profile.
    ///
    /// The corresponding C field is `profile`.
    public var profile: ConfigurationProfile {
        ConfigurationProfile(event.read { $0.pointee.profile.pointee })
    }
}

/// A configuration profile is removed.
///
/// The corresponding C type is `es_event_profile_remove_t`.
public struct ProfileRemoveEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_profile_remove_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_profile_remove_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The process that removes the profile, or `nil` when it has already exited.
    ///
    /// The corresponding C field is `instigator`.
    public var instigator: SecurityProcess? {
        event.optionalProcess { $0.pointee.instigator }
    }

    /// The audit token of the process that removes the profile. Available
    /// since message version 8.
    ///
    /// The corresponding C field is `instigator_token`.
    public var instigatorAuditToken: AuditToken? {
        guard event.message.version >= 8 else {
            return nil
        }
        return AuditToken(rawValue: event.read { $0.pointee.instigator_token })
    }

    /// The profile.
    ///
    /// The corresponding C field is `profile`.
    public var profile: ConfigurationProfile {
        ConfigurationProfile(event.read { $0.pointee.profile.pointee })
    }
}

/// The user opens a file although Gatekeeper warns about it.
///
/// The corresponding C type is `es_event_gatekeeper_user_override_t`.
public struct GatekeeperUserOverrideEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_gatekeeper_user_override_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_gatekeeper_user_override_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The file, or `nil` when only its path is known.
    ///
    /// The corresponding C fields are `file_type` and `file`.
    public var file: SecurityFile? {
        event.optionalFile { event in
            event.pointee.file_type == ES_GATEKEEPER_USER_OVERRIDE_FILE_TYPE_FILE ? event.pointee.file.file : nil
        }
    }

    /// The path of the file.
    ///
    /// The corresponding C fields are `file_type` and `file`.
    public var path: FilePath {
        file?.path ?? FilePath(event.string { $0.pointee.file.file_path })
    }

    /// The SHA-256 hash of the file, unless it is 100 MB or larger. Gatekeeper
    /// computed it, and the file may have changed since.
    ///
    /// The corresponding C field is `sha256`.
    public var sha256: [UInt8]? {
        event.read { event in
            event.pointee.sha256.map { hash in
                withUnsafeBytes(of: hash.pointee) { Array($0) }
            }
        }
    }

    /// The signature of the file, or `nil` when it has none.
    ///
    /// The corresponding C field is `signing_info`.
    public var signature: SignedFileInformation? {
        event.read { event in
            event.pointee.signing_info.map { SignedFileInformation($0.pointee) }
        }
    }
}
