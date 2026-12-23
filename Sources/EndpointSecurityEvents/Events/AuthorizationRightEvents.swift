internal import EndpointSecurity

/// A process asks for rights of Authorization Services, such as
/// `system.preferences`.
///
/// The corresponding C type is `es_event_authorization_petition_t`.
public struct AuthorizationPetitionEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_authorization_petition_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_authorization_petition_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The process that submits the request, or `nil` when it has already exited.
    ///
    /// The corresponding C field is `instigator`.
    public var instigator: SecurityProcess? {
        event.optionalProcess { $0.pointee.instigator }
    }

    /// The audit token of the process that submits the request. Available
    /// since message version 8.
    ///
    /// The corresponding C field is `instigator_token`.
    public var instigatorAuditToken: AuditToken? {
        guard event.message.version >= 8 else {
            return nil
        }
        return AuditToken(rawValue: event.read { $0.pointee.instigator_token })
    }

    /// The process that wants the rights, or `nil` when it has already exited.
    ///
    /// The corresponding C field is `petitioner`.
    public var petitioner: SecurityProcess? {
        event.optionalProcess { $0.pointee.petitioner }
    }

    /// The audit token of the process that wants the rights. Available
    /// since message version 8.
    ///
    /// The corresponding C field is `petitioner_token`.
    public var petitionerAuditToken: AuditToken? {
        guard event.message.version >= 8 else {
            return nil
        }
        return AuditToken(rawValue: event.read { $0.pointee.petitioner_token })
    }

    /// The flags of the request, from `Authorization.h`.
    ///
    /// The corresponding C field is `flags`.
    public var flags: UInt32 {
        event.read { $0.pointee.flags }
    }

    /// The names of the rights.
    ///
    /// The corresponding C field is `rights`.
    public var rights: [String] {
        event.strings(count: { $0.pointee.right_count }, { $0.pointee.rights })
    }
}

/// A request for rights of Authorization Services is decided.
///
/// The corresponding C type is `es_event_authorization_judgement_t`.
public struct AuthorizationJudgementEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_authorization_judgement_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_authorization_judgement_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The process that submitted the request, or `nil` when it has already exited.
    ///
    /// The corresponding C field is `instigator`.
    public var instigator: SecurityProcess? {
        event.optionalProcess { $0.pointee.instigator }
    }

    /// The audit token of the process that submitted the request. Available
    /// since message version 8.
    ///
    /// The corresponding C field is `instigator_token`.
    public var instigatorAuditToken: AuditToken? {
        guard event.message.version >= 8 else {
            return nil
        }
        return AuditToken(rawValue: event.read { $0.pointee.instigator_token })
    }

    /// The process that wants the rights, or `nil` when it has already exited.
    ///
    /// The corresponding C field is `petitioner`.
    public var petitioner: SecurityProcess? {
        event.optionalProcess { $0.pointee.petitioner }
    }

    /// The audit token of the process that wants the rights. Available
    /// since message version 8.
    ///
    /// The corresponding C field is `petitioner_token`.
    public var petitionerAuditToken: AuditToken? {
        guard event.message.version >= 8 else {
            return nil
        }
        return AuditToken(rawValue: event.read { $0.pointee.petitioner_token })
    }

    /// Zero when the request succeeded, otherwise a constant of
    /// `Authorization.h`.
    ///
    /// The corresponding C field is `return_code`.
    public var returnCode: Int32 {
        event.read { $0.pointee.return_code }
    }

    /// The decision about each right.
    ///
    /// The corresponding C fields are `result_count` and `results`.
    public var results: [AuthorizationRightResult] {
        event.read { event in
            UnsafeBufferPointer(
                start: event.pointee.results, count: event.pointee.results == nil ? 0 : event.pointee.result_count
            ).map(AuthorizationRightResult.init)
        }
    }
}

/// A privacy permission, such as access to the camera, is granted or revoked.
///
/// The corresponding C type is `es_event_tcc_modify_t`.
public struct TCCModifyEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_tcc_modify_t>

    public init?(_ message: Message) {
        guard let event = message.indirectEvent(as: es_event_tcc_modify_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The permission, such as `kTCCServiceCamera`.
    ///
    /// The corresponding C field is `service`.
    public var service: String {
        event.string { $0.pointee.service }
    }

    /// The program the permission is for.
    ///
    /// The corresponding C field is `identity`.
    public var identity: String {
        event.string { $0.pointee.identity }
    }

    /// What ``identity`` is.
    ///
    /// The corresponding C field is `identity_type`.
    public var identityType: TCCIdentityType {
        TCCIdentityType(rawValue: event.read { $0.pointee.identity_type.rawValue })
    }

    /// What happens to the permission.
    ///
    /// The corresponding C field is `update_type`.
    public var change: TCCChange {
        TCCChange(rawValue: event.read { $0.pointee.update_type.rawValue })
    }

    /// What the program may do afterwards.
    ///
    /// The corresponding C field is `right`.
    public var right: TCCRight {
        TCCRight(rawValue: event.read { $0.pointee.right.rawValue })
    }

    /// Why the permission changes.
    ///
    /// The corresponding C field is `reason`.
    public var reason: TCCReason {
        TCCReason(rawValue: event.read { $0.pointee.reason.rawValue })
    }

    /// The process that changes the permission, or `nil` when it has already
    /// exited.
    ///
    /// The corresponding C field is `instigator`.
    public var instigator: SecurityProcess? {
        event.optionalProcess { $0.pointee.instigator }
    }

    /// The audit token of the process that changes the permission.
    ///
    /// The corresponding C field is `instigator_token`.
    public var instigatorAuditToken: AuditToken {
        AuditToken(rawValue: event.read { $0.pointee.instigator_token })
    }

    /// The process responsible for the one that changes the permission, if there
    /// is one.
    ///
    /// The corresponding C field is `responsible`.
    public var responsibleProcess: SecurityProcess? {
        event.optionalProcess { $0.pointee.responsible }
    }

    /// The audit token of ``responsibleProcess``.
    ///
    /// The corresponding C field is `responsible_token`.
    public var responsibleAuditToken: AuditToken? {
        event.read { $0.pointee.responsible_token?.pointee }.map(AuditToken.init(rawValue:))
    }
}
