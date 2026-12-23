internal import EndpointSecurity
public import System

/// The contents of a file in cloud storage arrive on the Mac.
///
/// The corresponding C type is `es_event_file_provider_materialize_t`.
public struct FileProviderMaterializeEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_file_provider_materialize_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_file_provider_materialize_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The process that needs the file, or `nil` when it has already exited.
    ///
    /// The corresponding C field is `instigator`.
    public var instigator: SecurityProcess? {
        event.optionalProcess { $0.pointee.instigator }
    }

    /// The audit token of the process that needs the file. Available
    /// since message version 8.
    ///
    /// The corresponding C field is `instigator_token`.
    public var instigatorAuditToken: AuditToken? {
        guard event.message.version >= 8 else {
            return nil
        }
        return AuditToken(rawValue: event.read { $0.pointee.instigator_token })
    }

    /// The downloaded file.
    ///
    /// The corresponding C field is `source`.
    public var source: SecurityFile {
        event.file { $0.pointee.source }
    }

    /// The place the file is moved to.
    ///
    /// The corresponding C field is `target`.
    public var target: SecurityFile {
        event.file { $0.pointee.target }
    }
}

/// The contents of a file in cloud storage are updated.
///
/// The corresponding C type is `es_event_file_provider_update_t`.
public struct FileProviderUpdateEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_file_provider_update_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_file_provider_update_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The file with the new contents.
    ///
    /// The corresponding C field is `source`.
    public var source: SecurityFile {
        event.file { $0.pointee.source }
    }

    /// The path the file is moved to.
    ///
    /// The corresponding C field is `target_path`.
    public var targetPath: FilePath {
        FilePath(event.string { $0.pointee.target_path })
    }
}
