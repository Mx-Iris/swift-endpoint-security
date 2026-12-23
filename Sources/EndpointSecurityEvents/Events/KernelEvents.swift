public import Darwin
internal import EndpointSecurity

/// A kernel extension is loaded. In rare cases it is allowed without asking.
///
/// The corresponding C type is `es_event_kextload_t`.
public struct KernelExtensionLoadEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_kextload_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_kextload_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The signing identifier of the extension.
    ///
    /// The corresponding C field is `identifier`.
    public var identifier: String {
        event.string { $0.pointee.identifier }
    }
}

/// A kernel extension is unloaded.
///
/// The corresponding C type is `es_event_kextunload_t`.
public struct KernelExtensionUnloadEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_kextunload_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_kextunload_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The signing identifier of the extension.
    ///
    /// The corresponding C field is `identifier`.
    public var identifier: String {
        event.string { $0.pointee.identifier }
    }
}

/// A process opens a connection to a driver. This says nothing about devices
/// being attached or used.
///
/// The corresponding C type is `es_event_iokit_open_t`.
public struct IOKitOpenEvent: AuthorizableEvent {
    private let event: MessagePart<es_event_iokit_open_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_iokit_open_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The kind of connection, whose meaning depends on the driver.
    ///
    /// The corresponding C field is `user_client_type`.
    public var userClientType: UInt32 {
        event.read { $0.pointee.user_client_type }
    }

    /// The class of the connection object in the kernel.
    ///
    /// The corresponding C field is `user_client_class`.
    public var userClientClass: String {
        event.string { $0.pointee.user_client_class }
    }

    /// The registry identifier of the service that is opened. Available
    /// since message version 10.
    ///
    /// The corresponding C field is `parent_registry_id`.
    public var parentRegistryIdentifier: UInt64? {
        guard event.message.version >= 10 else {
            return nil
        }
        return event.read { $0.pointee.parent_registry_id }
    }

    /// The path of the service in the registry. Available
    /// since message version 10.
    ///
    /// The corresponding C field is `parent_path`.
    public var parentPath: String? {
        guard event.message.version >= 10 else {
            return nil
        }
        return event.string { $0.pointee.parent_path }
    }
}

/// A process sets the clock. An allowed attempt can still fail for lack of
/// rights.
///
/// The corresponding C type is `es_event_settime_t`.
public struct SetTimeEvent: AuthorizableEvent {
    public init?(_ message: Message) {
        guard Self.identity.matches(message.type) else {
            return nil
        }
    }
}

/// A pseudoterminal is handed out.
///
/// The corresponding C type is `es_event_pty_grant_t`.
public struct PseudoTerminalGrantEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_pty_grant_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_pty_grant_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The device number of the primary side.
    ///
    /// The corresponding C field is `dev`.
    public var device: dev_t {
        event.read { $0.pointee.dev }
    }
}

/// A pseudoterminal is closed.
///
/// The corresponding C type is `es_event_pty_close_t`.
public struct PseudoTerminalCloseEvent: EndpointSecurityEvent {
    private let event: MessagePart<es_event_pty_close_t>

    public init?(_ message: Message) {
        guard let event = message.event(as: es_event_pty_close_t.self, if: Self.identity) else {
            return nil
        }
        self.event = event
    }

    /// The device number of the primary side.
    ///
    /// The corresponding C field is `dev`.
    public var device: dev_t {
        event.read { $0.pointee.dev }
    }
}
