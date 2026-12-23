package import EndpointSecurity

/// An error from an Endpoint Security call.
///
/// Three codes describe a setup problem rather than a failed operation, and
/// each needs a different remedy: ``Code/notPrivileged`` root,
/// ``Code/notEntitled`` a different signature, and ``Code/notPermitted`` the
/// user's approval in System Settings. The system asks for root first, so a
/// program that lacks everything only learns about that.
public struct EndpointSecurityError: Error, Hashable, Sendable {
    /// The kind of failure.
    public var code: Code

    /// The name of the C function that failed, such as `es_new_client`.
    public var functionName: String

    package init(code: Code, functionName: String) {
        self.code = code
        self.functionName = functionName
    }
}

extension EndpointSecurityError {
    /// The kind of an ``EndpointSecurityError``.
    ///
    /// New kinds may be added; compare against the static members instead of
    /// switching exhaustively.
    public struct Code: Hashable, Sendable {
        private enum Storage: String, Hashable, Sendable {
            case notEntitled
            case notPermitted
            case notPrivileged
            case tooManyClients
            case invalidArgument
            case messageNotFound
            case duplicateResponse
            case wrongResponseKind
            case throttled
            case unsupportedEventType
            case alreadyAuthorizing
            case operationFailed
        }

        private var storage: Storage

        private init(_ storage: Storage) {
            self.storage = storage
        }

        /// The program is not signed with the
        /// `com.apple.developer.endpoint-security.client` entitlement.
        public static var notEntitled: Code {
            Code(.notEntitled)
        }

        /// The user has not given the program Full Disk Access.
        ///
        /// To take the user there, open
        /// `x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_AllFiles`.
        public static var notPermitted: Code {
            Code(.notPermitted)
        }

        /// The program does not run as root.
        public static var notPrivileged: Code {
            Code(.notPrivileged)
        }

        /// The system already serves as many clients as it allows.
        public static var tooManyClients: Code {
            Code(.tooManyClients)
        }

        /// An argument was not valid for the call.
        public static var invalidArgument: Code {
            Code(.invalidArgument)
        }

        /// The system no longer waits for an answer to the message, usually
        /// because it has been answered already.
        public static var messageNotFound: Code {
            Code(.messageNotFound)
        }

        /// The message has been answered already.
        public static var duplicateResponse: Code {
            Code(.duplicateResponse)
        }

        /// The message needs the other kind of answer: `authorizeOpen` takes
        /// flags, every other type takes a plain decision. The operation keeps
        /// waiting.
        public static var wrongResponseKind: Code {
            Code(.wrongResponseKind)
        }

        /// The call was made too often in a short time.
        public static var throttled: Code {
            Code(.throttled)
        }

        /// The running system does not know the type of event. The client is not
        /// subscribed to any of the types of the call.
        public static var unsupportedEventType: Code {
            Code(.unsupportedEventType)
        }

        /// The client already has a handler that authorizes this event.
        public static var alreadyAuthorizing: Code {
            Code(.alreadyAuthorizing)
        }

        /// Endpoint Security reported a failure without a reason.
        public static var operationFailed: Code {
            Code(.operationFailed)
        }
    }
}

extension EndpointSecurityError.Code: CustomStringConvertible {
    public var description: String {
        storage.rawValue
    }
}

extension EndpointSecurityError: CustomStringConvertible {
    public var description: String {
        "\(functionName) failed: \(code)"
    }
}

// MARK: - C results

// Every C function reports failure through one of four enumerations. Each
// initializer returns `nil` for success, so a call site reads
// `if let error = EndpointSecurityError(result, functionName: "…") { throw error }`.
extension EndpointSecurityError {
    package init?(_ result: es_new_client_result_t, functionName: String) {
        switch result {
        case ES_NEW_CLIENT_RESULT_SUCCESS:
            return nil
        case ES_NEW_CLIENT_RESULT_ERR_INVALID_ARGUMENT:
            self.init(code: .invalidArgument, functionName: functionName)
        case ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED:
            self.init(code: .notEntitled, functionName: functionName)
        case ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED:
            self.init(code: .notPermitted, functionName: functionName)
        case ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED:
            self.init(code: .notPrivileged, functionName: functionName)
        case ES_NEW_CLIENT_RESULT_ERR_TOO_MANY_CLIENTS:
            self.init(code: .tooManyClients, functionName: functionName)
        default:
            self.init(code: .operationFailed, functionName: functionName)
        }
    }

    package init?(_ result: es_return_t, functionName: String) {
        guard result != ES_RETURN_SUCCESS else {
            return nil
        }
        self.init(code: .operationFailed, functionName: functionName)
    }

    package init?(_ result: es_respond_result_t, functionName: String) {
        switch result {
        case ES_RESPOND_RESULT_SUCCESS:
            return nil
        case ES_RESPOND_RESULT_ERR_INVALID_ARGUMENT:
            self.init(code: .invalidArgument, functionName: functionName)
        case ES_RESPOND_RESULT_NOT_FOUND:
            self.init(code: .messageNotFound, functionName: functionName)
        case ES_RESPOND_RESULT_ERR_DUPLICATE_RESPONSE:
            self.init(code: .duplicateResponse, functionName: functionName)
        case ES_RESPOND_RESULT_ERR_EVENT_TYPE:
            self.init(code: .wrongResponseKind, functionName: functionName)
        default:
            self.init(code: .operationFailed, functionName: functionName)
        }
    }

    package init?(_ result: es_clear_cache_result_t, functionName: String) {
        switch result {
        case ES_CLEAR_CACHE_RESULT_SUCCESS:
            return nil
        case ES_CLEAR_CACHE_RESULT_ERR_THROTTLE:
            self.init(code: .throttled, functionName: functionName)
        default:
            self.init(code: .operationFailed, functionName: functionName)
        }
    }
}
