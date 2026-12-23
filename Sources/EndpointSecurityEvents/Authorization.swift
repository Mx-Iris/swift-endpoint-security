/// An answer to an authorization request.
///
/// Only the types in this library can conform, because each stands for one of
/// the two ways in which Endpoint Security takes answers.
public protocol AuthorizationAnswer: Hashable, Sendable {
    /// The answer in the form the connection sends.
    var response: AuthorizationResponse { get }
}

/// An answer in the form a connection sends.
public struct AuthorizationResponse: Hashable, Sendable {
    enum Content: Hashable, Sendable {
        case decision(isAllowed: Bool)
        case flags(UInt32)
    }

    var content: Content
    var cachesResult: Bool
}

/// Whether an operation may go ahead.
///
/// A denied launch looks harsh from outside: `posix_spawn` succeeds and the
/// new process is killed without a message. Other denied operations fail with
/// `EPERM`.
public struct AuthorizationDecision: AuthorizationAnswer {
    private var isAllowed: Bool
    private var cachesResult: Bool

    /// Lets the operation go ahead.
    public static var allow: AuthorizationDecision {
        allow(cachesResult: false)
    }

    /// Stops the operation.
    public static var deny: AuthorizationDecision {
        deny(cachesResult: false)
    }

    /// Lets the operation go ahead.
    ///
    /// - Parameter cachesResult: Whether the system may allow the same
    ///   operation itself from now on. The key depends on the event and is
    ///   usually the files involved, not the arguments; some events do not
    ///   support caching and ignore this.
    public static func allow(cachesResult: Bool) -> AuthorizationDecision {
        AuthorizationDecision(isAllowed: true, cachesResult: cachesResult)
    }

    /// Stops the operation.
    ///
    /// - Parameter cachesResult: Whether the system may deny the same
    ///   operation itself from now on; see ``allow(cachesResult:)``.
    public static func deny(cachesResult: Bool) -> AuthorizationDecision {
        AuthorizationDecision(isAllowed: false, cachesResult: cachesResult)
    }

    public var response: AuthorizationResponse {
        AuthorizationResponse(content: .decision(isAllowed: isAllowed), cachesResult: cachesResult)
    }
}
