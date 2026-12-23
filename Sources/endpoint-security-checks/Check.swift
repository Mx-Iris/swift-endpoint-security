import EndpointSecurityCore

/// Why a check did not pass.
struct CheckFailure: Error, CustomStringConvertible {
    var description: String

    init(_ description: String) {
        self.description = description
    }
}

/// One behavior, checked against the real Endpoint Security.
struct Check: Sendable {
    /// What the check needs from the process that runs it.
    enum Requirement: String, Sendable {
        /// Entitled, root, with Full Disk Access.
        case root
        /// Entitled, but an ordinary user.
        case ordinaryUser
        /// Root without the entitlement. The system asks for root first, so an
        /// ordinary user would not learn that the entitlement is missing.
        case unentitled
        /// Entitled, an ordinary user, on macOS 27 or later.
        case descendants
    }

    var name: String
    var requirement: Requirement = .root
    /// Whether the check mostly waits. Such checks run at the same time.
    var isSlow = false
    var body: @Sendable () async throws -> Void
}

func expect(_ condition: Bool, _ explanation: @autoclosure () -> String) throws(CheckFailure) {
    guard condition else {
        throw CheckFailure(explanation())
    }
}

func expectEqual<Value: Equatable>(_ actual: Value, _ expected: Value, _ subject: String) throws(CheckFailure) {
    try expect(actual == expected, "\(subject): got \(actual), expected \(expected)")
}

/// Runs `body` and expects it to throw an error with `code`.
func expectError(_ code: EndpointSecurityError.Code, from body: () throws -> Void) throws {
    do {
        try body()
    } catch let error as EndpointSecurityError where error.code == code {
        return
    }
    throw CheckFailure("expected the error \(code), but nothing was thrown")
}
