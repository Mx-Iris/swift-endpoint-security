internal import os

/// An authorization request that gets exactly one answer: from the handler, or
/// from the clock when the handler takes too long.
final class PendingAuthorization: Sendable {
    private enum Outcome {
        case decided
        case fellBack
    }

    private struct Waiting {
        var send: @Sendable (AuthorizationResponse) -> Void
        var answerActions: [@Sendable () -> Void] = []
        var fallbackActions: [@Sendable () -> Void] = []
    }

    /// An answered request lets go of everything it needed for the answer. The
    /// task of a handler that never returns keeps the request forever, and must
    /// not keep the client with it.
    private enum State {
        case waiting(Waiting)
        case answered(Outcome)
    }

    private let state: OSAllocatedUnfairLock<State>

    init(send: @escaping @Sendable (AuthorizationResponse) -> Void) {
        state = OSAllocatedUnfairLock(initialState: .waiting(Waiting(send: send)))
    }

    /// Sends the decision of the handler unless the request has been answered.
    ///
    /// - Returns: Whether this was the answer.
    @discardableResult
    func answer(_ response: AuthorizationResponse) -> Bool {
        finish(with: response, as: .decided)
    }

    /// Sends the fallback unless the request has been answered.
    ///
    /// - Returns: Whether this was the answer.
    @discardableResult
    func answerInstead(_ response: AuthorizationResponse) -> Bool {
        finish(with: response, as: .fellBack)
    }

    /// Runs `action` once the request is answered, at once when it is already.
    /// The action must be short: it runs where the answer is given.
    func onAnswer(_ action: @escaping @Sendable () -> Void) {
        let isAnswered = state.withLock { state in
            guard case .waiting(var waiting) = state else {
                return true
            }
            waiting.answerActions.append(action)
            state = .waiting(waiting)
            return false
        }
        if isAnswered {
            action()
        }
    }

    /// Like ``onAnswer(_:)``, but only when the answer is the fallback.
    func onAnswerInstead(_ action: @escaping @Sendable () -> Void) {
        let hasFallenBack = state.withLock { state in
            switch state {
            case .waiting(var waiting):
                waiting.fallbackActions.append(action)
                state = .waiting(waiting)
                return false
            case .answered(let outcome):
                return outcome == .fellBack
            }
        }
        if hasFallenBack {
            action()
        }
    }

    private func finish(with response: AuthorizationResponse, as outcome: Outcome) -> Bool {
        let waiting: Waiting? = state.withLock { state in
            guard case .waiting(let waiting) = state else {
                return nil
            }
            state = .answered(outcome)
            return waiting
        }
        guard let waiting else {
            return false
        }
        // The process that asked is waiting, so it comes first.
        waiting.send(response)
        for action in waiting.answerActions {
            action()
        }
        if outcome == .fellBack {
            for action in waiting.fallbackActions {
                action()
            }
        }
        return true
    }

    /// When to stop waiting for the handler: `margin` before the deadline, but
    /// never before half of the time has passed.
    static func fallbackTime(
        receivedAt start: MachAbsoluteTime, deadline: MachAbsoluteTime, margin: Duration
    ) -> MachAbsoluteTime {
        guard deadline > start else {
            return start
        }
        let interval = deadline.rawValue - start.rawValue
        let marginInterval = min(MachAbsoluteTime(margin).rawValue, interval / 2)
        return MachAbsoluteTime(rawValue: deadline.rawValue - marginInterval)
    }
}

extension MachAbsoluteTime {
    /// The number of units that span `duration`, 0 for a negative one.
    init(_ duration: Duration) {
        let components = duration.components
        guard components.seconds >= 0, components.attoseconds >= 0 else {
            self.init(rawValue: 0)
            return
        }
        // Units per second, measured with the conversion the other way.
        let probe: UInt64 = 1 << 32
        let nanosecondsPerProbe = MachAbsoluteTime(rawValue: probe).nanoseconds
        let nanoseconds = UInt64(components.seconds) &* 1_000_000_000 &+ UInt64(components.attoseconds / 1_000_000_000)
        let product = nanoseconds.multipliedFullWidth(by: probe)
        self.init(rawValue: product.high < nanosecondsPerProbe
            ? nanosecondsPerProbe.dividingFullWidth(product).quotient
            : .max)
    }
}
