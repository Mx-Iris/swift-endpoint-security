internal import os

/// An authorization request that gets exactly one answer: from the handler, or
/// from the clock when the handler takes too long.
final class PendingAuthorization: Sendable {
    private struct State {
        var isAnswered = false
        var cancellations: [@Sendable () -> Void] = []
    }

    private let state = OSAllocatedUnfairLock(initialState: State())
    private let send: @Sendable (AuthorizationResponse) -> Void

    init(send: @escaping @Sendable (AuthorizationResponse) -> Void) {
        self.send = send
    }

    /// Sends `response` unless the request has been answered.
    ///
    /// - Returns: Whether this was the answer.
    @discardableResult
    func answer(_ response: AuthorizationResponse) -> Bool {
        let cancellations: [@Sendable () -> Void]? = state.withLock { state in
            guard !state.isAnswered else {
                return nil
            }
            state.isAnswered = true
            defer {
                state.cancellations = []
            }
            return state.cancellations
        }
        guard let cancellations else {
            return false
        }
        // The process that asked is waiting, so it comes first.
        send(response)
        for cancel in cancellations {
            cancel()
        }
        return true
    }

    /// Runs `cancellation` once the request is answered, at once when it is
    /// already.
    func onAnswer(_ cancellation: @escaping @Sendable () -> Void) {
        let isAnswered = state.withLock { state in
            if !state.isAnswered {
                state.cancellations.append(cancellation)
            }
            return state.isAnswered
        }
        if isAnswered {
            cancellation()
        }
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
