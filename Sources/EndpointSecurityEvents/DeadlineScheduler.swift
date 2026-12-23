internal import Dispatch
internal import os

/// Runs actions at their time, with one timer for all of them.
///
/// The timer is strict: an ordinary one may fire late by a tenth of its
/// interval, which for a deadline 15 seconds away is almost all of the margin.
final class DeadlineScheduler: Sendable {
    typealias Action = @Sendable () -> Void
    typealias Identifier = DeadlineQueue<Action>.Identifier

    private struct State {
        var queue = DeadlineQueue<Action>()
        var timerTime: MachAbsoluteTime?
    }

    private let state = OSAllocatedUnfairLock(initialState: State())

    // The concrete class: storing `any DispatchSourceTimer` crashes the
    // compiler when the deployment target is older than macOS 13.3.
    private let timer: DispatchSource

    init() {
        let queue = DispatchQueue(label: "EndpointSecurityClient.deadlines", qos: .userInteractive)
        timer = DispatchSource.makeTimerSource(flags: .strict, queue: queue) as! DispatchSource
        timer.setEventHandler { [weak self] in
            self?.runDueActions()
        }
        timer.activate()
    }

    deinit {
        timer.cancel()
    }

    func schedule(at time: MachAbsoluteTime, _ action: @escaping Action) -> Identifier {
        state.withLock { state in
            let identifier = state.queue.insert(action, at: time)
            setTimer(&state)
            return identifier
        }
    }

    func cancel(_ identifier: Identifier) {
        // The timer stays as it is. If it fires for nothing it sets itself to
        // the next time, which is cheaper than setting it on every answer.
        state.withLock { $0.queue.remove(identifier) }
    }

    private func runDueActions() {
        let actions = state.withLock { state in
            state.timerTime = nil
            let actions = state.queue.removeDue(at: .now)
            setTimer(&state)
            return actions
        }
        for action in actions {
            action()
        }
    }

    private func setTimer(_ state: inout State) {
        guard let time = state.queue.firstTime else {
            return
        }
        if let timerTime = state.timerTime, timerTime <= time {
            return
        }
        state.timerTime = time
        (timer as any DispatchSourceTimer).schedule(
            deadline: DispatchTime(uptimeNanoseconds: time.nanoseconds), leeway: .nanoseconds(0)
        )
    }
}
