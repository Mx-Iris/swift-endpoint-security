import EndpointSecurity
@testable import EndpointSecurityEvents
import os
import Testing

private let allow = AuthorizationDecision.allow.response
private let deny = AuthorizationDecision.deny.response

@Suite
struct PendingAuthorizationTests {
    private final class Recorder: Sendable {
        let responses = OSAllocatedUnfairLock(initialState: [AuthorizationResponse]())
        let actionCount = OSAllocatedUnfairLock(initialState: 0)
    }

    private func makePending(_ recorder: Recorder) -> PendingAuthorization {
        PendingAuthorization { response in recorder.responses.withLock { $0.append(response) } }
    }

    @Test("the first answer is sent, later ones are not")
    func firstAnswerWins() {
        let recorder = Recorder()
        let pending = makePending(recorder)
        #expect(pending.answer(deny))
        #expect(!pending.answer(allow))
        #expect(recorder.responses.withLock { $0 } == [deny])
    }

    @Test("many threads answering at once send one answer")
    func concurrentAnswers() async {
        let recorder = Recorder()
        let pending = makePending(recorder)
        let winners = await withTaskGroup(of: Bool.self) { group in
            for index in 0 ..< 200 {
                group.addTask { pending.answer(index.isMultiple(of: 2) ? allow : deny) }
            }
            return await group.reduce(0) { $0 + ($1 ? 1 : 0) }
        }
        #expect(winners == 1)
        #expect(recorder.responses.withLock { $0 }.count == 1)
    }

    @Test("an answer runs each action once, also one that is added later")
    func actions() {
        let recorder = Recorder()
        let pending = makePending(recorder)
        let count: @Sendable () -> Void = { recorder.actionCount.withLock { $0 += 1 } }
        pending.onAnswer(count)
        #expect(recorder.actionCount.withLock { $0 } == 0)
        pending.answer(allow)
        pending.answer(allow)
        #expect(recorder.actionCount.withLock { $0 } == 1)
        pending.onAnswer(count)
        #expect(recorder.actionCount.withLock { $0 } == 2)
    }

    @Test("whoever answers is let go of with the answer, even when the request itself is kept", arguments: [true, false])
    func releasesSender(fallsBack: Bool) {
        final class Owner: Sendable {}
        weak var releasedOwner: Owner?
        let pending: PendingAuthorization
        do {
            let owner = Owner()
            releasedOwner = owner
            pending = PendingAuthorization { _ in withExtendedLifetime(owner) {} }
        }
        #expect(releasedOwner != nil)
        #expect(fallsBack ? pending.answerInstead(allow) : pending.answer(allow))
        #expect(releasedOwner == nil)
        withExtendedLifetime(pending) {}
    }

    @Test("only the fallback runs the actions meant for it", arguments: [true, false])
    func fallbackActions(fallsBack: Bool) {
        let recorder = Recorder()
        let pending = makePending(recorder)
        let count: @Sendable () -> Void = { recorder.actionCount.withLock { $0 += 1 } }
        pending.onAnswerInstead(count)
        if fallsBack {
            #expect(pending.answerInstead(deny))
        } else {
            #expect(pending.answer(deny))
            #expect(!pending.answerInstead(allow))
        }
        pending.onAnswerInstead(count)
        #expect(recorder.actionCount.withLock { $0 } == (fallsBack ? 2 : 0))
        #expect(recorder.responses.withLock { $0 } == [deny])
    }

    @Test("the fallback comes a margin before the deadline, but not before half of the time", arguments: [
        (milliseconds: 15000, margin: 2000, expected: 13000),
        (milliseconds: 4000, margin: 2000, expected: 2000),
        (milliseconds: 1000, margin: 2000, expected: 500),
        (milliseconds: 15000, margin: 0, expected: 15000),
        (milliseconds: 15000, margin: -5, expected: 15000),
    ])
    func fallbackTime(milliseconds: Int, margin: Int, expected: Int) {
        let start = MachAbsoluteTime(rawValue: 1_000_000_000)
        let deadline = MachAbsoluteTime(rawValue: start.rawValue + MachAbsoluteTime(.milliseconds(milliseconds)).rawValue)
        let time = PendingAuthorization.fallbackTime(
            receivedAt: start, deadline: deadline, margin: .milliseconds(margin)
        )
        let waited = MachAbsoluteTime(rawValue: time.rawValue - start.rawValue).duration
        #expect(abs((waited - .milliseconds(expected)) / .microseconds(1)) < 1)
    }

    @Test("a deadline in the past is due at once")
    func pastDeadline() {
        let time = PendingAuthorization.fallbackTime(
            receivedAt: MachAbsoluteTime(rawValue: 100), deadline: MachAbsoluteTime(rawValue: 50), margin: .seconds(2)
        )
        #expect(time.rawValue == 100)
    }

    @Test("durations convert to Mach time and back", arguments: [0, 1, 15, 86_400])
    func durations(seconds: Int) {
        let time = MachAbsoluteTime(.seconds(seconds))
        #expect(abs((time.duration - .seconds(seconds)) / .microseconds(1)) < 1)
    }
}

@Suite
struct DeadlineQueueTests {
    private func time(_ value: UInt64) -> MachAbsoluteTime {
        MachAbsoluteTime(rawValue: value)
    }

    @Test("values come out when they are due, the earliest first")
    func order() {
        var queue = DeadlineQueue<UInt64>()
        // A fixed permutation of 0 ..< 1000.
        for index in 0 ..< 1000 as Range<UInt64> {
            let value = index * 387 % 1000
            _ = queue.insert(value, at: time(value))
        }
        #expect(queue.firstTime == time(0))
        #expect(queue.removeDue(at: time(499)) == Array(0 ... 499))
        #expect(queue.count == 500)
        #expect(queue.removeDue(at: time(499)).isEmpty)
        #expect(queue.removeDue(at: time(5000)) == Array(500 ... 999))
        #expect(queue.firstTime == nil)
    }

    @Test("a removed value never comes out")
    func removal() {
        var queue = DeadlineQueue<String>()
        let first = queue.insert("first", at: time(1))
        _ = queue.insert("second", at: time(2))
        queue.remove(first)
        queue.remove(first)
        #expect(queue.firstTime == time(2))
        #expect(queue.removeDue(at: time(10)) == ["second"])
    }

    @Test("values that are removed long before they are due do not pile up")
    func compaction() {
        var queue = DeadlineQueue<Int>()
        let kept = queue.insert(-1, at: time(1_000_000))
        for index in 0 ..< 100_000 {
            queue.remove(queue.insert(index, at: time(UInt64(index) + 10)))
        }
        #expect(queue.count == 1)
        #expect(queue.entryCount < 2000)
        #expect(queue.removeDue(at: time(1_000_000)) == [-1])
        queue.remove(kept)
    }
}

@Suite
struct DeadlineSchedulerTests {
    @Test("an action runs at its time, a cancelled one never")
    func timing() async {
        let scheduler = DeadlineScheduler()
        let start = MachAbsoluteTime.now
        let interval = MachAbsoluteTime(.milliseconds(50)).rawValue
        let later = MachAbsoluteTime(rawValue: start.rawValue + interval)
        let cancelledRan = OSAllocatedUnfairLock(initialState: false)
        let cancelled = scheduler.schedule(at: later) { cancelledRan.withLock { $0 = true } }
        scheduler.cancel(cancelled)
        let end = await withCheckedContinuation { continuation in
            _ = scheduler.schedule(at: later) { continuation.resume(returning: MachAbsoluteTime.now) }
        }
        #expect(end >= later)
        #expect(!cancelledRan.withLock { $0 })
    }

    @Test("an earlier action moves the timer forward")
    func earlierAction() async {
        let scheduler = DeadlineScheduler()
        let now = MachAbsoluteTime.now.rawValue
        let order = OSAllocatedUnfairLock(initialState: [String]())
        await withCheckedContinuation { continuation in
            _ = scheduler.schedule(at: MachAbsoluteTime(rawValue: now + MachAbsoluteTime(.milliseconds(60)).rawValue)) {
                order.withLock { $0.append("late") }
                continuation.resume()
            }
            _ = scheduler.schedule(at: MachAbsoluteTime(rawValue: now + MachAbsoluteTime(.milliseconds(10)).rawValue)) {
                order.withLock { $0.append("early") }
            }
        }
        #expect(order.withLock { $0 } == ["early", "late"])
    }
}
