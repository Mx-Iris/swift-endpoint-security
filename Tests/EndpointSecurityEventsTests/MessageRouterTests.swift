import EndpointSecurity
@testable import EndpointSecurityEvents
import EndpointSecurityTestSupport
import os
import Testing

@Suite
struct MessageRouterTests {
    private func message(_ type: es_event_type_t) -> Message {
        FabricatedMessage(type).message
    }

    @Test("a message reaches every receiver of its type and no other")
    func routing() {
        let router = MessageRouter()
        let received = OSAllocatedUnfairLock(initialState: [String]())
        _ = router.add({ _ in received.withLock { $0.append("first") } }, for: [.notifyFork])
        _ = router.add({ _ in received.withLock { $0.append("second") } }, for: [.notifyFork, .notifyExit])
        router.route(message(ES_EVENT_TYPE_NOTIFY_FORK))
        #expect(Set(received.withLock { $0 }) == ["first", "second"])
        router.route(message(ES_EVENT_TYPE_NOTIFY_EXIT))
        #expect(received.withLock { $0 }.count { $0 == "second" } == 2)
        router.route(message(ES_EVENT_TYPE_NOTIFY_SIGNAL))
        #expect(received.withLock { $0 }.count == 3)
    }

    @Test("only the first receiver of a type makes it new, only the last leaves it unused")
    func subscriptions() {
        let router = MessageRouter()
        let (first, newTypes) = router.add({ _ in }, for: [.notifyFork])
        #expect(newTypes == [.notifyFork])
        let (second, moreTypes) = router.add({ _ in }, for: [.notifyFork, .notifyExit])
        #expect(moreTypes == [.notifyExit])
        #expect(router.remove(first) == [])
        #expect(router.remove(second) == [.notifyFork, .notifyExit])
        #expect(router.remove(second) == [])
    }
}

@Suite
struct SequenceGapCounterTests {
    private func message(_ type: es_event_type_t, number: UInt64, version: UInt32 = 10) -> Message {
        FabricatedMessage(type, version: version).configure { $0.seq_num = number }.message
    }

    @Test("a gap in the numbers of a type is what was lost")
    func gaps() {
        var counter = SequenceGapCounter(firstNumbers: FirstSequenceNumbers())
        // Nothing is known about what came before the first message.
        #expect(counter.droppedCount(before: message(ES_EVENT_TYPE_NOTIFY_OPEN, number: 10)) == 0)
        #expect(counter.droppedCount(before: message(ES_EVENT_TYPE_NOTIFY_OPEN, number: 11)) == 0)
        #expect(counter.droppedCount(before: message(ES_EVENT_TYPE_NOTIFY_OPEN, number: 15)) == 3)
        #expect(counter.droppedCount(before: message(ES_EVENT_TYPE_NOTIFY_OPEN, number: 16)) == 0)
    }

    @Test("what was lost before anybody read is counted with the first message")
    func gapAtTheBeginning() {
        let firstNumbers = FirstSequenceNumbers()
        for number in 10 ... 14 as ClosedRange<UInt64> {
            firstNumbers.record(message(ES_EVENT_TYPE_NOTIFY_OPEN, number: number))
        }
        var counter = SequenceGapCounter(firstNumbers: firstNumbers)
        #expect(counter.droppedCount(before: message(ES_EVENT_TYPE_NOTIFY_OPEN, number: 14)) == 4)
        #expect(counter.droppedCount(before: message(ES_EVENT_TYPE_NOTIFY_OPEN, number: 15)) == 0)
    }

    @Test("each type has its own numbers")
    func types() {
        var counter = SequenceGapCounter(firstNumbers: FirstSequenceNumbers())
        #expect(counter.droppedCount(before: message(ES_EVENT_TYPE_NOTIFY_OPEN, number: 10)) == 0)
        #expect(counter.droppedCount(before: message(ES_EVENT_TYPE_NOTIFY_CLOSE, number: 500)) == 0)
        #expect(counter.droppedCount(before: message(ES_EVENT_TYPE_NOTIFY_OPEN, number: 12)) == 1)
    }

    @Test("messages without numbers never count as a gap")
    func oldMessages() {
        var counter = SequenceGapCounter(firstNumbers: FirstSequenceNumbers())
        #expect(counter.droppedCount(before: message(ES_EVENT_TYPE_NOTIFY_OPEN, number: 1, version: 1)) == 0)
        #expect(counter.droppedCount(before: message(ES_EVENT_TYPE_NOTIFY_OPEN, number: 9, version: 1)) == 0)
    }
}
