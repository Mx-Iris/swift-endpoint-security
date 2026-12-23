import Darwin
import EndpointSecurity
import EndpointSecurityCore
import EndpointSecurityTestSupport
import os
import Testing

@Suite
struct MessageTests {
    @Test("the common fields come from the C message")
    func commonFields() {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_SIGNAL, version: 10).configure {
            $0.time = timespec(tv_sec: 1_700_000_000, tv_nsec: 250_000_000)
            $0.mach_time = 42
            $0.seq_num = 7
            $0.global_seq_num = 9
        }.message

        #expect(message.version == 10)
        #expect(message.type == .notifySignal)
        #expect(message.timestamp == .milliseconds(1_700_000_000_250))
        #expect(message.machTime.rawValue == 42)
        #expect(message.sequenceNumber == 7)
        #expect(message.globalSequenceNumber == 9)
    }

    @Test("fields newer than the message are nil", arguments: [
        (version: 1, hasSequenceNumber: false, hasGlobalSequenceNumber: false),
        (version: 2, hasSequenceNumber: true, hasGlobalSequenceNumber: false),
        (version: 4, hasSequenceNumber: true, hasGlobalSequenceNumber: true),
    ])
    func olderVersions(version: UInt32, hasSequenceNumber: Bool, hasGlobalSequenceNumber: Bool) {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_FORK, version: version).message
        #expect((message.sequenceNumber != nil) == hasSequenceNumber)
        #expect((message.globalSequenceNumber != nil) == hasGlobalSequenceNumber)
    }

    @Test("only an authorization request has a deadline")
    func deadline() {
        let request = FabricatedMessage(ES_EVENT_TYPE_AUTH_EXEC, action: ES_ACTION_TYPE_AUTH)
            .configure { $0.deadline = 1234 }.message
        let notification = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_EXEC)
            .configure { $0.deadline = 1234 }.message

        #expect(request.isAuthorizationRequest)
        #expect(request.deadline?.rawValue == 1234)
        #expect(!notification.isAuthorizationRequest)
        #expect(notification.deadline == nil)
    }

    @Test("a notification says what became of the operation")
    func result() {
        func notification(
            _ type: es_event_type_t = ES_EVENT_TYPE_NOTIFY_EXEC, _ configure: (inout es_result_t) -> Void
        ) -> Message {
            FabricatedMessage(type).configure { configure(&$0.action.notify) }.message
        }
        let allowed = notification { $0.result.auth = ES_AUTH_RESULT_ALLOW }
        #expect(allowed.result == .allowed)
        #expect(!allowed.isDenied)
        let denied = notification { $0.result.auth = ES_AUTH_RESULT_DENY }
        #expect(denied.result == .denied)
        #expect(denied.isDenied)
        let request = FabricatedMessage(ES_EVENT_TYPE_AUTH_OPEN, action: ES_ACTION_TYPE_AUTH).message
        #expect(request.result == nil)
        #expect(!request.isDenied)
    }

    @Test("an open is denied when it asks for a flag that is not allowed", arguments: [
        (asked: FREAD, allowed: UInt32.max, isDenied: false),
        (asked: FREAD, allowed: UInt32(FREAD), isDenied: false),
        (asked: FREAD | FWRITE, allowed: UInt32(FREAD), isDenied: true),
        (asked: FREAD | O_CLOEXEC, allowed: UInt32(FREAD), isDenied: true),
        (asked: FREAD, allowed: 0, isDenied: true),
    ])
    func partlyAllowedOpen(asked: Int32, allowed: UInt32, isDenied: Bool) {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_OPEN).configure {
            $0.event.open.fflag = asked
            $0.action.notify.result_type = ES_RESULT_TYPE_FLAGS
            $0.action.notify.result.flags = allowed
        }.message
        #expect(message.result == .flags(allowed))
        #expect(message.isDenied == isDenied)
    }

    @Test("the memory lives until the last copy of the message is gone")
    func lifetime() {
        let isDeallocated = OSAllocatedUnfairLock(initialState: false)
        var copies: [Message] = []
        do {
            let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_EXIT) {
                isDeallocated.withLock { $0 = true }
            }.message
            copies = [message, message]
        }
        copies.removeLast()
        #expect(!isDeallocated.withLock { $0 })
        #expect(copies[0].type == .notifyExit)
        copies.removeAll()
        #expect(isDeallocated.withLock { $0 })
    }

    @Test("the C message is reachable for fields without a Swift counterpart")
    func rawAccess() {
        let fabricated = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_SIGNAL)
        fabricated.configure { $0.event.signal.sig = 9 }
        let signal = fabricated.message.withUnsafePointer { $0.pointee.event.signal.sig }
        #expect(signal == 9)
    }
}
