import Darwin
import EndpointSecurity
import EndpointSecurityEvents
import EndpointSecurityTestSupport
import System
import Testing

// Every field gets a value of its own, so that reading the wrong one shows.
@Suite("CommunicationEvents read each field from the matching C field")
struct CommunicationEventFieldTests {
    @Test
    func unixDomainSocketBind() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_UIPC_BIND)
        message.configure {
            $0.event.uipc_bind.dir = message.file(path: "/directory/1")
            $0.event.uipc_bind.filename = message.string("/name/2")
            $0.event.uipc_bind.mode = 21
        }
        let event = try #require(UnixDomainSocketBindEvent(message.message))
        #expect(event.directory.path == "/directory/1")
        #expect(event.name == "/name/2")
        #expect(event.mode == 21)
    }

    @Test
    func unixDomainSocketConnect() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_UIPC_CONNECT)
        message.configure {
            $0.event.uipc_connect.file = message.file(path: "/file/1")
            $0.event.uipc_connect.domain = 14
            $0.event.uipc_connect.type = 21
            $0.event.uipc_connect.protocol = 28
        }
        let event = try #require(UnixDomainSocketConnectEvent(message.message))
        #expect(event.file.path == "/file/1")
        #expect(event.domain == 14)
        #expect(event.type == 21)
        #expect(event.protocol == 28)
    }

    @Test
    func xpcConnect() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_XPC_CONNECT)
        let body = message.allocate(es_event_xpc_connect_t.self)
        message.configure {
            body.pointee.service_name = message.string("/serviceName/1")
            body.pointee.service_domain_type = es_xpc_domain_type_t(rawValue: 1)
            $0.event.xpc_connect = body
        }
        let event = try #require(XPCConnectEvent(message.message))
        #expect(event.serviceName == "/serviceName/1")
        #expect(event.serviceDomainType.rawValue == 1)
    }

    #if compiler(>=6.4)
    @Test
    func bootstrapCheckIn() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_BOOTSTRAP_CHECK_IN)
        let body = message.allocate(es_event_bootstrap_check_in_t.self)
        message.configure {
            body.pointee.instigator = message.process(identifier: 11, executablePath: "/instigator/1")
            body.pointee.instigator_token = FabricatedMessage.auditToken(processIdentifier: 26)
            body.pointee.service_name = message.string("/serviceName/3")
            $0.event.bootstrap_check_in = body
        }
        let event = try #require(BootstrapCheckInEvent(message.message))
        #expect(event.instigator?.processIdentifier == 11)
        #expect(event.instigatorAuditToken.processIdentifier == 26)
        #expect(event.serviceName == "/serviceName/3")
    }
    #endif

    #if compiler(>=6.4)
    @Test
    func bootstrapLookUp() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_BOOTSTRAP_LOOK_UP)
        let body = message.allocate(es_event_bootstrap_look_up_t.self)
        message.configure {
            body.pointee.instigator = message.process(identifier: 11, executablePath: "/instigator/1")
            body.pointee.instigator_token = FabricatedMessage.auditToken(processIdentifier: 26)
            body.pointee.service_name = message.string("/serviceName/3")
            body.pointee.target_type = ES_BOOTSTRAP_TARGET_TYPE_JOB
            body.pointee.target.job.job_label = message.string("com.example.job")
            $0.event.bootstrap_look_up = body
        }
        let event = try #require(BootstrapLookUpEvent(message.message))
        #expect(event.instigator?.processIdentifier == 11)
        #expect(event.instigatorAuditToken.processIdentifier == 26)
        #expect(event.serviceName == "/serviceName/3")
        guard case .job(let label, nil, nil) = event.target else {
            Issue.record("The target is \(event.target).")
            return
        }
        #expect(label == "com.example.job")
    }

    @Test
    func bootstrapLookUpOfJobWithRequirement() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_BOOTSTRAP_LOOK_UP)
        let body = message.allocate(es_event_bootstrap_look_up_t.self)
        let requirement = message.allocate(es_lightweight_code_requirement_t.self)
        message.configure {
            body.pointee.target_type = ES_BOOTSTRAP_TARGET_TYPE_JOB
            body.pointee.target.job.job_label = message.string("com.example.job")
            // The team stays without data: the requirement does not mention one.
            requirement.pointee.signing_id = message.string("com.example.program")
            body.pointee.target.job.lwcr = requirement
            $0.event.bootstrap_look_up = body
        }
        let event = try #require(BootstrapLookUpEvent(message.message))
        guard case .job(_, let teamIdentifier, let signingIdentifier) = event.target else {
            Issue.record("The target is \(event.target).")
            return
        }
        #expect(teamIdentifier == nil)
        #expect(signingIdentifier == "com.example.program")
    }

    @Test
    func bootstrapLookUpOfProcess() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_BOOTSTRAP_LOOK_UP)
        let body = message.allocate(es_event_bootstrap_look_up_t.self)
        message.configure {
            body.pointee.target_type = ES_BOOTSTRAP_TARGET_TYPE_PROCESS
            body.pointee.target.process.target = message.process(identifier: 31, executablePath: "/target/1")
            body.pointee.target.process.target_token = FabricatedMessage.auditToken(processIdentifier: 32)
            body.pointee.target.process.job_label = message.string("com.example.running")
            $0.event.bootstrap_look_up = body
        }
        let event = try #require(BootstrapLookUpEvent(message.message))
        guard case .process(let process, let auditToken, let jobLabel) = event.target else {
            Issue.record("The target is \(event.target).")
            return
        }
        #expect(process?.processIdentifier == 31)
        #expect(auditToken.processIdentifier == 32)
        #expect(jobLabel == "com.example.running")
    }
    #endif
}
