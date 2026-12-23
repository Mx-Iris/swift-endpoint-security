import Darwin
import EndpointSecurity
import EndpointSecurityEvents
import EndpointSecurityTestSupport
import System
import Testing

// Every field gets a value of its own, so that reading the wrong one shows.
@Suite("AuthorizationRightEvents read each field from the matching C field")
struct AuthorizationRightEventFieldTests {
    @Test
    func authorizationPetition() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_AUTHORIZATION_PETITION)
        let body = message.allocate(es_event_authorization_petition_t.self)
        message.configure {
            body.pointee.instigator = message.process(identifier: 11, executablePath: "/instigator/1")
            body.pointee.instigator_token = FabricatedMessage.auditToken(processIdentifier: 26)
            body.pointee.petitioner = message.process(identifier: 33, executablePath: "/petitioner/3")
            body.pointee.petitioner_token = FabricatedMessage.auditToken(processIdentifier: 52)
            body.pointee.flags = 35
            let rights = message.allocate(es_string_token_t.self, count: 2)
            rights[0] = message.string("rights-0")
            rights[1] = message.string("rights-1")
            body.pointee.right_count = 2
            body.pointee.rights = rights
            $0.event.authorization_petition = body
        }
        let event = try #require(AuthorizationPetitionEvent(message.message))
        #expect(event.instigator?.processIdentifier == 11)
        #expect(event.instigatorAuditToken?.processIdentifier == 26)
        #expect(event.petitioner?.processIdentifier == 33)
        #expect(event.petitionerAuditToken?.processIdentifier == 52)
        #expect(event.flags == 35)
        #expect(event.rights == ["rights-0", "rights-1"])
    }

    @Test
    func authorizationPetitionInOldMessage() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_AUTHORIZATION_PETITION, version: 7)
        let body = message.allocate(es_event_authorization_petition_t.self)
        message.configure { $0.event.authorization_petition = body }
        let event = try #require(AuthorizationPetitionEvent(message.message))
        #expect(event.instigatorAuditToken == nil)
        #expect(event.petitionerAuditToken == nil)
    }

    @Test
    func authorizationJudgement() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_AUTHORIZATION_JUDGEMENT)
        let body = message.allocate(es_event_authorization_judgement_t.self)
        message.configure {
            body.pointee.instigator = message.process(identifier: 11, executablePath: "/instigator/1")
            body.pointee.instigator_token = FabricatedMessage.auditToken(processIdentifier: 26)
            body.pointee.petitioner = message.process(identifier: 33, executablePath: "/petitioner/3")
            body.pointee.petitioner_token = FabricatedMessage.auditToken(processIdentifier: 52)
            body.pointee.return_code = 35
            let results = message.allocate(es_authorization_result_t.self, count: 2)
            results[0].right_name = message.string("first.right")
            results[1].right_name = message.string("second.right")
            results[1].rule_class = ES_AUTHORIZATION_RULE_CLASS_DENY
            results[0].granted = true
            body.pointee.results = results
            body.pointee.result_count = 2
            $0.event.authorization_judgement = body
        }
        let event = try #require(AuthorizationJudgementEvent(message.message))
        #expect(event.instigator?.processIdentifier == 11)
        #expect(event.instigatorAuditToken?.processIdentifier == 26)
        #expect(event.petitioner?.processIdentifier == 33)
        #expect(event.petitionerAuditToken?.processIdentifier == 52)
        #expect(event.returnCode == 35)
        #expect(event.results.map(\.rightName) == ["first.right", "second.right"])
        #expect(event.results.map(\.isGranted) == [true, false])
        #expect(event.results.last?.ruleClass == .deny)
    }

    @Test
    func authorizationJudgementInOldMessage() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_AUTHORIZATION_JUDGEMENT, version: 7)
        let body = message.allocate(es_event_authorization_judgement_t.self)
        message.configure { $0.event.authorization_judgement = body }
        let event = try #require(AuthorizationJudgementEvent(message.message))
        #expect(event.instigatorAuditToken == nil)
        #expect(event.petitionerAuditToken == nil)
    }

    @Test
    func tccModify() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_TCC_MODIFY)
        let body = message.allocate(es_event_tcc_modify_t.self)
        message.configure {
            body.pointee.service = message.string("/service/1")
            body.pointee.identity = message.string("/identity/2")
            body.pointee.identity_type = es_tcc_identity_type_t(rawValue: 1)
            body.pointee.update_type = es_tcc_event_type_t(rawValue: 1)
            body.pointee.right = es_tcc_authorization_right_t(rawValue: 1)
            body.pointee.reason = es_tcc_authorization_reason_t(rawValue: 1)
            body.pointee.instigator = message.process(identifier: 77, executablePath: "/instigator/7")
            body.pointee.instigator_token = FabricatedMessage.auditToken(processIdentifier: 104)
            body.pointee.responsible = message.process(identifier: 99, executablePath: "/responsibleProcess/9")
            let responsibleAuditToken = message.allocate(audit_token_t.self)
            responsibleAuditToken.pointee = FabricatedMessage.auditToken(processIdentifier: 130)
            body.pointee.responsible_token = responsibleAuditToken
            $0.event.tcc_modify = body
        }
        let event = try #require(TCCModifyEvent(message.message))
        #expect(event.service == "/service/1")
        #expect(event.identity == "/identity/2")
        #expect(event.identityType.rawValue == 1)
        #expect(event.change.rawValue == 1)
        #expect(event.right.rawValue == 1)
        #expect(event.reason.rawValue == 1)
        #expect(event.instigator?.processIdentifier == 77)
        #expect(event.instigatorAuditToken.processIdentifier == 104)
        #expect(event.responsibleProcess?.processIdentifier == 99)
        #expect(event.responsibleAuditToken?.processIdentifier == 130)
    }
}
