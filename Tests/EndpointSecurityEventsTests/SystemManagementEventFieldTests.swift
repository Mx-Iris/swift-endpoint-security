import Darwin
import EndpointSecurity
import EndpointSecurityEvents
import EndpointSecurityTestSupport
import System
import Testing

// Every field gets a value of its own, so that reading the wrong one shows.
@Suite("SystemManagementEvents read each field from the matching C field")
struct SystemManagementEventFieldTests {
    @Test
    func xProtectMalwareDetected() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_XP_MALWARE_DETECTED)
        let body = message.allocate(es_event_xp_malware_detected_t.self)
        message.configure {
            body.pointee.signature_version = message.string("/signatureVersion/1")
            body.pointee.malware_identifier = message.string("/malwareIdentifier/2")
            body.pointee.incident_identifier = message.string("/incidentIdentifier/3")
            body.pointee.detected_path = message.string("/detectedPath/4")
            body.pointee.detected_executable = message.string("/detectedExecutable/5")
            $0.event.xp_malware_detected = body
        }
        let event = try #require(XProtectMalwareDetectedEvent(message.message))
        #expect(event.signatureVersion == "/signatureVersion/1")
        #expect(event.malwareIdentifier == "/malwareIdentifier/2")
        #expect(event.incidentIdentifier == "/incidentIdentifier/3")
        #expect(event.detectedPath == "/detectedPath/4")
        #expect(event.detectedExecutable == "/detectedExecutable/5")
    }

    @Test
    func xProtectMalwareDetectedInOldMessage() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_XP_MALWARE_DETECTED, version: 9)
        let body = message.allocate(es_event_xp_malware_detected_t.self)
        message.configure { $0.event.xp_malware_detected = body }
        let event = try #require(XProtectMalwareDetectedEvent(message.message))
        #expect(event.detectedExecutable == nil)
    }

    @Test
    func xProtectMalwareRemediated() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_XP_MALWARE_REMEDIATED)
        let body = message.allocate(es_event_xp_malware_remediated_t.self)
        message.configure {
            body.pointee.signature_version = message.string("/signatureVersion/1")
            body.pointee.malware_identifier = message.string("/malwareIdentifier/2")
            body.pointee.incident_identifier = message.string("/incidentIdentifier/3")
            body.pointee.action_type = message.string("/action/4")
            body.pointee.success = true
            body.pointee.result_description = message.string("/resultDescription/6")
            body.pointee.remediated_path = message.string("/remediatedPath/7")
            let remediatedProcessAuditToken = message.allocate(audit_token_t.self)
            remediatedProcessAuditToken.pointee = FabricatedMessage.auditToken(processIdentifier: 104)
            body.pointee.remediated_process_audit_token = remediatedProcessAuditToken
            $0.event.xp_malware_remediated = body
        }
        let event = try #require(XProtectMalwareRemediatedEvent(message.message))
        #expect(event.signatureVersion == "/signatureVersion/1")
        #expect(event.malwareIdentifier == "/malwareIdentifier/2")
        #expect(event.incidentIdentifier == "/incidentIdentifier/3")
        #expect(event.action == "/action/4")
        #expect(event.isSuccessful == true)
        #expect(event.resultDescription == "/resultDescription/6")
        #expect(event.remediatedPath == "/remediatedPath/7")
        #expect(event.remediatedProcessAuditToken?.processIdentifier == 104)
    }

    @Test
    func backgroundTaskManagementLaunchItemAdd() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD)
        let body = message.allocate(es_event_btm_launch_item_add_t.self)
        message.configure {
            body.pointee.instigator = message.process(identifier: 11, executablePath: "/instigator/1")
            let instigatorAuditToken = message.allocate(audit_token_t.self)
            instigatorAuditToken.pointee = FabricatedMessage.auditToken(processIdentifier: 26)
            body.pointee.instigator_token = instigatorAuditToken
            body.pointee.app = message.process(identifier: 33, executablePath: "/app/3")
            let appAuditToken = message.allocate(audit_token_t.self)
            appAuditToken.pointee = FabricatedMessage.auditToken(processIdentifier: 52)
            body.pointee.app_token = appAuditToken
            let item = message.allocate(es_btm_launch_item_t.self)
            item.pointee.item_type = ES_BTM_ITEM_TYPE_DAEMON
            item.pointee.managed = true
            item.pointee.uid = 501
            item.pointee.item_url = message.string("file:///item")
            item.pointee.app_url = message.string("file:///app")
            body.pointee.item = item
            body.pointee.executable_path = message.string("/executablePath/6")
            $0.event.btm_launch_item_add = body
        }
        let event = try #require(BackgroundTaskManagementLaunchItemAddEvent(message.message))
        #expect(event.instigator?.processIdentifier == 11)
        #expect(event.instigatorAuditToken?.processIdentifier == 26)
        #expect(event.app?.processIdentifier == 33)
        #expect(event.appAuditToken?.processIdentifier == 52)
        #expect(event.item == LaunchItem(type: .daemon, isLegacy: false, isManaged: true, userIdentifier: UserIdentifier(rawValue: 501), url: "file:///item", appURL: "file:///app"))
        #expect(event.executablePath == "/executablePath/6")
    }

    @Test
    func backgroundTaskManagementLaunchItemAddInOldMessage() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD, version: 7)
        let body = message.allocate(es_event_btm_launch_item_add_t.self)
        message.configure { $0.event.btm_launch_item_add = body }
        let event = try #require(BackgroundTaskManagementLaunchItemAddEvent(message.message))
        #expect(event.instigatorAuditToken == nil)
        #expect(event.appAuditToken == nil)
    }

    @Test
    func backgroundTaskManagementLaunchItemRemove() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_REMOVE)
        let body = message.allocate(es_event_btm_launch_item_remove_t.self)
        message.configure {
            body.pointee.instigator = message.process(identifier: 11, executablePath: "/instigator/1")
            let instigatorAuditToken = message.allocate(audit_token_t.self)
            instigatorAuditToken.pointee = FabricatedMessage.auditToken(processIdentifier: 26)
            body.pointee.instigator_token = instigatorAuditToken
            body.pointee.app = message.process(identifier: 33, executablePath: "/app/3")
            let appAuditToken = message.allocate(audit_token_t.self)
            appAuditToken.pointee = FabricatedMessage.auditToken(processIdentifier: 52)
            body.pointee.app_token = appAuditToken
            let item = message.allocate(es_btm_launch_item_t.self)
            item.pointee.item_type = ES_BTM_ITEM_TYPE_DAEMON
            item.pointee.managed = true
            item.pointee.uid = 501
            item.pointee.item_url = message.string("file:///item")
            item.pointee.app_url = message.string("file:///app")
            body.pointee.item = item
            $0.event.btm_launch_item_remove = body
        }
        let event = try #require(BackgroundTaskManagementLaunchItemRemoveEvent(message.message))
        #expect(event.instigator?.processIdentifier == 11)
        #expect(event.instigatorAuditToken?.processIdentifier == 26)
        #expect(event.app?.processIdentifier == 33)
        #expect(event.appAuditToken?.processIdentifier == 52)
        #expect(event.item == LaunchItem(type: .daemon, isLegacy: false, isManaged: true, userIdentifier: UserIdentifier(rawValue: 501), url: "file:///item", appURL: "file:///app"))
    }

    @Test
    func backgroundTaskManagementLaunchItemRemoveInOldMessage() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_REMOVE, version: 7)
        let body = message.allocate(es_event_btm_launch_item_remove_t.self)
        message.configure { $0.event.btm_launch_item_remove = body }
        let event = try #require(BackgroundTaskManagementLaunchItemRemoveEvent(message.message))
        #expect(event.instigatorAuditToken == nil)
        #expect(event.appAuditToken == nil)
    }

    @Test
    func profileAdd() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_PROFILE_ADD)
        let body = message.allocate(es_event_profile_add_t.self)
        message.configure {
            body.pointee.instigator = message.process(identifier: 11, executablePath: "/instigator/1")
            body.pointee.instigator_token = FabricatedMessage.auditToken(processIdentifier: 26)
            body.pointee.is_update = true
            let profile = message.allocate(es_profile_t.self)
            profile.pointee.identifier = message.string("com.example")
            profile.pointee.uuid = message.string("UUID")
            profile.pointee.install_source = ES_PROFILE_SOURCE_INSTALL
            profile.pointee.organization = message.string("Organization")
            profile.pointee.display_name = message.string("Name")
            profile.pointee.scope = message.string("System")
            body.pointee.profile = profile
            $0.event.profile_add = body
        }
        let event = try #require(ProfileAddEvent(message.message))
        #expect(event.instigator?.processIdentifier == 11)
        #expect(event.instigatorAuditToken?.processIdentifier == 26)
        #expect(event.isUpdate == true)
        #expect(event.profile == ConfigurationProfile(identifier: "com.example", uuid: "UUID", source: .manual, organization: "Organization", displayName: "Name", scope: "System"))
    }

    @Test
    func profileAddInOldMessage() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_PROFILE_ADD, version: 7)
        let body = message.allocate(es_event_profile_add_t.self)
        message.configure { $0.event.profile_add = body }
        let event = try #require(ProfileAddEvent(message.message))
        #expect(event.instigatorAuditToken == nil)
    }

    @Test
    func profileRemove() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_PROFILE_REMOVE)
        let body = message.allocate(es_event_profile_remove_t.self)
        message.configure {
            body.pointee.instigator = message.process(identifier: 11, executablePath: "/instigator/1")
            body.pointee.instigator_token = FabricatedMessage.auditToken(processIdentifier: 26)
            let profile = message.allocate(es_profile_t.self)
            profile.pointee.identifier = message.string("com.example")
            profile.pointee.uuid = message.string("UUID")
            profile.pointee.install_source = ES_PROFILE_SOURCE_INSTALL
            profile.pointee.organization = message.string("Organization")
            profile.pointee.display_name = message.string("Name")
            profile.pointee.scope = message.string("System")
            body.pointee.profile = profile
            $0.event.profile_remove = body
        }
        let event = try #require(ProfileRemoveEvent(message.message))
        #expect(event.instigator?.processIdentifier == 11)
        #expect(event.instigatorAuditToken?.processIdentifier == 26)
        #expect(event.profile == ConfigurationProfile(identifier: "com.example", uuid: "UUID", source: .manual, organization: "Organization", displayName: "Name", scope: "System"))
    }

    @Test
    func profileRemoveInOldMessage() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_PROFILE_REMOVE, version: 7)
        let body = message.allocate(es_event_profile_remove_t.self)
        message.configure { $0.event.profile_remove = body }
        let event = try #require(ProfileRemoveEvent(message.message))
        #expect(event.instigatorAuditToken == nil)
    }

    @Test
    func gatekeeperUserOverride() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_GATEKEEPER_USER_OVERRIDE)
        let body = message.allocate(es_event_gatekeeper_user_override_t.self)
        message.configure {
            body.pointee.file_type = ES_GATEKEEPER_USER_OVERRIDE_FILE_TYPE_PATH
            body.pointee.file.file_path = message.string("/only/a/path")
            $0.event.gatekeeper_user_override = body
        }
        let event = try #require(GatekeeperUserOverrideEvent(message.message))
        #expect(event.file == nil)
        #expect(event.path == "/only/a/path")
        #expect(event.sha256 == nil)
        #expect(event.signature == nil)
    }
}
