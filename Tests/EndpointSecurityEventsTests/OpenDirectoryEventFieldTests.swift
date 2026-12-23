import Darwin
import EndpointSecurity
import EndpointSecurityEvents
import EndpointSecurityTestSupport
import System
import Testing

// Every field gets a value of its own, so that reading the wrong one shows.
@Suite("OpenDirectoryEvents read each field from the matching C field")
struct OpenDirectoryEventFieldTests {
    @Test
    func openDirectoryGroupAdd() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_OD_GROUP_ADD)
        let body = message.allocate(es_event_od_group_add_t.self)
        message.configure {
            body.pointee.instigator = message.process(identifier: 11, executablePath: "/instigator/1")
            body.pointee.instigator_token = FabricatedMessage.auditToken(processIdentifier: 26)
            body.pointee.error_code = 21
            body.pointee.group_name = message.string("/groupName/4")
            let member = message.allocate(es_od_member_id_t.self)
            member.pointee.member_type = ES_OD_MEMBER_TYPE_USER_NAME
            member.pointee.member_value.name = message.string("somebody")
            body.pointee.member = member
            body.pointee.node_name = message.string("/nodeName/6")
            body.pointee.db_path = message.string("/databasePath/7")
            $0.event.od_group_add = body
        }
        let event = try #require(OpenDirectoryGroupAddEvent(message.message))
        #expect(event.instigator?.processIdentifier == 11)
        #expect(event.instigatorAuditToken?.processIdentifier == 26)
        #expect(event.errorCode == 21)
        #expect(event.groupName == "/groupName/4")
        #expect(event.member == .userName("somebody"))
        #expect(event.nodeName == "/nodeName/6")
        #expect(event.databasePath == "/databasePath/7")
    }

    @Test
    func openDirectoryGroupAddInOldMessage() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_OD_GROUP_ADD, version: 7)
        let body = message.allocate(es_event_od_group_add_t.self)
        message.configure { $0.event.od_group_add = body }
        let event = try #require(OpenDirectoryGroupAddEvent(message.message))
        #expect(event.instigatorAuditToken == nil)
    }

    @Test
    func openDirectoryGroupRemove() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_OD_GROUP_REMOVE)
        let body = message.allocate(es_event_od_group_remove_t.self)
        message.configure {
            body.pointee.instigator = message.process(identifier: 11, executablePath: "/instigator/1")
            body.pointee.instigator_token = FabricatedMessage.auditToken(processIdentifier: 26)
            body.pointee.error_code = 21
            body.pointee.group_name = message.string("/groupName/4")
            let member = message.allocate(es_od_member_id_t.self)
            member.pointee.member_type = ES_OD_MEMBER_TYPE_USER_NAME
            member.pointee.member_value.name = message.string("somebody")
            body.pointee.member = member
            body.pointee.node_name = message.string("/nodeName/6")
            body.pointee.db_path = message.string("/databasePath/7")
            $0.event.od_group_remove = body
        }
        let event = try #require(OpenDirectoryGroupRemoveEvent(message.message))
        #expect(event.instigator?.processIdentifier == 11)
        #expect(event.instigatorAuditToken?.processIdentifier == 26)
        #expect(event.errorCode == 21)
        #expect(event.groupName == "/groupName/4")
        #expect(event.member == .userName("somebody"))
        #expect(event.nodeName == "/nodeName/6")
        #expect(event.databasePath == "/databasePath/7")
    }

    @Test
    func openDirectoryGroupRemoveInOldMessage() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_OD_GROUP_REMOVE, version: 7)
        let body = message.allocate(es_event_od_group_remove_t.self)
        message.configure { $0.event.od_group_remove = body }
        let event = try #require(OpenDirectoryGroupRemoveEvent(message.message))
        #expect(event.instigatorAuditToken == nil)
    }

    @Test
    func openDirectoryGroupSet() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_OD_GROUP_SET)
        let body = message.allocate(es_event_od_group_set_t.self)
        message.configure {
            body.pointee.instigator = message.process(identifier: 11, executablePath: "/instigator/1")
            body.pointee.instigator_token = FabricatedMessage.auditToken(processIdentifier: 26)
            body.pointee.error_code = 21
            body.pointee.group_name = message.string("/groupName/4")
            let members = message.allocate(es_od_member_id_array_t.self)
            let names = message.allocate(es_string_token_t.self, count: 2)
            names[0] = message.string("first")
            names[1] = message.string("second")
            members.pointee.member_type = ES_OD_MEMBER_TYPE_USER_NAME
            members.pointee.member_count = 2
            members.pointee.member_array.names = names
            body.pointee.members = members
            body.pointee.node_name = message.string("/nodeName/6")
            body.pointee.db_path = message.string("/databasePath/7")
            $0.event.od_group_set = body
        }
        let event = try #require(OpenDirectoryGroupSetEvent(message.message))
        #expect(event.instigator?.processIdentifier == 11)
        #expect(event.instigatorAuditToken?.processIdentifier == 26)
        #expect(event.errorCode == 21)
        #expect(event.groupName == "/groupName/4")
        #expect(event.members == [.userName("first"), .userName("second")])
        #expect(event.nodeName == "/nodeName/6")
        #expect(event.databasePath == "/databasePath/7")
    }

    @Test
    func openDirectoryGroupSetInOldMessage() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_OD_GROUP_SET, version: 7)
        let body = message.allocate(es_event_od_group_set_t.self)
        message.configure { $0.event.od_group_set = body }
        let event = try #require(OpenDirectoryGroupSetEvent(message.message))
        #expect(event.instigatorAuditToken == nil)
    }

    @Test
    func openDirectoryModifyPassword() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_OD_MODIFY_PASSWORD)
        let body = message.allocate(es_event_od_modify_password_t.self)
        message.configure {
            body.pointee.instigator = message.process(identifier: 11, executablePath: "/instigator/1")
            body.pointee.instigator_token = FabricatedMessage.auditToken(processIdentifier: 26)
            body.pointee.error_code = 21
            body.pointee.account_type = es_od_account_type_t(rawValue: 1)
            body.pointee.account_name = message.string("/accountName/5")
            body.pointee.node_name = message.string("/nodeName/6")
            body.pointee.db_path = message.string("/databasePath/7")
            $0.event.od_modify_password = body
        }
        let event = try #require(OpenDirectoryModifyPasswordEvent(message.message))
        #expect(event.instigator?.processIdentifier == 11)
        #expect(event.instigatorAuditToken?.processIdentifier == 26)
        #expect(event.errorCode == 21)
        #expect(event.accountType.rawValue == 1)
        #expect(event.accountName == "/accountName/5")
        #expect(event.nodeName == "/nodeName/6")
        #expect(event.databasePath == "/databasePath/7")
    }

    @Test
    func openDirectoryModifyPasswordInOldMessage() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_OD_MODIFY_PASSWORD, version: 7)
        let body = message.allocate(es_event_od_modify_password_t.self)
        message.configure { $0.event.od_modify_password = body }
        let event = try #require(OpenDirectoryModifyPasswordEvent(message.message))
        #expect(event.instigatorAuditToken == nil)
    }

    @Test
    func openDirectoryDisableUser() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_OD_DISABLE_USER)
        let body = message.allocate(es_event_od_disable_user_t.self)
        message.configure {
            body.pointee.instigator = message.process(identifier: 11, executablePath: "/instigator/1")
            body.pointee.instigator_token = FabricatedMessage.auditToken(processIdentifier: 26)
            body.pointee.error_code = 21
            body.pointee.user_name = message.string("/userName/4")
            body.pointee.node_name = message.string("/nodeName/5")
            body.pointee.db_path = message.string("/databasePath/6")
            $0.event.od_disable_user = body
        }
        let event = try #require(OpenDirectoryDisableUserEvent(message.message))
        #expect(event.instigator?.processIdentifier == 11)
        #expect(event.instigatorAuditToken?.processIdentifier == 26)
        #expect(event.errorCode == 21)
        #expect(event.userName == "/userName/4")
        #expect(event.nodeName == "/nodeName/5")
        #expect(event.databasePath == "/databasePath/6")
    }

    @Test
    func openDirectoryDisableUserInOldMessage() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_OD_DISABLE_USER, version: 7)
        let body = message.allocate(es_event_od_disable_user_t.self)
        message.configure { $0.event.od_disable_user = body }
        let event = try #require(OpenDirectoryDisableUserEvent(message.message))
        #expect(event.instigatorAuditToken == nil)
    }

    @Test
    func openDirectoryEnableUser() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_OD_ENABLE_USER)
        let body = message.allocate(es_event_od_enable_user_t.self)
        message.configure {
            body.pointee.instigator = message.process(identifier: 11, executablePath: "/instigator/1")
            body.pointee.instigator_token = FabricatedMessage.auditToken(processIdentifier: 26)
            body.pointee.error_code = 21
            body.pointee.user_name = message.string("/userName/4")
            body.pointee.node_name = message.string("/nodeName/5")
            body.pointee.db_path = message.string("/databasePath/6")
            $0.event.od_enable_user = body
        }
        let event = try #require(OpenDirectoryEnableUserEvent(message.message))
        #expect(event.instigator?.processIdentifier == 11)
        #expect(event.instigatorAuditToken?.processIdentifier == 26)
        #expect(event.errorCode == 21)
        #expect(event.userName == "/userName/4")
        #expect(event.nodeName == "/nodeName/5")
        #expect(event.databasePath == "/databasePath/6")
    }

    @Test
    func openDirectoryEnableUserInOldMessage() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_OD_ENABLE_USER, version: 7)
        let body = message.allocate(es_event_od_enable_user_t.self)
        message.configure { $0.event.od_enable_user = body }
        let event = try #require(OpenDirectoryEnableUserEvent(message.message))
        #expect(event.instigatorAuditToken == nil)
    }

    @Test
    func openDirectoryAttributeValueAdd() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_OD_ATTRIBUTE_VALUE_ADD)
        let body = message.allocate(es_event_od_attribute_value_add_t.self)
        message.configure {
            body.pointee.instigator = message.process(identifier: 11, executablePath: "/instigator/1")
            body.pointee.instigator_token = FabricatedMessage.auditToken(processIdentifier: 26)
            body.pointee.error_code = 21
            body.pointee.record_type = es_od_record_type_t(rawValue: 1)
            body.pointee.record_name = message.string("/recordName/5")
            body.pointee.attribute_name = message.string("/attributeName/6")
            body.pointee.attribute_value = message.string("/attributeValue/7")
            body.pointee.node_name = message.string("/nodeName/8")
            body.pointee.db_path = message.string("/databasePath/9")
            $0.event.od_attribute_value_add = body
        }
        let event = try #require(OpenDirectoryAttributeValueAddEvent(message.message))
        #expect(event.instigator?.processIdentifier == 11)
        #expect(event.instigatorAuditToken?.processIdentifier == 26)
        #expect(event.errorCode == 21)
        #expect(event.recordType.rawValue == 1)
        #expect(event.recordName == "/recordName/5")
        #expect(event.attributeName == "/attributeName/6")
        #expect(event.attributeValue == "/attributeValue/7")
        #expect(event.nodeName == "/nodeName/8")
        #expect(event.databasePath == "/databasePath/9")
    }

    @Test
    func openDirectoryAttributeValueAddInOldMessage() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_OD_ATTRIBUTE_VALUE_ADD, version: 7)
        let body = message.allocate(es_event_od_attribute_value_add_t.self)
        message.configure { $0.event.od_attribute_value_add = body }
        let event = try #require(OpenDirectoryAttributeValueAddEvent(message.message))
        #expect(event.instigatorAuditToken == nil)
    }

    @Test
    func openDirectoryAttributeValueRemove() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_OD_ATTRIBUTE_VALUE_REMOVE)
        let body = message.allocate(es_event_od_attribute_value_remove_t.self)
        message.configure {
            body.pointee.instigator = message.process(identifier: 11, executablePath: "/instigator/1")
            body.pointee.instigator_token = FabricatedMessage.auditToken(processIdentifier: 26)
            body.pointee.error_code = 21
            body.pointee.record_type = es_od_record_type_t(rawValue: 1)
            body.pointee.record_name = message.string("/recordName/5")
            body.pointee.attribute_name = message.string("/attributeName/6")
            body.pointee.attribute_value = message.string("/attributeValue/7")
            body.pointee.node_name = message.string("/nodeName/8")
            body.pointee.db_path = message.string("/databasePath/9")
            $0.event.od_attribute_value_remove = body
        }
        let event = try #require(OpenDirectoryAttributeValueRemoveEvent(message.message))
        #expect(event.instigator?.processIdentifier == 11)
        #expect(event.instigatorAuditToken?.processIdentifier == 26)
        #expect(event.errorCode == 21)
        #expect(event.recordType.rawValue == 1)
        #expect(event.recordName == "/recordName/5")
        #expect(event.attributeName == "/attributeName/6")
        #expect(event.attributeValue == "/attributeValue/7")
        #expect(event.nodeName == "/nodeName/8")
        #expect(event.databasePath == "/databasePath/9")
    }

    @Test
    func openDirectoryAttributeValueRemoveInOldMessage() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_OD_ATTRIBUTE_VALUE_REMOVE, version: 7)
        let body = message.allocate(es_event_od_attribute_value_remove_t.self)
        message.configure { $0.event.od_attribute_value_remove = body }
        let event = try #require(OpenDirectoryAttributeValueRemoveEvent(message.message))
        #expect(event.instigatorAuditToken == nil)
    }

    @Test
    func openDirectoryAttributeSet() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_OD_ATTRIBUTE_SET)
        let body = message.allocate(es_event_od_attribute_set_t.self)
        message.configure {
            body.pointee.instigator = message.process(identifier: 11, executablePath: "/instigator/1")
            body.pointee.instigator_token = FabricatedMessage.auditToken(processIdentifier: 26)
            body.pointee.error_code = 21
            body.pointee.record_type = es_od_record_type_t(rawValue: 1)
            body.pointee.record_name = message.string("/recordName/5")
            body.pointee.attribute_name = message.string("/attributeName/6")
            let attributeValues = message.allocate(es_string_token_t.self, count: 2)
            attributeValues[0] = message.string("attributeValues-0")
            attributeValues[1] = message.string("attributeValues-1")
            body.pointee.attribute_value_count = 2
            body.pointee.attribute_values = attributeValues
            body.pointee.node_name = message.string("/nodeName/8")
            body.pointee.db_path = message.string("/databasePath/9")
            $0.event.od_attribute_set = body
        }
        let event = try #require(OpenDirectoryAttributeSetEvent(message.message))
        #expect(event.instigator?.processIdentifier == 11)
        #expect(event.instigatorAuditToken?.processIdentifier == 26)
        #expect(event.errorCode == 21)
        #expect(event.recordType.rawValue == 1)
        #expect(event.recordName == "/recordName/5")
        #expect(event.attributeName == "/attributeName/6")
        #expect(event.attributeValues == ["attributeValues-0", "attributeValues-1"])
        #expect(event.nodeName == "/nodeName/8")
        #expect(event.databasePath == "/databasePath/9")
    }

    @Test
    func openDirectoryAttributeSetInOldMessage() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_OD_ATTRIBUTE_SET, version: 7)
        let body = message.allocate(es_event_od_attribute_set_t.self)
        message.configure { $0.event.od_attribute_set = body }
        let event = try #require(OpenDirectoryAttributeSetEvent(message.message))
        #expect(event.instigatorAuditToken == nil)
    }

    @Test
    func openDirectoryCreateUser() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_OD_CREATE_USER)
        let body = message.allocate(es_event_od_create_user_t.self)
        message.configure {
            body.pointee.instigator = message.process(identifier: 11, executablePath: "/instigator/1")
            body.pointee.instigator_token = FabricatedMessage.auditToken(processIdentifier: 26)
            body.pointee.error_code = 21
            body.pointee.user_name = message.string("/userName/4")
            body.pointee.node_name = message.string("/nodeName/5")
            body.pointee.db_path = message.string("/databasePath/6")
            $0.event.od_create_user = body
        }
        let event = try #require(OpenDirectoryCreateUserEvent(message.message))
        #expect(event.instigator?.processIdentifier == 11)
        #expect(event.instigatorAuditToken?.processIdentifier == 26)
        #expect(event.errorCode == 21)
        #expect(event.userName == "/userName/4")
        #expect(event.nodeName == "/nodeName/5")
        #expect(event.databasePath == "/databasePath/6")
    }

    @Test
    func openDirectoryCreateUserInOldMessage() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_OD_CREATE_USER, version: 7)
        let body = message.allocate(es_event_od_create_user_t.self)
        message.configure { $0.event.od_create_user = body }
        let event = try #require(OpenDirectoryCreateUserEvent(message.message))
        #expect(event.instigatorAuditToken == nil)
    }

    @Test
    func openDirectoryCreateGroup() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_OD_CREATE_GROUP)
        let body = message.allocate(es_event_od_create_group_t.self)
        message.configure {
            body.pointee.instigator = message.process(identifier: 11, executablePath: "/instigator/1")
            body.pointee.instigator_token = FabricatedMessage.auditToken(processIdentifier: 26)
            body.pointee.error_code = 21
            body.pointee.group_name = message.string("/groupName/4")
            body.pointee.node_name = message.string("/nodeName/5")
            body.pointee.db_path = message.string("/databasePath/6")
            $0.event.od_create_group = body
        }
        let event = try #require(OpenDirectoryCreateGroupEvent(message.message))
        #expect(event.instigator?.processIdentifier == 11)
        #expect(event.instigatorAuditToken?.processIdentifier == 26)
        #expect(event.errorCode == 21)
        #expect(event.groupName == "/groupName/4")
        #expect(event.nodeName == "/nodeName/5")
        #expect(event.databasePath == "/databasePath/6")
    }

    @Test
    func openDirectoryCreateGroupInOldMessage() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_OD_CREATE_GROUP, version: 7)
        let body = message.allocate(es_event_od_create_group_t.self)
        message.configure { $0.event.od_create_group = body }
        let event = try #require(OpenDirectoryCreateGroupEvent(message.message))
        #expect(event.instigatorAuditToken == nil)
    }

    @Test
    func openDirectoryDeleteUser() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_OD_DELETE_USER)
        let body = message.allocate(es_event_od_delete_user_t.self)
        message.configure {
            body.pointee.instigator = message.process(identifier: 11, executablePath: "/instigator/1")
            body.pointee.instigator_token = FabricatedMessage.auditToken(processIdentifier: 26)
            body.pointee.error_code = 21
            body.pointee.user_name = message.string("/userName/4")
            body.pointee.node_name = message.string("/nodeName/5")
            body.pointee.db_path = message.string("/databasePath/6")
            $0.event.od_delete_user = body
        }
        let event = try #require(OpenDirectoryDeleteUserEvent(message.message))
        #expect(event.instigator?.processIdentifier == 11)
        #expect(event.instigatorAuditToken?.processIdentifier == 26)
        #expect(event.errorCode == 21)
        #expect(event.userName == "/userName/4")
        #expect(event.nodeName == "/nodeName/5")
        #expect(event.databasePath == "/databasePath/6")
    }

    @Test
    func openDirectoryDeleteUserInOldMessage() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_OD_DELETE_USER, version: 7)
        let body = message.allocate(es_event_od_delete_user_t.self)
        message.configure { $0.event.od_delete_user = body }
        let event = try #require(OpenDirectoryDeleteUserEvent(message.message))
        #expect(event.instigatorAuditToken == nil)
    }

    @Test
    func openDirectoryDeleteGroup() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_OD_DELETE_GROUP)
        let body = message.allocate(es_event_od_delete_group_t.self)
        message.configure {
            body.pointee.instigator = message.process(identifier: 11, executablePath: "/instigator/1")
            body.pointee.instigator_token = FabricatedMessage.auditToken(processIdentifier: 26)
            body.pointee.error_code = 21
            body.pointee.group_name = message.string("/groupName/4")
            body.pointee.node_name = message.string("/nodeName/5")
            body.pointee.db_path = message.string("/databasePath/6")
            $0.event.od_delete_group = body
        }
        let event = try #require(OpenDirectoryDeleteGroupEvent(message.message))
        #expect(event.instigator?.processIdentifier == 11)
        #expect(event.instigatorAuditToken?.processIdentifier == 26)
        #expect(event.errorCode == 21)
        #expect(event.groupName == "/groupName/4")
        #expect(event.nodeName == "/nodeName/5")
        #expect(event.databasePath == "/databasePath/6")
    }

    @Test
    func openDirectoryDeleteGroupInOldMessage() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_OD_DELETE_GROUP, version: 7)
        let body = message.allocate(es_event_od_delete_group_t.self)
        message.configure { $0.event.od_delete_group = body }
        let event = try #require(OpenDirectoryDeleteGroupEvent(message.message))
        #expect(event.instigatorAuditToken == nil)
    }
}
