import Darwin
import EndpointSecurity
import EndpointSecurityEvents
import EndpointSecurityTestSupport
import System
import Testing

// Every field gets a value of its own, so that reading the wrong one shows.
@Suite("LoginEvents read each field from the matching C field")
struct LoginEventFieldTests {
    @Test
    func loginWindowSessionLogin() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_LW_SESSION_LOGIN)
        let body = message.allocate(es_event_lw_session_login_t.self)
        message.configure {
            body.pointee.username = message.string("/userName/1")
            body.pointee.graphical_session_id = 14
            $0.event.lw_session_login = body
        }
        let event = try #require(LoginWindowSessionLoginEvent(message.message))
        #expect(event.userName == "/userName/1")
        #expect(event.graphicalSessionIdentifier == 14)
    }

    @Test
    func loginWindowSessionLogout() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_LW_SESSION_LOGOUT)
        let body = message.allocate(es_event_lw_session_logout_t.self)
        message.configure {
            body.pointee.username = message.string("/userName/1")
            body.pointee.graphical_session_id = 14
            $0.event.lw_session_logout = body
        }
        let event = try #require(LoginWindowSessionLogoutEvent(message.message))
        #expect(event.userName == "/userName/1")
        #expect(event.graphicalSessionIdentifier == 14)
    }

    @Test
    func loginWindowSessionLock() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_LW_SESSION_LOCK)
        let body = message.allocate(es_event_lw_session_lock_t.self)
        message.configure {
            body.pointee.username = message.string("/userName/1")
            body.pointee.graphical_session_id = 14
            $0.event.lw_session_lock = body
        }
        let event = try #require(LoginWindowSessionLockEvent(message.message))
        #expect(event.userName == "/userName/1")
        #expect(event.graphicalSessionIdentifier == 14)
    }

    @Test
    func loginWindowSessionUnlock() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_LW_SESSION_UNLOCK)
        let body = message.allocate(es_event_lw_session_unlock_t.self)
        message.configure {
            body.pointee.username = message.string("/userName/1")
            body.pointee.graphical_session_id = 14
            $0.event.lw_session_unlock = body
        }
        let event = try #require(LoginWindowSessionUnlockEvent(message.message))
        #expect(event.userName == "/userName/1")
        #expect(event.graphicalSessionIdentifier == 14)
    }

    @Test(arguments: [true, false])
    func screenSharingAttach(isSuccessful: Bool) throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_SCREENSHARING_ATTACH)
        let body = message.allocate(es_event_screensharing_attach_t.self)
        message.configure {
            body.pointee.success = isSuccessful
            body.pointee.source_address_type = es_address_type_t(rawValue: 1)
            body.pointee.source_address = message.string("/sourceAddress/3")
            body.pointee.viewer_appleid = message.string("/viewerAppleAccount/4")
            body.pointee.authentication_type = message.string("/authenticationType/5")
            body.pointee.authentication_username = message.string("/authenticationUserName/6")
            body.pointee.session_username = message.string("/sessionUserName/7")
            body.pointee.existing_session = !isSuccessful
            body.pointee.graphical_session_id = 63
            $0.event.screensharing_attach = body
        }
        let event = try #require(ScreenSharingAttachEvent(message.message))
        #expect(event.isSuccessful == isSuccessful)
        #expect(event.sourceAddressType.rawValue == 1)
        #expect(event.sourceAddress == "/sourceAddress/3")
        #expect(event.viewerAppleAccount == "/viewerAppleAccount/4")
        #expect(event.authenticationType == "/authenticationType/5")
        #expect(event.authenticationUserName == "/authenticationUserName/6")
        #expect(event.sessionUserName == "/sessionUserName/7")
        #expect(event.isExistingSession == !isSuccessful)
        #expect(event.graphicalSessionIdentifier == 63)
    }

    @Test
    func screenSharingDetach() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_SCREENSHARING_DETACH)
        let body = message.allocate(es_event_screensharing_detach_t.self)
        message.configure {
            body.pointee.source_address_type = es_address_type_t(rawValue: 1)
            body.pointee.source_address = message.string("/sourceAddress/2")
            body.pointee.viewer_appleid = message.string("/viewerAppleAccount/3")
            body.pointee.graphical_session_id = 28
            $0.event.screensharing_detach = body
        }
        let event = try #require(ScreenSharingDetachEvent(message.message))
        #expect(event.sourceAddressType.rawValue == 1)
        #expect(event.sourceAddress == "/sourceAddress/2")
        #expect(event.viewerAppleAccount == "/viewerAppleAccount/3")
        #expect(event.graphicalSessionIdentifier == 28)
    }

    @Test
    func openSSHLogin() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_OPENSSH_LOGIN)
        let body = message.allocate(es_event_openssh_login_t.self)
        message.configure {
            body.pointee.success = false
            body.pointee.result_type = es_openssh_login_result_type_t(rawValue: 1)
            body.pointee.source_address_type = es_address_type_t(rawValue: 2)
            body.pointee.source_address = message.string("/sourceAddress/4")
            body.pointee.username = message.string("/userName/5")
            body.pointee.has_uid = true
            body.pointee.uid.uid = 77
            $0.event.openssh_login = body
        }
        let event = try #require(OpenSSHLoginEvent(message.message))
        #expect(event.isSuccessful == false)
        #expect(event.result.rawValue == 1)
        #expect(event.sourceAddressType.rawValue == 2)
        #expect(event.sourceAddress == "/sourceAddress/4")
        #expect(event.userName == "/userName/5")
        #expect(event.userIdentifier?.rawValue == 77)
    }

    @Test
    func openSSHLogout() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_OPENSSH_LOGOUT)
        let body = message.allocate(es_event_openssh_logout_t.self)
        message.configure {
            body.pointee.source_address_type = es_address_type_t(rawValue: 1)
            body.pointee.source_address = message.string("/sourceAddress/2")
            body.pointee.username = message.string("/userName/3")
            body.pointee.uid = 28
            $0.event.openssh_logout = body
        }
        let event = try #require(OpenSSHLogoutEvent(message.message))
        #expect(event.sourceAddressType.rawValue == 1)
        #expect(event.sourceAddress == "/sourceAddress/2")
        #expect(event.userName == "/userName/3")
        #expect(event.userIdentifier.rawValue == 28)
    }

    @Test
    func loginLogin() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_LOGIN_LOGIN)
        let body = message.allocate(es_event_login_login_t.self)
        message.configure {
            body.pointee.success = false
            body.pointee.failure_message = message.string("/failureMessage/2")
            body.pointee.username = message.string("/userName/3")
            body.pointee.has_uid = true
            body.pointee.uid.uid = 77
            $0.event.login_login = body
        }
        let event = try #require(LoginLoginEvent(message.message))
        #expect(event.isSuccessful == false)
        #expect(event.failureMessage == "/failureMessage/2")
        #expect(event.userName == "/userName/3")
        #expect(event.userIdentifier?.rawValue == 77)
    }

    @Test
    func loginLogout() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_LOGIN_LOGOUT)
        let body = message.allocate(es_event_login_logout_t.self)
        message.configure {
            body.pointee.username = message.string("/userName/1")
            body.pointee.uid = 14
            $0.event.login_logout = body
        }
        let event = try #require(LoginLogoutEvent(message.message))
        #expect(event.userName == "/userName/1")
        #expect(event.userIdentifier.rawValue == 14)
    }

    @Test
    func su() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_SU)
        let body = message.allocate(es_event_su_t.self)
        message.configure {
            body.pointee.success = false
            body.pointee.failure_message = message.string("/failureMessage/2")
            body.pointee.from_uid = 21
            body.pointee.from_username = message.string("/originalUserName/4")
            body.pointee.has_to_uid = true
            body.pointee.to_uid.uid = 77
            body.pointee.to_username = message.string("/targetUserName/6")
            body.pointee.shell = message.string("/shell/7")
            let arguments = message.allocate(es_string_token_t.self, count: 2)
            arguments[0] = message.string("arguments-0")
            arguments[1] = message.string("arguments-1")
            body.pointee.argc = 2
            body.pointee.argv = arguments
            let environment = message.allocate(es_string_token_t.self, count: 3)
            environment[0] = message.string("environment-0")
            environment[1] = message.string("environment-1")
            environment[2] = message.string("environment-2")
            body.pointee.env_count = 3
            body.pointee.env = environment
            $0.event.su = body
        }
        let event = try #require(SuEvent(message.message))
        #expect(event.isSuccessful == false)
        #expect(event.failureMessage == "/failureMessage/2")
        #expect(event.originalUserIdentifier.rawValue == 21)
        #expect(event.originalUserName == "/originalUserName/4")
        #expect(event.targetUserIdentifier?.rawValue == 77)
        #expect(event.targetUserName == "/targetUserName/6")
        #expect(event.shell == "/shell/7")
        #expect(event.arguments == ["arguments-0", "arguments-1"])
        #expect(event.environment == ["environment-0", "environment-1", "environment-2"])
    }

    @Test
    func sudo() throws {
        let message = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_SUDO)
        let body = message.allocate(es_event_sudo_t.self)
        message.configure {
            body.pointee.success = false
            let rejection = message.allocate(es_sudo_reject_info_t.self)
            rejection.pointee.plugin_name = message.string("sudoers")
            rejection.pointee.plugin_type = ES_SUDO_PLUGIN_TYPE_POLICY
            rejection.pointee.failure_message = message.string("not allowed")
            body.pointee.reject_info = rejection
            body.pointee.has_from_uid = true
            body.pointee.from_uid.uid = 33
            body.pointee.from_username = message.string("/originalUserName/4")
            body.pointee.has_to_uid = true
            body.pointee.to_uid.uid = 55
            body.pointee.to_username = message.string("/targetUserName/6")
            body.pointee.command = message.string("/command/7")
            $0.event.sudo = body
        }
        let event = try #require(SudoEvent(message.message))
        #expect(event.isSuccessful == false)
        #expect(event.rejection?.pluginName == "sudoers")
        #expect(event.rejection?.pluginType == .policy)
        #expect(event.rejection?.message == "not allowed")
        #expect(event.originalUserIdentifier?.rawValue == 33)
        #expect(event.originalUserName == "/originalUserName/4")
        #expect(event.targetUserIdentifier?.rawValue == 55)
        #expect(event.targetUserName == "/targetUserName/6")
        #expect(event.command == "/command/7")
    }
}
