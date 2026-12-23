import Darwin
import EndpointSecurity
import EndpointSecurityEvents
import EndpointSecurityTestSupport
import System
import Testing

/// What the field tests leave out: the other member of each union, and fields
/// that are missing.
@Suite
struct EventDetailTests {
    @Test("a file that replaces another one has that as its destination")
    func existingDestination() throws {
        let fabricated = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_RENAME)
        fabricated.configure {
            $0.event.rename.source = fabricated.file(path: "/old")
            $0.event.rename.destination_type = ES_DESTINATION_TYPE_EXISTING_FILE
            $0.event.rename.destination.existing_file = fabricated.file(path: "/replaced")
        }
        let event = try #require(RenameEvent(fabricated.message))
        guard case .existing(let file) = event.destination else {
            Issue.record("The destination is \(event.destination).")
            return
        }
        #expect(file.path == "/replaced")
        #expect(event.destination.path == "/replaced")
    }

    @Test("an access control list becomes text")
    func accessControlList() throws {
        let text = "!#acl 1\ngroup:ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C:everyone:12:deny:delete\n"
        let list = try #require(acl_from_text(text))
        defer { acl_free(UnsafeMutableRawPointer(list)) }

        let create = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_CREATE).configure { $0.event.create.acl = list }
        #expect(try #require(CreateEvent(create.message)).accessControlListText?.contains("everyone:12:deny:delete") == true)
        let without = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_CREATE)
        #expect(try #require(CreateEvent(without.message)).accessControlListText == nil)

        let set = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_SETACL).configure {
            $0.event.setacl.set_or_clear = ES_SET
            $0.event.setacl.acl.set = list
        }
        #expect(try #require(SetAccessControlListEvent(set.message)).accessControlListText?.contains("delete") == true)
        // The union holds nothing useful when the list is cleared.
        let clear = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_SETACL).configure {
            $0.event.setacl.set_or_clear = ES_CLEAR
            $0.event.setacl.acl.set = acl_t(bitPattern: 0xDEAD_BEEF)!
        }
        #expect(try #require(SetAccessControlListEvent(clear.message)).accessControlListText == nil)
    }

    @Test("the mode of a new object is known, the one of an existing object is in its status")
    func createMode() throws {
        let new = FabricatedMessage(ES_EVENT_TYPE_AUTH_CREATE, action: ES_ACTION_TYPE_AUTH)
        new.configure {
            $0.event.create.destination_type = ES_DESTINATION_TYPE_NEW_PATH
            $0.event.create.destination.new_path.dir = new.file(path: "/directory")
            $0.event.create.destination.new_path.filename = new.string("name")
            $0.event.create.destination.new_path.mode = 0o4755
        }
        #expect(try #require(CreateEvent(new.message)).mode == 0o4755)
        let existing = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_CREATE)
        existing.configure { $0.event.create.destination.existing_file = existing.file(path: "/file") }
        #expect(try #require(CreateEvent(existing.message)).mode == nil)
    }

    @Test("an old message has no access control list, whatever its memory holds")
    func oldAccessControlList() throws {
        let fabricated = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_CREATE, version: 1)
            .configure { $0.event.create.acl = acl_t(bitPattern: 0xDEAD_BEEF) }
        #expect(try #require(CreateEvent(fabricated.message)).accessControlListText == nil)
    }

    @Test("missing results of a judgement are empty")
    func missingResults() throws {
        let fabricated = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_AUTHORIZATION_JUDGEMENT)
        let body = fabricated.allocate(es_event_authorization_judgement_t.self)
        body.pointee.result_count = 2
        fabricated.configure { $0.event.authorization_judgement = body }
        #expect(try #require(AuthorizationJudgementEvent(fabricated.message)).results.isEmpty)
    }

    @Test("missing arrays are empty")
    func missingArrays() throws {
        let fabricated = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_SU)
        let body = fabricated.allocate(es_event_su_t.self)
        body.pointee.argc = 3
        fabricated.configure { $0.event.su = body }
        let event = try #require(SuEvent(fabricated.message))
        #expect(event.arguments.isEmpty)
        #expect(event.environment.isEmpty)
        #expect(event.targetUserIdentifier == nil)
        #expect(event.failureMessage == nil)
        #expect(event.shell == nil)
    }

    @Test("Gatekeeper reports the file, its hash and its signature when it can")
    func gatekeeper() throws {
        let fabricated = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_GATEKEEPER_USER_OVERRIDE)
        let body = fabricated.allocate(es_event_gatekeeper_user_override_t.self)
        let hash = fabricated.allocate(es_sha256_t.self)
        hash.pointee.0 = 1
        hash.pointee.31 = 2
        let signature = fabricated.allocate(es_signed_file_info_t.self)
        signature.pointee.cdhash.19 = 3
        signature.pointee.signing_id = fabricated.string("com.example")
        signature.pointee.team_id = fabricated.string("")
        body.pointee.file_type = ES_GATEKEEPER_USER_OVERRIDE_FILE_TYPE_FILE
        body.pointee.file.file = fabricated.file(path: "/a/file")
        body.pointee.sha256 = hash
        body.pointee.signing_info = signature
        fabricated.configure { $0.event.gatekeeper_user_override = body }
        let event = try #require(GatekeeperUserOverrideEvent(fabricated.message))
        #expect(event.file?.path == "/a/file")
        #expect(event.path == "/a/file")
        #expect(event.sha256?.count == 32)
        #expect(event.sha256?.first == 1)
        #expect(event.sha256?.last == 2)
        #expect(event.signature?.codeDirectoryHash.last == 3)
        #expect(event.signature?.signingIdentifier == "com.example")
        #expect(event.signature?.teamIdentifier == nil)
    }

    @Test("members of a group can be named by UUID")
    func memberUUIDs() throws {
        let uuid: uuid_t = (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16)
        let added = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_OD_GROUP_ADD)
        let addBody = added.allocate(es_event_od_group_add_t.self)
        let member = added.allocate(es_od_member_id_t.self)
        member.pointee.member_type = ES_OD_MEMBER_TYPE_GROUP_UUID
        member.pointee.member_value.uuid = uuid
        addBody.pointee.member = member
        added.configure { $0.event.od_group_add = addBody }
        #expect(try #require(OpenDirectoryGroupAddEvent(added.message)).member == .groupUUID(Array(1 ... 16)))

        let replaced = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_OD_GROUP_SET)
        let setBody = replaced.allocate(es_event_od_group_set_t.self)
        let members = replaced.allocate(es_od_member_id_array_t.self)
        let uuids = replaced.allocate(uuid_t.self, count: 2)
        uuids[1] = uuid
        members.pointee.member_type = ES_OD_MEMBER_TYPE_USER_UUID
        members.pointee.member_count = 2
        members.pointee.member_array.uuids = uuids
        setBody.pointee.members = members
        replaced.configure { $0.event.od_group_set = setBody }
        let event = try #require(OpenDirectoryGroupSetEvent(replaced.message))
        #expect(event.members == [.userUUID(Array(repeating: 0, count: 16)), .userUUID(Array(1 ... 16))])
    }

    @Test("an open can be allowed in part")
    func openDecisions() {
        #expect(OpenAuthorizationDecision.allow != .deny)
        #expect(OpenAuthorizationDecision.allow(only: .read) != .allow)
        #expect(OpenAuthorizationDecision.allow(only: []) == .deny)
        #expect(OpenAuthorizationDecision.allow(only: .read, cachesResult: true) != .allow(only: .read))
    }
}

@Suite
struct AuthenticationEventTests {
    private func makeEvent(
        _ type: es_authentication_type_t, version: UInt32 = FabricatedMessage.newestVersion,
        configure: (FabricatedMessage, inout es_event_authentication_t) -> Void
    ) throws -> AuthenticationEvent {
        let fabricated = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_AUTHENTICATION, version: version)
        let body = fabricated.allocate(es_event_authentication_t.self)
        body.pointee.success = true
        body.pointee.type = type
        configure(fabricated, &body.pointee)
        fabricated.configure { $0.event.authentication = body }
        return try #require(AuthenticationEvent(fabricated.message))
    }

    @Test("a password names the record and who asked")
    func openDirectory() throws {
        let event = try makeEvent(ES_AUTHENTICATION_TYPE_OD) { message, body in
            let data = message.allocate(es_event_authentication_od_t.self)
            data.pointee.instigator = message.process(identifier: 5, executablePath: "/usr/bin/login")
            data.pointee.instigator_token = FabricatedMessage.auditToken(processIdentifier: 6)
            data.pointee.record_type = message.string("Users")
            data.pointee.record_name = message.string("somebody")
            data.pointee.node_name = message.string("/Local/Default")
            data.pointee.db_path = message.string("")
            body.data.od = data
        }
        #expect(event.isSuccessful)
        guard case .openDirectory(let method) = event.method else {
            Issue.record("The method is \(event.method).")
            return
        }
        #expect(method.instigator?.processIdentifier == 5)
        #expect(method.instigatorAuditToken?.processIdentifier == 6)
        #expect(method.recordType == "Users")
        #expect(method.recordName == "somebody")
        #expect(method.nodeName == "/Local/Default")
        #expect(method.databasePath == nil)
    }

    @Test("Touch ID names the user only when it recognized one", arguments: [true, false])
    func touchID(hasUser: Bool) throws {
        let event = try makeEvent(ES_AUTHENTICATION_TYPE_TOUCHID, version: 7) { message, body in
            let data = message.allocate(es_event_authentication_touchid_t.self)
            data.pointee.touchid_mode = ES_TOUCHID_MODE_IDENTIFICATION
            data.pointee.has_uid = hasUser
            data.pointee.uid.uid = 501
            body.data.touchid = data
        }
        guard case .touchID(let method) = event.method else {
            Issue.record("The method is \(event.method).")
            return
        }
        #expect(method.mode == .identification)
        #expect(method.userIdentifier?.rawValue == (hasUser ? 501 : nil))
        #expect(method.instigatorAuditToken == nil)
    }

    @Test("a token and a watch have their own details")
    func otherMethods() throws {
        let token = try makeEvent(ES_AUTHENTICATION_TYPE_TOKEN) { message, body in
            let data = message.allocate(es_event_authentication_token_t.self)
            data.pointee.pubkey_hash = message.string("hash")
            data.pointee.token_id = message.string("token")
            data.pointee.kerberos_principal = message.string("principal")
            body.data.token = data
        }
        guard case .token(let tokenMethod) = token.method else {
            Issue.record("The method is \(token.method).")
            return
        }
        #expect(tokenMethod.publicKeyHash == "hash")
        #expect(tokenMethod.tokenIdentifier == "token")
        #expect(tokenMethod.kerberosPrincipal == "principal")

        let watch = try makeEvent(ES_AUTHENTICATION_TYPE_AUTO_UNLOCK) { message, body in
            let data = message.allocate(es_event_authentication_auto_unlock_t.self)
            data.pointee.username = message.string("somebody")
            data.pointee.type = ES_AUTO_UNLOCK_AUTH_PROMPT
            body.data.auto_unlock = data
        }
        guard case .autoUnlock(let watchMethod) = watch.method else {
            Issue.record("The method is \(watch.method).")
            return
        }
        #expect(watchMethod.userName == "somebody")
        #expect(watchMethod.purpose == .authorization)
    }

    @Test("a method from a newer system keeps its number")
    func unknownMethod() throws {
        let event = try makeEvent(es_authentication_type_t(rawValue: 99)) { _, _ in }
        guard case .unknown(99) = event.method else {
            Issue.record("The method is \(event.method).")
            return
        }
    }
}
