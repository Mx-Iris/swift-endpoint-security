public import EndpointSecurity

/// The type of an Endpoint Security message.
///
/// Almost every event has a notification type, delivered after the fact, and
/// about half also have an authorization type, delivered while the operation
/// waits for an answer. Endpoint Security silently ignores a subscription to a
/// type the running system does not know, so types that need a newer system
/// are marked with `@available`.
///
/// The corresponding C type is `es_event_type_t`.
public struct EventType: RawRepresentable, Sendable {
    /// The raw event type.
    public var rawValue: es_event_type_t

    /// Creates an event type from its raw value.
    public init(rawValue: es_event_type_t) {
        self.rawValue = rawValue
    }
}

extension EventType: Hashable {
    public static func == (lhs: EventType, rhs: EventType) -> Bool {
        lhs.rawValue.rawValue == rhs.rawValue.rawValue
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(rawValue.rawValue)
    }
}

extension EventType: CustomStringConvertible {
    /// The name of the matching static member, or the number of a type this
    /// version of the library does not know.
    public var description: String {
        Self.names[rawValue.rawValue] ?? "unknown(\(rawValue.rawValue))"
    }
}

// MARK: - Notifications

extension EventType {
    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_EXEC`.
    public static var notifyExec: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_EXEC)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_OPEN`.
    public static var notifyOpen: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_OPEN)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_FORK`.
    public static var notifyFork: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_FORK)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_CLOSE`.
    public static var notifyClose: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_CLOSE)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_CREATE`.
    public static var notifyCreate: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_CREATE)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_EXCHANGEDATA`.
    public static var notifyExchangedata: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_EXCHANGEDATA)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_EXIT`.
    public static var notifyExit: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_EXIT)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_GET_TASK`.
    public static var notifyGetTask: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_GET_TASK)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_KEXTLOAD`.
    public static var notifyKernelExtensionLoad: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_KEXTLOAD)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_KEXTUNLOAD`.
    public static var notifyKernelExtensionUnload: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_KEXTUNLOAD)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_LINK`.
    public static var notifyLink: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_LINK)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_MMAP`.
    public static var notifyMmap: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_MMAP)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_MPROTECT`.
    public static var notifyMprotect: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_MPROTECT)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_MOUNT`.
    public static var notifyMount: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_MOUNT)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_UNMOUNT`.
    public static var notifyUnmount: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_UNMOUNT)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_IOKIT_OPEN`.
    public static var notifyIOKitOpen: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_IOKIT_OPEN)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_RENAME`.
    public static var notifyRename: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_RENAME)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_SETATTRLIST`.
    public static var notifySetattrlist: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SETATTRLIST)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_SETEXTATTR`.
    public static var notifySetExtendedAttribute: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SETEXTATTR)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_SETFLAGS`.
    public static var notifySetFlags: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SETFLAGS)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_SETMODE`.
    public static var notifySetMode: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SETMODE)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_SETOWNER`.
    public static var notifySetOwner: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SETOWNER)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_SIGNAL`.
    public static var notifySignal: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SIGNAL)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_UNLINK`.
    public static var notifyUnlink: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_UNLINK)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_WRITE`.
    public static var notifyWrite: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_WRITE)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_FILE_PROVIDER_MATERIALIZE`.
    public static var notifyFileProviderMaterialize: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_FILE_PROVIDER_MATERIALIZE)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_FILE_PROVIDER_UPDATE`.
    public static var notifyFileProviderUpdate: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_FILE_PROVIDER_UPDATE)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_READLINK`.
    public static var notifyReadlink: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_READLINK)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_TRUNCATE`.
    public static var notifyTruncate: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_TRUNCATE)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_LOOKUP`.
    public static var notifyLookup: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_LOOKUP)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_CHDIR`.
    public static var notifyChdir: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_CHDIR)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_GETATTRLIST`.
    public static var notifyGetattrlist: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_GETATTRLIST)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_STAT`.
    public static var notifyStat: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_STAT)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_ACCESS`.
    public static var notifyAccess: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_ACCESS)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_CHROOT`.
    public static var notifyChroot: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_CHROOT)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_UTIMES`.
    public static var notifyUtimes: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_UTIMES)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_CLONE`.
    public static var notifyClone: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_CLONE)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_FCNTL`.
    public static var notifyFcntl: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_FCNTL)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_GETEXTATTR`.
    public static var notifyGetExtendedAttribute: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_GETEXTATTR)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_LISTEXTATTR`.
    public static var notifyListExtendedAttributes: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_LISTEXTATTR)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_READDIR`.
    public static var notifyReaddir: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_READDIR)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_DELETEEXTATTR`.
    public static var notifyDeleteExtendedAttribute: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_DELETEEXTATTR)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_FSGETPATH`.
    public static var notifyFsgetpath: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_FSGETPATH)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_DUP`.
    public static var notifyDup: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_DUP)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_SETTIME`.
    public static var notifySetTime: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SETTIME)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_UIPC_BIND`.
    public static var notifyUnixDomainSocketBind: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_UIPC_BIND)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_UIPC_CONNECT`.
    public static var notifyUnixDomainSocketConnect: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_UIPC_CONNECT)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_SETACL`.
    public static var notifySetAccessControlList: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SETACL)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_PTY_GRANT`.
    public static var notifyPseudoTerminalGrant: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_PTY_GRANT)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_PTY_CLOSE`.
    public static var notifyPseudoTerminalClose: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_PTY_CLOSE)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_PROC_CHECK`.
    public static var notifyProcessCheck: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_PROC_CHECK)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_SEARCHFS`.
    public static var notifySearchfs: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SEARCHFS)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_PROC_SUSPEND_RESUME`.
    public static var notifyProcessSuspendResume: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_PROC_SUSPEND_RESUME)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_CS_INVALIDATED`.
    public static var notifyCodeSignatureInvalidated: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_CS_INVALIDATED)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_GET_TASK_NAME`.
    public static var notifyGetTaskName: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_GET_TASK_NAME)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_TRACE`.
    public static var notifyTrace: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_TRACE)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE`.
    public static var notifyRemoteThreadCreate: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_REMOUNT`.
    public static var notifyRemount: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_REMOUNT)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_GET_TASK_READ`.
    public static var notifyGetTaskRead: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_GET_TASK_READ)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_GET_TASK_INSPECT`.
    public static var notifyGetTaskInspect: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_GET_TASK_INSPECT)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_SETUID`.
    public static var notifySetuid: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SETUID)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_SETGID`.
    public static var notifySetgid: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SETGID)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_SETEUID`.
    public static var notifySeteuid: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SETEUID)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_SETEGID`.
    public static var notifySetegid: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SETEGID)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_SETREUID`.
    public static var notifySetreuid: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SETREUID)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_SETREGID`.
    public static var notifySetregid: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SETREGID)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_COPYFILE`.
    public static var notifyCopyfile: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_COPYFILE)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_AUTHENTICATION`.
    public static var notifyAuthentication: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_AUTHENTICATION)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_XP_MALWARE_DETECTED`.
    public static var notifyXProtectMalwareDetected: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_XP_MALWARE_DETECTED)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_XP_MALWARE_REMEDIATED`.
    public static var notifyXProtectMalwareRemediated: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_XP_MALWARE_REMEDIATED)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_LW_SESSION_LOGIN`.
    public static var notifyLoginWindowSessionLogin: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_LW_SESSION_LOGIN)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_LW_SESSION_LOGOUT`.
    public static var notifyLoginWindowSessionLogout: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_LW_SESSION_LOGOUT)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_LW_SESSION_LOCK`.
    public static var notifyLoginWindowSessionLock: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_LW_SESSION_LOCK)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_LW_SESSION_UNLOCK`.
    public static var notifyLoginWindowSessionUnlock: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_LW_SESSION_UNLOCK)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_SCREENSHARING_ATTACH`.
    public static var notifyScreenSharingAttach: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SCREENSHARING_ATTACH)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_SCREENSHARING_DETACH`.
    public static var notifyScreenSharingDetach: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SCREENSHARING_DETACH)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_OPENSSH_LOGIN`.
    public static var notifyOpenSSHLogin: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_OPENSSH_LOGIN)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_OPENSSH_LOGOUT`.
    public static var notifyOpenSSHLogout: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_OPENSSH_LOGOUT)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_LOGIN_LOGIN`.
    public static var notifyLoginLogin: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_LOGIN_LOGIN)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_LOGIN_LOGOUT`.
    public static var notifyLoginLogout: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_LOGIN_LOGOUT)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD`.
    public static var notifyBackgroundTaskManagementLaunchItemAdd: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_REMOVE`.
    public static var notifyBackgroundTaskManagementLaunchItemRemove: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_REMOVE)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_PROFILE_ADD`.
    @available(macOS 14.0, *)
    public static var notifyProfileAdd: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_PROFILE_ADD)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_PROFILE_REMOVE`.
    @available(macOS 14.0, *)
    public static var notifyProfileRemove: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_PROFILE_REMOVE)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_SU`.
    @available(macOS 14.0, *)
    public static var notifySu: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SU)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_AUTHORIZATION_PETITION`.
    @available(macOS 14.0, *)
    public static var notifyAuthorizationPetition: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_AUTHORIZATION_PETITION)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_AUTHORIZATION_JUDGEMENT`.
    @available(macOS 14.0, *)
    public static var notifyAuthorizationJudgement: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_AUTHORIZATION_JUDGEMENT)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_SUDO`.
    @available(macOS 14.0, *)
    public static var notifySudo: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SUDO)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_OD_GROUP_ADD`.
    @available(macOS 14.0, *)
    public static var notifyOpenDirectoryGroupAdd: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_OD_GROUP_ADD)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_OD_GROUP_REMOVE`.
    @available(macOS 14.0, *)
    public static var notifyOpenDirectoryGroupRemove: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_OD_GROUP_REMOVE)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_OD_GROUP_SET`.
    @available(macOS 14.0, *)
    public static var notifyOpenDirectoryGroupSet: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_OD_GROUP_SET)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_OD_MODIFY_PASSWORD`.
    @available(macOS 14.0, *)
    public static var notifyOpenDirectoryModifyPassword: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_OD_MODIFY_PASSWORD)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_OD_DISABLE_USER`.
    @available(macOS 14.0, *)
    public static var notifyOpenDirectoryDisableUser: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_OD_DISABLE_USER)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_OD_ENABLE_USER`.
    @available(macOS 14.0, *)
    public static var notifyOpenDirectoryEnableUser: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_OD_ENABLE_USER)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_OD_ATTRIBUTE_VALUE_ADD`.
    @available(macOS 14.0, *)
    public static var notifyOpenDirectoryAttributeValueAdd: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_OD_ATTRIBUTE_VALUE_ADD)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_OD_ATTRIBUTE_VALUE_REMOVE`.
    @available(macOS 14.0, *)
    public static var notifyOpenDirectoryAttributeValueRemove: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_OD_ATTRIBUTE_VALUE_REMOVE)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_OD_ATTRIBUTE_SET`.
    @available(macOS 14.0, *)
    public static var notifyOpenDirectoryAttributeSet: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_OD_ATTRIBUTE_SET)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_OD_CREATE_USER`.
    @available(macOS 14.0, *)
    public static var notifyOpenDirectoryCreateUser: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_OD_CREATE_USER)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_OD_CREATE_GROUP`.
    @available(macOS 14.0, *)
    public static var notifyOpenDirectoryCreateGroup: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_OD_CREATE_GROUP)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_OD_DELETE_USER`.
    @available(macOS 14.0, *)
    public static var notifyOpenDirectoryDeleteUser: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_OD_DELETE_USER)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_OD_DELETE_GROUP`.
    @available(macOS 14.0, *)
    public static var notifyOpenDirectoryDeleteGroup: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_OD_DELETE_GROUP)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_XPC_CONNECT`.
    @available(macOS 14.0, *)
    public static var notifyXPCConnect: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_XPC_CONNECT)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_GATEKEEPER_USER_OVERRIDE`.
    @available(macOS 15.0, *)
    public static var notifyGatekeeperUserOverride: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_GATEKEEPER_USER_OVERRIDE)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_TCC_MODIFY`.
    @available(macOS 15.4, *)
    public static var notifyTCCModify: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_TCC_MODIFY)
    }
}

#if compiler(>=6.4) // The constants below first appear in the macOS 27 SDK.
extension EventType {
    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_BOOTSTRAP_CHECK_IN`.
    @available(macOS 27.0, *)
    public static var notifyBootstrapCheckIn: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_BOOTSTRAP_CHECK_IN)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_NOTIFY_BOOTSTRAP_LOOK_UP`.
    @available(macOS 27.0, *)
    public static var notifyBootstrapLookUp: EventType {
        EventType(rawValue: ES_EVENT_TYPE_NOTIFY_BOOTSTRAP_LOOK_UP)
    }
}
#endif

// MARK: - Authorization requests

extension EventType {
    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_EXEC`.
    public static var authorizeExec: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_EXEC)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_OPEN`.
    public static var authorizeOpen: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_OPEN)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_KEXTLOAD`.
    public static var authorizeKernelExtensionLoad: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_KEXTLOAD)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_MMAP`.
    public static var authorizeMmap: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_MMAP)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_MPROTECT`.
    public static var authorizeMprotect: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_MPROTECT)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_MOUNT`.
    public static var authorizeMount: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_MOUNT)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_RENAME`.
    public static var authorizeRename: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_RENAME)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_SIGNAL`.
    public static var authorizeSignal: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_SIGNAL)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_UNLINK`.
    public static var authorizeUnlink: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_UNLINK)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_FILE_PROVIDER_MATERIALIZE`.
    public static var authorizeFileProviderMaterialize: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_FILE_PROVIDER_MATERIALIZE)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_FILE_PROVIDER_UPDATE`.
    public static var authorizeFileProviderUpdate: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_FILE_PROVIDER_UPDATE)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_READLINK`.
    public static var authorizeReadlink: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_READLINK)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_TRUNCATE`.
    public static var authorizeTruncate: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_TRUNCATE)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_LINK`.
    public static var authorizeLink: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_LINK)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_CREATE`.
    public static var authorizeCreate: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_CREATE)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_SETATTRLIST`.
    public static var authorizeSetattrlist: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_SETATTRLIST)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_SETEXTATTR`.
    public static var authorizeSetExtendedAttribute: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_SETEXTATTR)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_SETFLAGS`.
    public static var authorizeSetFlags: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_SETFLAGS)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_SETMODE`.
    public static var authorizeSetMode: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_SETMODE)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_SETOWNER`.
    public static var authorizeSetOwner: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_SETOWNER)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_CHDIR`.
    public static var authorizeChdir: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_CHDIR)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_GETATTRLIST`.
    public static var authorizeGetattrlist: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_GETATTRLIST)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_CHROOT`.
    public static var authorizeChroot: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_CHROOT)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_UTIMES`.
    public static var authorizeUtimes: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_UTIMES)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_CLONE`.
    public static var authorizeClone: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_CLONE)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_GETEXTATTR`.
    public static var authorizeGetExtendedAttribute: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_GETEXTATTR)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_LISTEXTATTR`.
    public static var authorizeListExtendedAttributes: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_LISTEXTATTR)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_READDIR`.
    public static var authorizeReaddir: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_READDIR)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_DELETEEXTATTR`.
    public static var authorizeDeleteExtendedAttribute: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_DELETEEXTATTR)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_FSGETPATH`.
    public static var authorizeFsgetpath: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_FSGETPATH)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_SETTIME`.
    public static var authorizeSetTime: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_SETTIME)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_UIPC_BIND`.
    public static var authorizeUnixDomainSocketBind: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_UIPC_BIND)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_UIPC_CONNECT`.
    public static var authorizeUnixDomainSocketConnect: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_UIPC_CONNECT)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_EXCHANGEDATA`.
    public static var authorizeExchangedata: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_EXCHANGEDATA)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_SETACL`.
    public static var authorizeSetAccessControlList: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_SETACL)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_PROC_CHECK`.
    public static var authorizeProcessCheck: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_PROC_CHECK)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_GET_TASK`.
    public static var authorizeGetTask: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_GET_TASK)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_SEARCHFS`.
    public static var authorizeSearchfs: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_SEARCHFS)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_FCNTL`.
    public static var authorizeFcntl: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_FCNTL)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_IOKIT_OPEN`.
    public static var authorizeIOKitOpen: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_IOKIT_OPEN)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_PROC_SUSPEND_RESUME`.
    public static var authorizeProcessSuspendResume: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_PROC_SUSPEND_RESUME)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_REMOUNT`.
    public static var authorizeRemount: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_REMOUNT)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_GET_TASK_READ`.
    public static var authorizeGetTaskRead: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_GET_TASK_READ)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_COPYFILE`.
    public static var authorizeCopyfile: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_COPYFILE)
    }
}

#if compiler(>=6.4) // The constants below first appear in the macOS 27 SDK.
extension EventType {
    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_XPC_CONNECT`.
    @available(macOS 27.0, *)
    public static var authorizeXPCConnect: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_XPC_CONNECT)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_BOOTSTRAP_CHECK_IN`.
    @available(macOS 27.0, *)
    public static var authorizeBootstrapCheckIn: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_BOOTSTRAP_CHECK_IN)
    }

    /// The corresponding C constant is `ES_EVENT_TYPE_AUTH_BOOTSTRAP_LOOK_UP`.
    @available(macOS 27.0, *)
    public static var authorizeBootstrapLookUp: EventType {
        EventType(rawValue: ES_EVENT_TYPE_AUTH_BOOTSTRAP_LOOK_UP)
    }
}
#endif

// MARK: - Names

extension EventType {
    private static let names: [UInt32: String] = {
        var names = commonNames
        #if compiler(>=6.4)
        names.merge(macOS27Names) { current, _ in current }
        #endif
        return names
    }()

    private static let commonNames: [UInt32: String] = [
        ES_EVENT_TYPE_NOTIFY_EXEC.rawValue: "notifyExec",
        ES_EVENT_TYPE_NOTIFY_OPEN.rawValue: "notifyOpen",
        ES_EVENT_TYPE_NOTIFY_FORK.rawValue: "notifyFork",
        ES_EVENT_TYPE_NOTIFY_CLOSE.rawValue: "notifyClose",
        ES_EVENT_TYPE_NOTIFY_CREATE.rawValue: "notifyCreate",
        ES_EVENT_TYPE_NOTIFY_EXCHANGEDATA.rawValue: "notifyExchangedata",
        ES_EVENT_TYPE_NOTIFY_EXIT.rawValue: "notifyExit",
        ES_EVENT_TYPE_NOTIFY_GET_TASK.rawValue: "notifyGetTask",
        ES_EVENT_TYPE_NOTIFY_KEXTLOAD.rawValue: "notifyKernelExtensionLoad",
        ES_EVENT_TYPE_NOTIFY_KEXTUNLOAD.rawValue: "notifyKernelExtensionUnload",
        ES_EVENT_TYPE_NOTIFY_LINK.rawValue: "notifyLink",
        ES_EVENT_TYPE_NOTIFY_MMAP.rawValue: "notifyMmap",
        ES_EVENT_TYPE_NOTIFY_MPROTECT.rawValue: "notifyMprotect",
        ES_EVENT_TYPE_NOTIFY_MOUNT.rawValue: "notifyMount",
        ES_EVENT_TYPE_NOTIFY_UNMOUNT.rawValue: "notifyUnmount",
        ES_EVENT_TYPE_NOTIFY_IOKIT_OPEN.rawValue: "notifyIOKitOpen",
        ES_EVENT_TYPE_NOTIFY_RENAME.rawValue: "notifyRename",
        ES_EVENT_TYPE_NOTIFY_SETATTRLIST.rawValue: "notifySetattrlist",
        ES_EVENT_TYPE_NOTIFY_SETEXTATTR.rawValue: "notifySetExtendedAttribute",
        ES_EVENT_TYPE_NOTIFY_SETFLAGS.rawValue: "notifySetFlags",
        ES_EVENT_TYPE_NOTIFY_SETMODE.rawValue: "notifySetMode",
        ES_EVENT_TYPE_NOTIFY_SETOWNER.rawValue: "notifySetOwner",
        ES_EVENT_TYPE_NOTIFY_SIGNAL.rawValue: "notifySignal",
        ES_EVENT_TYPE_NOTIFY_UNLINK.rawValue: "notifyUnlink",
        ES_EVENT_TYPE_NOTIFY_WRITE.rawValue: "notifyWrite",
        ES_EVENT_TYPE_NOTIFY_FILE_PROVIDER_MATERIALIZE.rawValue: "notifyFileProviderMaterialize",
        ES_EVENT_TYPE_NOTIFY_FILE_PROVIDER_UPDATE.rawValue: "notifyFileProviderUpdate",
        ES_EVENT_TYPE_NOTIFY_READLINK.rawValue: "notifyReadlink",
        ES_EVENT_TYPE_NOTIFY_TRUNCATE.rawValue: "notifyTruncate",
        ES_EVENT_TYPE_NOTIFY_LOOKUP.rawValue: "notifyLookup",
        ES_EVENT_TYPE_NOTIFY_CHDIR.rawValue: "notifyChdir",
        ES_EVENT_TYPE_NOTIFY_GETATTRLIST.rawValue: "notifyGetattrlist",
        ES_EVENT_TYPE_NOTIFY_STAT.rawValue: "notifyStat",
        ES_EVENT_TYPE_NOTIFY_ACCESS.rawValue: "notifyAccess",
        ES_EVENT_TYPE_NOTIFY_CHROOT.rawValue: "notifyChroot",
        ES_EVENT_TYPE_NOTIFY_UTIMES.rawValue: "notifyUtimes",
        ES_EVENT_TYPE_NOTIFY_CLONE.rawValue: "notifyClone",
        ES_EVENT_TYPE_NOTIFY_FCNTL.rawValue: "notifyFcntl",
        ES_EVENT_TYPE_NOTIFY_GETEXTATTR.rawValue: "notifyGetExtendedAttribute",
        ES_EVENT_TYPE_NOTIFY_LISTEXTATTR.rawValue: "notifyListExtendedAttributes",
        ES_EVENT_TYPE_NOTIFY_READDIR.rawValue: "notifyReaddir",
        ES_EVENT_TYPE_NOTIFY_DELETEEXTATTR.rawValue: "notifyDeleteExtendedAttribute",
        ES_EVENT_TYPE_NOTIFY_FSGETPATH.rawValue: "notifyFsgetpath",
        ES_EVENT_TYPE_NOTIFY_DUP.rawValue: "notifyDup",
        ES_EVENT_TYPE_NOTIFY_SETTIME.rawValue: "notifySetTime",
        ES_EVENT_TYPE_NOTIFY_UIPC_BIND.rawValue: "notifyUnixDomainSocketBind",
        ES_EVENT_TYPE_NOTIFY_UIPC_CONNECT.rawValue: "notifyUnixDomainSocketConnect",
        ES_EVENT_TYPE_NOTIFY_SETACL.rawValue: "notifySetAccessControlList",
        ES_EVENT_TYPE_NOTIFY_PTY_GRANT.rawValue: "notifyPseudoTerminalGrant",
        ES_EVENT_TYPE_NOTIFY_PTY_CLOSE.rawValue: "notifyPseudoTerminalClose",
        ES_EVENT_TYPE_NOTIFY_PROC_CHECK.rawValue: "notifyProcessCheck",
        ES_EVENT_TYPE_NOTIFY_SEARCHFS.rawValue: "notifySearchfs",
        ES_EVENT_TYPE_NOTIFY_PROC_SUSPEND_RESUME.rawValue: "notifyProcessSuspendResume",
        ES_EVENT_TYPE_NOTIFY_CS_INVALIDATED.rawValue: "notifyCodeSignatureInvalidated",
        ES_EVENT_TYPE_NOTIFY_GET_TASK_NAME.rawValue: "notifyGetTaskName",
        ES_EVENT_TYPE_NOTIFY_TRACE.rawValue: "notifyTrace",
        ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE.rawValue: "notifyRemoteThreadCreate",
        ES_EVENT_TYPE_NOTIFY_REMOUNT.rawValue: "notifyRemount",
        ES_EVENT_TYPE_NOTIFY_GET_TASK_READ.rawValue: "notifyGetTaskRead",
        ES_EVENT_TYPE_NOTIFY_GET_TASK_INSPECT.rawValue: "notifyGetTaskInspect",
        ES_EVENT_TYPE_NOTIFY_SETUID.rawValue: "notifySetuid",
        ES_EVENT_TYPE_NOTIFY_SETGID.rawValue: "notifySetgid",
        ES_EVENT_TYPE_NOTIFY_SETEUID.rawValue: "notifySeteuid",
        ES_EVENT_TYPE_NOTIFY_SETEGID.rawValue: "notifySetegid",
        ES_EVENT_TYPE_NOTIFY_SETREUID.rawValue: "notifySetreuid",
        ES_EVENT_TYPE_NOTIFY_SETREGID.rawValue: "notifySetregid",
        ES_EVENT_TYPE_NOTIFY_COPYFILE.rawValue: "notifyCopyfile",
        ES_EVENT_TYPE_NOTIFY_AUTHENTICATION.rawValue: "notifyAuthentication",
        ES_EVENT_TYPE_NOTIFY_XP_MALWARE_DETECTED.rawValue: "notifyXProtectMalwareDetected",
        ES_EVENT_TYPE_NOTIFY_XP_MALWARE_REMEDIATED.rawValue: "notifyXProtectMalwareRemediated",
        ES_EVENT_TYPE_NOTIFY_LW_SESSION_LOGIN.rawValue: "notifyLoginWindowSessionLogin",
        ES_EVENT_TYPE_NOTIFY_LW_SESSION_LOGOUT.rawValue: "notifyLoginWindowSessionLogout",
        ES_EVENT_TYPE_NOTIFY_LW_SESSION_LOCK.rawValue: "notifyLoginWindowSessionLock",
        ES_EVENT_TYPE_NOTIFY_LW_SESSION_UNLOCK.rawValue: "notifyLoginWindowSessionUnlock",
        ES_EVENT_TYPE_NOTIFY_SCREENSHARING_ATTACH.rawValue: "notifyScreenSharingAttach",
        ES_EVENT_TYPE_NOTIFY_SCREENSHARING_DETACH.rawValue: "notifyScreenSharingDetach",
        ES_EVENT_TYPE_NOTIFY_OPENSSH_LOGIN.rawValue: "notifyOpenSSHLogin",
        ES_EVENT_TYPE_NOTIFY_OPENSSH_LOGOUT.rawValue: "notifyOpenSSHLogout",
        ES_EVENT_TYPE_NOTIFY_LOGIN_LOGIN.rawValue: "notifyLoginLogin",
        ES_EVENT_TYPE_NOTIFY_LOGIN_LOGOUT.rawValue: "notifyLoginLogout",
        ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD.rawValue: "notifyBackgroundTaskManagementLaunchItemAdd",
        ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_REMOVE.rawValue: "notifyBackgroundTaskManagementLaunchItemRemove",
        ES_EVENT_TYPE_NOTIFY_PROFILE_ADD.rawValue: "notifyProfileAdd",
        ES_EVENT_TYPE_NOTIFY_PROFILE_REMOVE.rawValue: "notifyProfileRemove",
        ES_EVENT_TYPE_NOTIFY_SU.rawValue: "notifySu",
        ES_EVENT_TYPE_NOTIFY_AUTHORIZATION_PETITION.rawValue: "notifyAuthorizationPetition",
        ES_EVENT_TYPE_NOTIFY_AUTHORIZATION_JUDGEMENT.rawValue: "notifyAuthorizationJudgement",
        ES_EVENT_TYPE_NOTIFY_SUDO.rawValue: "notifySudo",
        ES_EVENT_TYPE_NOTIFY_OD_GROUP_ADD.rawValue: "notifyOpenDirectoryGroupAdd",
        ES_EVENT_TYPE_NOTIFY_OD_GROUP_REMOVE.rawValue: "notifyOpenDirectoryGroupRemove",
        ES_EVENT_TYPE_NOTIFY_OD_GROUP_SET.rawValue: "notifyOpenDirectoryGroupSet",
        ES_EVENT_TYPE_NOTIFY_OD_MODIFY_PASSWORD.rawValue: "notifyOpenDirectoryModifyPassword",
        ES_EVENT_TYPE_NOTIFY_OD_DISABLE_USER.rawValue: "notifyOpenDirectoryDisableUser",
        ES_EVENT_TYPE_NOTIFY_OD_ENABLE_USER.rawValue: "notifyOpenDirectoryEnableUser",
        ES_EVENT_TYPE_NOTIFY_OD_ATTRIBUTE_VALUE_ADD.rawValue: "notifyOpenDirectoryAttributeValueAdd",
        ES_EVENT_TYPE_NOTIFY_OD_ATTRIBUTE_VALUE_REMOVE.rawValue: "notifyOpenDirectoryAttributeValueRemove",
        ES_EVENT_TYPE_NOTIFY_OD_ATTRIBUTE_SET.rawValue: "notifyOpenDirectoryAttributeSet",
        ES_EVENT_TYPE_NOTIFY_OD_CREATE_USER.rawValue: "notifyOpenDirectoryCreateUser",
        ES_EVENT_TYPE_NOTIFY_OD_CREATE_GROUP.rawValue: "notifyOpenDirectoryCreateGroup",
        ES_EVENT_TYPE_NOTIFY_OD_DELETE_USER.rawValue: "notifyOpenDirectoryDeleteUser",
        ES_EVENT_TYPE_NOTIFY_OD_DELETE_GROUP.rawValue: "notifyOpenDirectoryDeleteGroup",
        ES_EVENT_TYPE_NOTIFY_XPC_CONNECT.rawValue: "notifyXPCConnect",
        ES_EVENT_TYPE_NOTIFY_GATEKEEPER_USER_OVERRIDE.rawValue: "notifyGatekeeperUserOverride",
        ES_EVENT_TYPE_NOTIFY_TCC_MODIFY.rawValue: "notifyTCCModify",
        ES_EVENT_TYPE_AUTH_EXEC.rawValue: "authorizeExec",
        ES_EVENT_TYPE_AUTH_OPEN.rawValue: "authorizeOpen",
        ES_EVENT_TYPE_AUTH_KEXTLOAD.rawValue: "authorizeKernelExtensionLoad",
        ES_EVENT_TYPE_AUTH_MMAP.rawValue: "authorizeMmap",
        ES_EVENT_TYPE_AUTH_MPROTECT.rawValue: "authorizeMprotect",
        ES_EVENT_TYPE_AUTH_MOUNT.rawValue: "authorizeMount",
        ES_EVENT_TYPE_AUTH_RENAME.rawValue: "authorizeRename",
        ES_EVENT_TYPE_AUTH_SIGNAL.rawValue: "authorizeSignal",
        ES_EVENT_TYPE_AUTH_UNLINK.rawValue: "authorizeUnlink",
        ES_EVENT_TYPE_AUTH_FILE_PROVIDER_MATERIALIZE.rawValue: "authorizeFileProviderMaterialize",
        ES_EVENT_TYPE_AUTH_FILE_PROVIDER_UPDATE.rawValue: "authorizeFileProviderUpdate",
        ES_EVENT_TYPE_AUTH_READLINK.rawValue: "authorizeReadlink",
        ES_EVENT_TYPE_AUTH_TRUNCATE.rawValue: "authorizeTruncate",
        ES_EVENT_TYPE_AUTH_LINK.rawValue: "authorizeLink",
        ES_EVENT_TYPE_AUTH_CREATE.rawValue: "authorizeCreate",
        ES_EVENT_TYPE_AUTH_SETATTRLIST.rawValue: "authorizeSetattrlist",
        ES_EVENT_TYPE_AUTH_SETEXTATTR.rawValue: "authorizeSetExtendedAttribute",
        ES_EVENT_TYPE_AUTH_SETFLAGS.rawValue: "authorizeSetFlags",
        ES_EVENT_TYPE_AUTH_SETMODE.rawValue: "authorizeSetMode",
        ES_EVENT_TYPE_AUTH_SETOWNER.rawValue: "authorizeSetOwner",
        ES_EVENT_TYPE_AUTH_CHDIR.rawValue: "authorizeChdir",
        ES_EVENT_TYPE_AUTH_GETATTRLIST.rawValue: "authorizeGetattrlist",
        ES_EVENT_TYPE_AUTH_CHROOT.rawValue: "authorizeChroot",
        ES_EVENT_TYPE_AUTH_UTIMES.rawValue: "authorizeUtimes",
        ES_EVENT_TYPE_AUTH_CLONE.rawValue: "authorizeClone",
        ES_EVENT_TYPE_AUTH_GETEXTATTR.rawValue: "authorizeGetExtendedAttribute",
        ES_EVENT_TYPE_AUTH_LISTEXTATTR.rawValue: "authorizeListExtendedAttributes",
        ES_EVENT_TYPE_AUTH_READDIR.rawValue: "authorizeReaddir",
        ES_EVENT_TYPE_AUTH_DELETEEXTATTR.rawValue: "authorizeDeleteExtendedAttribute",
        ES_EVENT_TYPE_AUTH_FSGETPATH.rawValue: "authorizeFsgetpath",
        ES_EVENT_TYPE_AUTH_SETTIME.rawValue: "authorizeSetTime",
        ES_EVENT_TYPE_AUTH_UIPC_BIND.rawValue: "authorizeUnixDomainSocketBind",
        ES_EVENT_TYPE_AUTH_UIPC_CONNECT.rawValue: "authorizeUnixDomainSocketConnect",
        ES_EVENT_TYPE_AUTH_EXCHANGEDATA.rawValue: "authorizeExchangedata",
        ES_EVENT_TYPE_AUTH_SETACL.rawValue: "authorizeSetAccessControlList",
        ES_EVENT_TYPE_AUTH_PROC_CHECK.rawValue: "authorizeProcessCheck",
        ES_EVENT_TYPE_AUTH_GET_TASK.rawValue: "authorizeGetTask",
        ES_EVENT_TYPE_AUTH_SEARCHFS.rawValue: "authorizeSearchfs",
        ES_EVENT_TYPE_AUTH_FCNTL.rawValue: "authorizeFcntl",
        ES_EVENT_TYPE_AUTH_IOKIT_OPEN.rawValue: "authorizeIOKitOpen",
        ES_EVENT_TYPE_AUTH_PROC_SUSPEND_RESUME.rawValue: "authorizeProcessSuspendResume",
        ES_EVENT_TYPE_AUTH_REMOUNT.rawValue: "authorizeRemount",
        ES_EVENT_TYPE_AUTH_GET_TASK_READ.rawValue: "authorizeGetTaskRead",
        ES_EVENT_TYPE_AUTH_COPYFILE.rawValue: "authorizeCopyfile",
    ]

    #if compiler(>=6.4)
    private static let macOS27Names: [UInt32: String] = [
        ES_EVENT_TYPE_NOTIFY_BOOTSTRAP_CHECK_IN.rawValue: "notifyBootstrapCheckIn",
        ES_EVENT_TYPE_NOTIFY_BOOTSTRAP_LOOK_UP.rawValue: "notifyBootstrapLookUp",
        ES_EVENT_TYPE_AUTH_XPC_CONNECT.rawValue: "authorizeXPCConnect",
        ES_EVENT_TYPE_AUTH_BOOTSTRAP_CHECK_IN.rawValue: "authorizeBootstrapCheckIn",
        ES_EVENT_TYPE_AUTH_BOOTSTRAP_LOOK_UP.rawValue: "authorizeBootstrapLookUp",
    ]
    #endif
}
