internal import EndpointSecurity

// MARK: - Processes

extension EventKind where Event == ExecEvent {
    /// A process starts running a program.
    public static var exec: EventKind {
        EventKind(identity: ExecEvent.identity)
    }
}

extension EventKind where Event == ForkEvent {
    /// A process creates a child.
    public static var fork: EventKind {
        EventKind(identity: ForkEvent.identity)
    }
}

extension EventKind where Event == ExitEvent {
    /// A process ends.
    public static var exit: EventKind {
        EventKind(identity: ExitEvent.identity)
    }
}

extension EventKind where Event == SignalEvent {
    /// A process sends a signal to another one.
    public static var signal: EventKind {
        EventKind(identity: SignalEvent.identity)
    }
}

extension EventKind where Event == GetTaskEvent {
    /// A process obtains the port that controls another process.
    public static var getTask: EventKind {
        EventKind(identity: GetTaskEvent.identity)
    }
}

extension EventKind where Event == GetTaskReadEvent {
    /// A process obtains a port that can read another process.
    public static var getTaskRead: EventKind {
        EventKind(identity: GetTaskReadEvent.identity)
    }
}

extension EventKind where Event == GetTaskInspectEvent {
    /// A process obtains a port that can inspect another process.
    public static var getTaskInspect: EventKind {
        EventKind(identity: GetTaskInspectEvent.identity)
    }
}

extension EventKind where Event == GetTaskNameEvent {
    /// A process obtains a port that names another process.
    public static var getTaskName: EventKind {
        EventKind(identity: GetTaskNameEvent.identity)
    }
}

extension EventKind where Event == ProcessCheckEvent {
    /// A process asks for information about another one.
    public static var processCheck: EventKind {
        EventKind(identity: ProcessCheckEvent.identity)
    }
}

extension EventKind where Event == ProcessSuspendResumeEvent {
    /// A process suspends or resumes another one.
    public static var processSuspendResume: EventKind {
        EventKind(identity: ProcessSuspendResumeEvent.identity)
    }
}

extension EventKind where Event == RemoteThreadCreateEvent {
    /// A process creates a thread in another one.
    public static var remoteThreadCreate: EventKind {
        EventKind(identity: RemoteThreadCreateEvent.identity)
    }
}

extension EventKind where Event == TraceEvent {
    /// A process attaches to another one to trace it.
    public static var trace: EventKind {
        EventKind(identity: TraceEvent.identity)
    }
}

extension EventKind where Event == CodeSignatureInvalidatedEvent {
    /// The code signature of a running process becomes invalid.
    public static var codeSignatureInvalidated: EventKind {
        EventKind(identity: CodeSignatureInvalidatedEvent.identity)
    }
}

extension EventKind where Event == SetuidEvent {
    /// A process calls `setuid`.
    public static var setuid: EventKind {
        EventKind(identity: SetuidEvent.identity)
    }
}

extension EventKind where Event == SetgidEvent {
    /// A process calls `setgid`.
    public static var setgid: EventKind {
        EventKind(identity: SetgidEvent.identity)
    }
}

extension EventKind where Event == SeteuidEvent {
    /// A process calls `seteuid`.
    public static var seteuid: EventKind {
        EventKind(identity: SeteuidEvent.identity)
    }
}

extension EventKind where Event == SetegidEvent {
    /// A process calls `setegid`.
    public static var setegid: EventKind {
        EventKind(identity: SetegidEvent.identity)
    }
}

extension EventKind where Event == SetreuidEvent {
    /// A process calls `setreuid`.
    public static var setreuid: EventKind {
        EventKind(identity: SetreuidEvent.identity)
    }
}

extension EventKind where Event == SetregidEvent {
    /// A process calls `setregid`.
    public static var setregid: EventKind {
        EventKind(identity: SetregidEvent.identity)
    }
}

// MARK: - File contents and paths

extension EventKind where Event == OpenEvent {
    /// A process opens a file.
    public static var open: EventKind {
        EventKind(identity: OpenEvent.identity)
    }
}

extension EventKind where Event == CloseEvent {
    /// A process closes a file.
    public static var close: EventKind {
        EventKind(identity: CloseEvent.identity)
    }
}

extension EventKind where Event == CreateEvent {
    /// A process creates a file, a directory or another file system object.
    public static var create: EventKind {
        EventKind(identity: CreateEvent.identity)
    }
}

extension EventKind where Event == WriteEvent {
    /// A process writes to a file.
    public static var write: EventKind {
        EventKind(identity: WriteEvent.identity)
    }
}

extension EventKind where Event == TruncateEvent {
    /// A process changes the size of a file.
    public static var truncate: EventKind {
        EventKind(identity: TruncateEvent.identity)
    }
}

extension EventKind where Event == RenameEvent {
    /// A process renames or moves a file.
    public static var rename: EventKind {
        EventKind(identity: RenameEvent.identity)
    }
}

extension EventKind where Event == UnlinkEvent {
    /// A process deletes a file.
    public static var unlink: EventKind {
        EventKind(identity: UnlinkEvent.identity)
    }
}

extension EventKind where Event == LinkEvent {
    /// A process creates a hard link.
    public static var link: EventKind {
        EventKind(identity: LinkEvent.identity)
    }
}

extension EventKind where Event == CloneEvent {
    /// A process clones a file, so that both copies share their storage.
    public static var clone: EventKind {
        EventKind(identity: CloneEvent.identity)
    }
}

extension EventKind where Event == CopyfileEvent {
    /// A process calls the `copyfile` system call, which is not the library function of the same name.
    public static var copyfile: EventKind {
        EventKind(identity: CopyfileEvent.identity)
    }
}

extension EventKind where Event == ExchangedataEvent {
    /// A process swaps the contents of two files.
    public static var exchangedata: EventKind {
        EventKind(identity: ExchangedataEvent.identity)
    }
}

extension EventKind where Event == LookupEvent {
    /// A process looks up a path.
    public static var lookup: EventKind {
        EventKind(identity: LookupEvent.identity)
    }
}

extension EventKind where Event == ReaddirEvent {
    /// A process lists a directory.
    public static var readdir: EventKind {
        EventKind(identity: ReaddirEvent.identity)
    }
}

extension EventKind where Event == ReadlinkEvent {
    /// A process resolves a symbolic link, by itself or while it looks up a path.
    public static var readlink: EventKind {
        EventKind(identity: ReadlinkEvent.identity)
    }
}

extension EventKind where Event == StatEvent {
    /// A process asks for the status of a file.
    public static var stat: EventKind {
        EventKind(identity: StatEvent.identity)
    }
}

extension EventKind where Event == AccessEvent {
    /// A process asks whether it may access a file.
    public static var access: EventKind {
        EventKind(identity: AccessEvent.identity)
    }
}

extension EventKind where Event == ChdirEvent {
    /// A process changes its working directory.
    public static var chdir: EventKind {
        EventKind(identity: ChdirEvent.identity)
    }
}

extension EventKind where Event == ChrootEvent {
    /// A process changes its root directory.
    public static var chroot: EventKind {
        EventKind(identity: ChrootEvent.identity)
    }
}

extension EventKind where Event == DupEvent {
    /// A process duplicates a file descriptor.
    public static var dup: EventKind {
        EventKind(identity: DupEvent.identity)
    }
}

extension EventKind where Event == FcntlEvent {
    /// A process calls `fcntl`.
    public static var fcntl: EventKind {
        EventKind(identity: FcntlEvent.identity)
    }
}

extension EventKind where Event == MmapEvent {
    /// A process maps a file into memory.
    public static var mmap: EventKind {
        EventKind(identity: MmapEvent.identity)
    }
}

extension EventKind where Event == MprotectEvent {
    /// A process changes the access to a part of its memory.
    public static var mprotect: EventKind {
        EventKind(identity: MprotectEvent.identity)
    }
}

extension EventKind where Event == FsgetpathEvent {
    /// A process asks for the path of a file by its number.
    public static var fsgetpath: EventKind {
        EventKind(identity: FsgetpathEvent.identity)
    }
}

extension EventKind where Event == SearchfsEvent {
    /// A process searches a volume.
    public static var searchfs: EventKind {
        EventKind(identity: SearchfsEvent.identity)
    }
}

// MARK: - File attributes, mounts and file providers

extension EventKind where Event == GetattrlistEvent {
    /// A process reads attributes of a file with `getattrlist`.
    public static var getattrlist: EventKind {
        EventKind(identity: GetattrlistEvent.identity)
    }
}

extension EventKind where Event == SetattrlistEvent {
    /// A process changes attributes of a file with `setattrlist`.
    public static var setattrlist: EventKind {
        EventKind(identity: SetattrlistEvent.identity)
    }
}

extension EventKind where Event == GetExtendedAttributeEvent {
    /// A process reads an extended attribute.
    public static var getExtendedAttribute: EventKind {
        EventKind(identity: GetExtendedAttributeEvent.identity)
    }
}

extension EventKind where Event == SetExtendedAttributeEvent {
    /// A process sets an extended attribute.
    public static var setExtendedAttribute: EventKind {
        EventKind(identity: SetExtendedAttributeEvent.identity)
    }
}

extension EventKind where Event == ListExtendedAttributesEvent {
    /// A process lists the extended attributes of a file.
    public static var listExtendedAttributes: EventKind {
        EventKind(identity: ListExtendedAttributesEvent.identity)
    }
}

extension EventKind where Event == DeleteExtendedAttributeEvent {
    /// A process deletes an extended attribute.
    public static var deleteExtendedAttribute: EventKind {
        EventKind(identity: DeleteExtendedAttributeEvent.identity)
    }
}

extension EventKind where Event == SetFlagsEvent {
    /// A process changes the flags of a file, such as `UF_HIDDEN`.
    public static var setFlags: EventKind {
        EventKind(identity: SetFlagsEvent.identity)
    }
}

extension EventKind where Event == SetModeEvent {
    /// A process changes the permissions of a file.
    public static var setMode: EventKind {
        EventKind(identity: SetModeEvent.identity)
    }
}

extension EventKind where Event == SetOwnerEvent {
    /// A process changes the owner of a file.
    public static var setOwner: EventKind {
        EventKind(identity: SetOwnerEvent.identity)
    }
}

extension EventKind where Event == SetAccessControlListEvent {
    /// A process sets or clears the access control list of a file.
    public static var setAccessControlList: EventKind {
        EventKind(identity: SetAccessControlListEvent.identity)
    }
}

extension EventKind where Event == UtimesEvent {
    /// A process changes the times of a file.
    public static var utimes: EventKind {
        EventKind(identity: UtimesEvent.identity)
    }
}

extension EventKind where Event == MountEvent {
    /// A process mounts a file system.
    public static var mount: EventKind {
        EventKind(identity: MountEvent.identity)
    }
}

extension EventKind where Event == UnmountEvent {
    /// A process unmounts a file system.
    public static var unmount: EventKind {
        EventKind(identity: UnmountEvent.identity)
    }
}

extension EventKind where Event == RemountEvent {
    /// A process mounts a file system again with other options.
    public static var remount: EventKind {
        EventKind(identity: RemountEvent.identity)
    }
}

extension EventKind where Event == FileProviderMaterializeEvent {
    /// The contents of a file in cloud storage arrive on the Mac.
    public static var fileProviderMaterialize: EventKind {
        EventKind(identity: FileProviderMaterializeEvent.identity)
    }
}

extension EventKind where Event == FileProviderUpdateEvent {
    /// The contents of a file in cloud storage are updated.
    public static var fileProviderUpdate: EventKind {
        EventKind(identity: FileProviderUpdateEvent.identity)
    }
}

// MARK: - Kernel, devices and communication

extension EventKind where Event == KernelExtensionLoadEvent {
    /// A kernel extension is loaded.
    public static var kernelExtensionLoad: EventKind {
        EventKind(identity: KernelExtensionLoadEvent.identity)
    }
}

extension EventKind where Event == KernelExtensionUnloadEvent {
    /// A kernel extension is unloaded.
    public static var kernelExtensionUnload: EventKind {
        EventKind(identity: KernelExtensionUnloadEvent.identity)
    }
}

extension EventKind where Event == IOKitOpenEvent {
    /// A process opens a connection to a driver.
    public static var ioKitOpen: EventKind {
        EventKind(identity: IOKitOpenEvent.identity)
    }
}

extension EventKind where Event == SetTimeEvent {
    /// A process sets the clock.
    public static var setTime: EventKind {
        EventKind(identity: SetTimeEvent.identity)
    }
}

extension EventKind where Event == PseudoTerminalGrantEvent {
    /// A pseudoterminal is handed out.
    public static var pseudoTerminalGrant: EventKind {
        EventKind(identity: PseudoTerminalGrantEvent.identity)
    }
}

extension EventKind where Event == PseudoTerminalCloseEvent {
    /// A pseudoterminal is closed.
    public static var pseudoTerminalClose: EventKind {
        EventKind(identity: PseudoTerminalCloseEvent.identity)
    }
}

extension EventKind where Event == UnixDomainSocketBindEvent {
    /// A process creates a Unix-domain socket with a path.
    public static var unixDomainSocketBind: EventKind {
        EventKind(identity: UnixDomainSocketBindEvent.identity)
    }
}

extension EventKind where Event == UnixDomainSocketConnectEvent {
    /// A process connects to a Unix-domain socket.
    public static var unixDomainSocketConnect: EventKind {
        EventKind(identity: UnixDomainSocketConnectEvent.identity)
    }
}

extension EventKind where Event == XPCConnectEvent {
    /// A process connects to an XPC service.
    @available(macOS 14.0, *)
    public static var xpcConnect: EventKind {
        EventKind(identity: XPCConnectEvent.identity)
    }
}

#if compiler(>=6.4)
extension EventKind where Event == BootstrapCheckInEvent {
    /// A process registers a service with `launchd`.
    @available(macOS 27.0, *)
    public static var bootstrapCheckIn: EventKind {
        EventKind(identity: BootstrapCheckInEvent.identity)
    }
}
#endif

#if compiler(>=6.4)
extension EventKind where Event == BootstrapLookUpEvent {
    /// A process looks up a service of `launchd`.
    @available(macOS 27.0, *)
    public static var bootstrapLookUp: EventKind {
        EventKind(identity: BootstrapLookUpEvent.identity)
    }
}
#endif

// MARK: - Login, authorization and privacy

extension EventKind where Event == AuthenticationEvent {
    /// Somebody proves who they are, or fails to.
    public static var authentication: EventKind {
        EventKind(identity: AuthenticationEvent.identity)
    }
}

extension EventKind where Event == LoginWindowSessionLoginEvent {
    /// The login window logs a user in.
    public static var loginWindowSessionLogin: EventKind {
        EventKind(identity: LoginWindowSessionLoginEvent.identity)
    }
}

extension EventKind where Event == LoginWindowSessionLogoutEvent {
    /// The login window logs a user out.
    public static var loginWindowSessionLogout: EventKind {
        EventKind(identity: LoginWindowSessionLogoutEvent.identity)
    }
}

extension EventKind where Event == LoginWindowSessionLockEvent {
    /// The screen of a session is locked.
    public static var loginWindowSessionLock: EventKind {
        EventKind(identity: LoginWindowSessionLockEvent.identity)
    }
}

extension EventKind where Event == LoginWindowSessionUnlockEvent {
    /// The screen of a session is unlocked.
    public static var loginWindowSessionUnlock: EventKind {
        EventKind(identity: LoginWindowSessionUnlockEvent.identity)
    }
}

extension EventKind where Event == ScreenSharingAttachEvent {
    /// Somebody connects with Screen Sharing.
    public static var screenSharingAttach: EventKind {
        EventKind(identity: ScreenSharingAttachEvent.identity)
    }
}

extension EventKind where Event == ScreenSharingDetachEvent {
    /// A Screen Sharing connection ends.
    public static var screenSharingDetach: EventKind {
        EventKind(identity: ScreenSharingDetachEvent.identity)
    }
}

extension EventKind where Event == OpenSSHLoginEvent {
    /// Somebody logs in with `ssh`.
    public static var openSSHLogin: EventKind {
        EventKind(identity: OpenSSHLoginEvent.identity)
    }
}

extension EventKind where Event == OpenSSHLogoutEvent {
    /// An `ssh` connection ends.
    public static var openSSHLogout: EventKind {
        EventKind(identity: OpenSSHLogoutEvent.identity)
    }
}

extension EventKind where Event == LoginLoginEvent {
    /// Somebody logs in through `/usr/bin/login`.
    public static var loginLogin: EventKind {
        EventKind(identity: LoginLoginEvent.identity)
    }
}

extension EventKind where Event == LoginLogoutEvent {
    /// A login through `/usr/bin/login` ends.
    public static var loginLogout: EventKind {
        EventKind(identity: LoginLogoutEvent.identity)
    }
}

extension EventKind where Event == SuEvent {
    /// Somebody uses `su`.
    @available(macOS 14.0, *)
    public static var su: EventKind {
        EventKind(identity: SuEvent.identity)
    }
}

extension EventKind where Event == SudoEvent {
    /// Somebody uses `sudo`.
    @available(macOS 14.0, *)
    public static var sudo: EventKind {
        EventKind(identity: SudoEvent.identity)
    }
}

extension EventKind where Event == AuthorizationPetitionEvent {
    /// A process asks for rights of Authorization Services, such as `system.preferences`.
    @available(macOS 14.0, *)
    public static var authorizationPetition: EventKind {
        EventKind(identity: AuthorizationPetitionEvent.identity)
    }
}

extension EventKind where Event == AuthorizationJudgementEvent {
    /// A request for rights of Authorization Services is decided.
    @available(macOS 14.0, *)
    public static var authorizationJudgement: EventKind {
        EventKind(identity: AuthorizationJudgementEvent.identity)
    }
}

extension EventKind where Event == TCCModifyEvent {
    /// A privacy permission, such as access to the camera, is granted or revoked.
    @available(macOS 15.4, *)
    public static var tccModify: EventKind {
        EventKind(identity: TCCModifyEvent.identity)
    }
}

// MARK: - System management

extension EventKind where Event == XProtectMalwareDetectedEvent {
    /// XProtect finds malware.
    public static var xProtectMalwareDetected: EventKind {
        EventKind(identity: XProtectMalwareDetectedEvent.identity)
    }
}

extension EventKind where Event == XProtectMalwareRemediatedEvent {
    /// XProtect removes malware, or tries to.
    public static var xProtectMalwareRemediated: EventKind {
        EventKind(identity: XProtectMalwareRemediatedEvent.identity)
    }
}

extension EventKind where Event == BackgroundTaskManagementLaunchItemAddEvent {
    /// A login item, launch agent or launch daemon becomes known.
    public static var backgroundTaskManagementLaunchItemAdd: EventKind {
        EventKind(identity: BackgroundTaskManagementLaunchItemAddEvent.identity)
    }
}

extension EventKind where Event == BackgroundTaskManagementLaunchItemRemoveEvent {
    /// A login item, launch agent or launch daemon is removed.
    public static var backgroundTaskManagementLaunchItemRemove: EventKind {
        EventKind(identity: BackgroundTaskManagementLaunchItemRemoveEvent.identity)
    }
}

extension EventKind where Event == ProfileAddEvent {
    /// A configuration profile is installed or updated.
    @available(macOS 14.0, *)
    public static var profileAdd: EventKind {
        EventKind(identity: ProfileAddEvent.identity)
    }
}

extension EventKind where Event == ProfileRemoveEvent {
    /// A configuration profile is removed.
    @available(macOS 14.0, *)
    public static var profileRemove: EventKind {
        EventKind(identity: ProfileRemoveEvent.identity)
    }
}

extension EventKind where Event == GatekeeperUserOverrideEvent {
    /// The user opens a file although Gatekeeper warns about it.
    @available(macOS 15.0, *)
    public static var gatekeeperUserOverride: EventKind {
        EventKind(identity: GatekeeperUserOverrideEvent.identity)
    }
}

extension EventKind where Event == OpenDirectoryGroupAddEvent {
    /// A member is added to a group, even when it was one already.
    @available(macOS 14.0, *)
    public static var openDirectoryGroupAdd: EventKind {
        EventKind(identity: OpenDirectoryGroupAddEvent.identity)
    }
}

extension EventKind where Event == OpenDirectoryGroupRemoveEvent {
    /// A member is removed from a group, even when it was none.
    @available(macOS 14.0, *)
    public static var openDirectoryGroupRemove: EventKind {
        EventKind(identity: OpenDirectoryGroupRemoveEvent.identity)
    }
}

extension EventKind where Event == OpenDirectoryGroupSetEvent {
    /// The members of a group are replaced.
    @available(macOS 14.0, *)
    public static var openDirectoryGroupSet: EventKind {
        EventKind(identity: OpenDirectoryGroupSetEvent.identity)
    }
}

extension EventKind where Event == OpenDirectoryModifyPasswordEvent {
    /// The password of an account is changed.
    @available(macOS 14.0, *)
    public static var openDirectoryModifyPassword: EventKind {
        EventKind(identity: OpenDirectoryModifyPasswordEvent.identity)
    }
}

extension EventKind where Event == OpenDirectoryDisableUserEvent {
    /// A user account is disabled.
    @available(macOS 14.0, *)
    public static var openDirectoryDisableUser: EventKind {
        EventKind(identity: OpenDirectoryDisableUserEvent.identity)
    }
}

extension EventKind where Event == OpenDirectoryEnableUserEvent {
    /// A user account is enabled.
    @available(macOS 14.0, *)
    public static var openDirectoryEnableUser: EventKind {
        EventKind(identity: OpenDirectoryEnableUserEvent.identity)
    }
}

extension EventKind where Event == OpenDirectoryAttributeValueAddEvent {
    /// A value is added to an attribute of a directory record.
    @available(macOS 14.0, *)
    public static var openDirectoryAttributeValueAdd: EventKind {
        EventKind(identity: OpenDirectoryAttributeValueAddEvent.identity)
    }
}

extension EventKind where Event == OpenDirectoryAttributeValueRemoveEvent {
    /// A value is removed from an attribute of a directory record, even when it was not there.
    @available(macOS 14.0, *)
    public static var openDirectoryAttributeValueRemove: EventKind {
        EventKind(identity: OpenDirectoryAttributeValueRemoveEvent.identity)
    }
}

extension EventKind where Event == OpenDirectoryAttributeSetEvent {
    /// All values of an attribute of a directory record are replaced.
    @available(macOS 14.0, *)
    public static var openDirectoryAttributeSet: EventKind {
        EventKind(identity: OpenDirectoryAttributeSetEvent.identity)
    }
}

extension EventKind where Event == OpenDirectoryCreateUserEvent {
    /// A user account is created.
    @available(macOS 14.0, *)
    public static var openDirectoryCreateUser: EventKind {
        EventKind(identity: OpenDirectoryCreateUserEvent.identity)
    }
}

extension EventKind where Event == OpenDirectoryCreateGroupEvent {
    /// A group is created.
    @available(macOS 14.0, *)
    public static var openDirectoryCreateGroup: EventKind {
        EventKind(identity: OpenDirectoryCreateGroupEvent.identity)
    }
}

extension EventKind where Event == OpenDirectoryDeleteUserEvent {
    /// A user account is deleted.
    @available(macOS 14.0, *)
    public static var openDirectoryDeleteUser: EventKind {
        EventKind(identity: OpenDirectoryDeleteUserEvent.identity)
    }
}

extension EventKind where Event == OpenDirectoryDeleteGroupEvent {
    /// A group is deleted.
    @available(macOS 14.0, *)
    public static var openDirectoryDeleteGroup: EventKind {
        EventKind(identity: OpenDirectoryDeleteGroupEvent.identity)
    }
}

// MARK: - Message types

extension ExecEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_EXEC),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_EXEC)
    )
}

extension ForkEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_FORK),
        authorizationType: nil
    )
}

extension ExitEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_EXIT),
        authorizationType: nil
    )
}

extension SignalEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SIGNAL),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_SIGNAL)
    )
}

extension GetTaskEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_GET_TASK),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_GET_TASK)
    )
}

extension GetTaskReadEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_GET_TASK_READ),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_GET_TASK_READ)
    )
}

extension GetTaskInspectEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_GET_TASK_INSPECT),
        authorizationType: nil
    )
}

extension GetTaskNameEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_GET_TASK_NAME),
        authorizationType: nil
    )
}

extension ProcessCheckEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_PROC_CHECK),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_PROC_CHECK)
    )
}

extension ProcessSuspendResumeEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_PROC_SUSPEND_RESUME),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_PROC_SUSPEND_RESUME)
    )
}

extension RemoteThreadCreateEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE),
        authorizationType: nil
    )
}

extension TraceEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_TRACE),
        authorizationType: nil
    )
}

extension CodeSignatureInvalidatedEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_CS_INVALIDATED),
        authorizationType: nil
    )
}

extension SetuidEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SETUID),
        authorizationType: nil
    )
}

extension SetgidEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SETGID),
        authorizationType: nil
    )
}

extension SeteuidEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SETEUID),
        authorizationType: nil
    )
}

extension SetegidEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SETEGID),
        authorizationType: nil
    )
}

extension SetreuidEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SETREUID),
        authorizationType: nil
    )
}

extension SetregidEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SETREGID),
        authorizationType: nil
    )
}

extension OpenEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_OPEN),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_OPEN)
    )
}

extension CloseEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_CLOSE),
        authorizationType: nil
    )
}

extension CreateEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_CREATE),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_CREATE)
    )
}

extension WriteEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_WRITE),
        authorizationType: nil
    )
}

extension TruncateEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_TRUNCATE),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_TRUNCATE)
    )
}

extension RenameEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_RENAME),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_RENAME)
    )
}

extension UnlinkEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_UNLINK),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_UNLINK)
    )
}

extension LinkEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_LINK),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_LINK)
    )
}

extension CloneEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_CLONE),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_CLONE)
    )
}

extension CopyfileEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_COPYFILE),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_COPYFILE)
    )
}

extension ExchangedataEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_EXCHANGEDATA),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_EXCHANGEDATA)
    )
}

extension LookupEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_LOOKUP),
        authorizationType: nil
    )
}

extension ReaddirEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_READDIR),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_READDIR)
    )
}

extension ReadlinkEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_READLINK),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_READLINK)
    )
}

extension StatEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_STAT),
        authorizationType: nil
    )
}

extension AccessEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_ACCESS),
        authorizationType: nil
    )
}

extension ChdirEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_CHDIR),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_CHDIR)
    )
}

extension ChrootEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_CHROOT),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_CHROOT)
    )
}

extension DupEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_DUP),
        authorizationType: nil
    )
}

extension FcntlEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_FCNTL),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_FCNTL)
    )
}

extension MmapEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_MMAP),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_MMAP)
    )
}

extension MprotectEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_MPROTECT),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_MPROTECT)
    )
}

extension FsgetpathEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_FSGETPATH),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_FSGETPATH)
    )
}

extension SearchfsEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SEARCHFS),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_SEARCHFS)
    )
}

extension GetattrlistEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_GETATTRLIST),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_GETATTRLIST)
    )
}

extension SetattrlistEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SETATTRLIST),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_SETATTRLIST)
    )
}

extension GetExtendedAttributeEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_GETEXTATTR),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_GETEXTATTR)
    )
}

extension SetExtendedAttributeEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SETEXTATTR),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_SETEXTATTR)
    )
}

extension ListExtendedAttributesEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_LISTEXTATTR),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_LISTEXTATTR)
    )
}

extension DeleteExtendedAttributeEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_DELETEEXTATTR),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_DELETEEXTATTR)
    )
}

extension SetFlagsEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SETFLAGS),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_SETFLAGS)
    )
}

extension SetModeEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SETMODE),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_SETMODE)
    )
}

extension SetOwnerEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SETOWNER),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_SETOWNER)
    )
}

extension SetAccessControlListEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SETACL),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_SETACL)
    )
}

extension UtimesEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_UTIMES),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_UTIMES)
    )
}

extension MountEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_MOUNT),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_MOUNT)
    )
}

extension UnmountEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_UNMOUNT),
        authorizationType: nil
    )
}

extension RemountEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_REMOUNT),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_REMOUNT)
    )
}

extension FileProviderMaterializeEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_FILE_PROVIDER_MATERIALIZE),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_FILE_PROVIDER_MATERIALIZE)
    )
}

extension FileProviderUpdateEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_FILE_PROVIDER_UPDATE),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_FILE_PROVIDER_UPDATE)
    )
}

extension KernelExtensionLoadEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_KEXTLOAD),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_KEXTLOAD)
    )
}

extension KernelExtensionUnloadEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_KEXTUNLOAD),
        authorizationType: nil
    )
}

extension IOKitOpenEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_IOKIT_OPEN),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_IOKIT_OPEN)
    )
}

extension SetTimeEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SETTIME),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_SETTIME)
    )
}

extension PseudoTerminalGrantEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_PTY_GRANT),
        authorizationType: nil
    )
}

extension PseudoTerminalCloseEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_PTY_CLOSE),
        authorizationType: nil
    )
}

extension UnixDomainSocketBindEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_UIPC_BIND),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_UIPC_BIND)
    )
}

extension UnixDomainSocketConnectEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_UIPC_CONNECT),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_UIPC_CONNECT)
    )
}

extension XPCConnectEvent {
    static let identity: EventIdentity = {
        #if compiler(>=6.4)
        let authorizationType: EventType? = EventType(rawValue: ES_EVENT_TYPE_AUTH_XPC_CONNECT)
        #else
        let authorizationType: EventType? = nil
        #endif
        return EventIdentity(
            notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_XPC_CONNECT),
            authorizationType: authorizationType
        )
    }()
}

#if compiler(>=6.4)
extension BootstrapCheckInEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_BOOTSTRAP_CHECK_IN),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_BOOTSTRAP_CHECK_IN)
    )
}
#endif

#if compiler(>=6.4)
extension BootstrapLookUpEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_BOOTSTRAP_LOOK_UP),
        authorizationType: EventType(rawValue: ES_EVENT_TYPE_AUTH_BOOTSTRAP_LOOK_UP)
    )
}
#endif

extension AuthenticationEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_AUTHENTICATION),
        authorizationType: nil
    )
}

extension LoginWindowSessionLoginEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_LW_SESSION_LOGIN),
        authorizationType: nil
    )
}

extension LoginWindowSessionLogoutEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_LW_SESSION_LOGOUT),
        authorizationType: nil
    )
}

extension LoginWindowSessionLockEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_LW_SESSION_LOCK),
        authorizationType: nil
    )
}

extension LoginWindowSessionUnlockEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_LW_SESSION_UNLOCK),
        authorizationType: nil
    )
}

extension ScreenSharingAttachEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SCREENSHARING_ATTACH),
        authorizationType: nil
    )
}

extension ScreenSharingDetachEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SCREENSHARING_DETACH),
        authorizationType: nil
    )
}

extension OpenSSHLoginEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_OPENSSH_LOGIN),
        authorizationType: nil
    )
}

extension OpenSSHLogoutEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_OPENSSH_LOGOUT),
        authorizationType: nil
    )
}

extension LoginLoginEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_LOGIN_LOGIN),
        authorizationType: nil
    )
}

extension LoginLogoutEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_LOGIN_LOGOUT),
        authorizationType: nil
    )
}

extension SuEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SU),
        authorizationType: nil
    )
}

extension SudoEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_SUDO),
        authorizationType: nil
    )
}

extension AuthorizationPetitionEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_AUTHORIZATION_PETITION),
        authorizationType: nil
    )
}

extension AuthorizationJudgementEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_AUTHORIZATION_JUDGEMENT),
        authorizationType: nil
    )
}

extension TCCModifyEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_TCC_MODIFY),
        authorizationType: nil
    )
}

extension XProtectMalwareDetectedEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_XP_MALWARE_DETECTED),
        authorizationType: nil
    )
}

extension XProtectMalwareRemediatedEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_XP_MALWARE_REMEDIATED),
        authorizationType: nil
    )
}

extension BackgroundTaskManagementLaunchItemAddEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD),
        authorizationType: nil
    )
}

extension BackgroundTaskManagementLaunchItemRemoveEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_REMOVE),
        authorizationType: nil
    )
}

extension ProfileAddEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_PROFILE_ADD),
        authorizationType: nil
    )
}

extension ProfileRemoveEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_PROFILE_REMOVE),
        authorizationType: nil
    )
}

extension GatekeeperUserOverrideEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_GATEKEEPER_USER_OVERRIDE),
        authorizationType: nil
    )
}

extension OpenDirectoryGroupAddEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_OD_GROUP_ADD),
        authorizationType: nil
    )
}

extension OpenDirectoryGroupRemoveEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_OD_GROUP_REMOVE),
        authorizationType: nil
    )
}

extension OpenDirectoryGroupSetEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_OD_GROUP_SET),
        authorizationType: nil
    )
}

extension OpenDirectoryModifyPasswordEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_OD_MODIFY_PASSWORD),
        authorizationType: nil
    )
}

extension OpenDirectoryDisableUserEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_OD_DISABLE_USER),
        authorizationType: nil
    )
}

extension OpenDirectoryEnableUserEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_OD_ENABLE_USER),
        authorizationType: nil
    )
}

extension OpenDirectoryAttributeValueAddEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_OD_ATTRIBUTE_VALUE_ADD),
        authorizationType: nil
    )
}

extension OpenDirectoryAttributeValueRemoveEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_OD_ATTRIBUTE_VALUE_REMOVE),
        authorizationType: nil
    )
}

extension OpenDirectoryAttributeSetEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_OD_ATTRIBUTE_SET),
        authorizationType: nil
    )
}

extension OpenDirectoryCreateUserEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_OD_CREATE_USER),
        authorizationType: nil
    )
}

extension OpenDirectoryCreateGroupEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_OD_CREATE_GROUP),
        authorizationType: nil
    )
}

extension OpenDirectoryDeleteUserEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_OD_DELETE_USER),
        authorizationType: nil
    )
}

extension OpenDirectoryDeleteGroupEvent {
    static let identity = EventIdentity(
        notificationType: EventType(rawValue: ES_EVENT_TYPE_NOTIFY_OD_DELETE_GROUP),
        authorizationType: nil
    )
}
