/// Any event, for subscriptions to several kinds at once.
///
/// macOS adds events, and this library adds cases for them in minor versions.
/// Always write a `default` case.
#if hasAttribute(nonexhaustive)
@nonexhaustive
#endif
public enum SecurityEvent: EndpointSecurityEvent {
    // Processes
    /// A process starts running a program.
    case exec(ExecEvent)
    /// A process creates a child.
    case fork(ForkEvent)
    /// A process ends.
    case exit(ExitEvent)
    /// A process sends a signal to another one.
    case signal(SignalEvent)
    /// A process obtains the port that controls another process.
    case getTask(GetTaskEvent)
    /// A process obtains a port that can read another process.
    case getTaskRead(GetTaskReadEvent)
    /// A process obtains a port that can inspect another process.
    case getTaskInspect(GetTaskInspectEvent)
    /// A process obtains a port that names another process.
    case getTaskName(GetTaskNameEvent)
    /// A process asks for information about another one.
    case processCheck(ProcessCheckEvent)
    /// A process suspends or resumes another one.
    case processSuspendResume(ProcessSuspendResumeEvent)
    /// A process creates a thread in another one.
    case remoteThreadCreate(RemoteThreadCreateEvent)
    /// A process attaches to another one to trace it.
    case trace(TraceEvent)
    /// The code signature of a running process becomes invalid.
    case codeSignatureInvalidated(CodeSignatureInvalidatedEvent)
    /// A process calls `setuid`.
    case setuid(SetuidEvent)
    /// A process calls `setgid`.
    case setgid(SetgidEvent)
    /// A process calls `seteuid`.
    case seteuid(SeteuidEvent)
    /// A process calls `setegid`.
    case setegid(SetegidEvent)
    /// A process calls `setreuid`.
    case setreuid(SetreuidEvent)
    /// A process calls `setregid`.
    case setregid(SetregidEvent)

    // File contents and paths
    /// A process opens a file.
    case open(OpenEvent)
    /// A process closes a file.
    case close(CloseEvent)
    /// A process creates a file, a directory or another file system object.
    case create(CreateEvent)
    /// A process writes to a file.
    case write(WriteEvent)
    /// A process changes the size of a file.
    case truncate(TruncateEvent)
    /// A process renames or moves a file.
    case rename(RenameEvent)
    /// A process deletes a file.
    case unlink(UnlinkEvent)
    /// A process creates a hard link.
    case link(LinkEvent)
    /// A process clones a file, so that both copies share their storage.
    case clone(CloneEvent)
    /// A process calls the `copyfile` system call, which is not the library function of the same name.
    case copyfile(CopyfileEvent)
    /// A process swaps the contents of two files.
    case exchangedata(ExchangedataEvent)
    /// A process looks up a path.
    case lookup(LookupEvent)
    /// A process lists a directory.
    case readdir(ReaddirEvent)
    /// A process resolves a symbolic link, by itself or while it looks up a path.
    case readlink(ReadlinkEvent)
    /// A process asks for the status of a file.
    case stat(StatEvent)
    /// A process asks whether it may access a file.
    case access(AccessEvent)
    /// A process changes its working directory.
    case chdir(ChdirEvent)
    /// A process changes its root directory.
    case chroot(ChrootEvent)
    /// A process duplicates a file descriptor.
    case dup(DupEvent)
    /// A process calls `fcntl`.
    case fcntl(FcntlEvent)
    /// A process maps a file into memory.
    case mmap(MmapEvent)
    /// A process changes the access to a part of its memory.
    case mprotect(MprotectEvent)
    /// A process asks for the path of a file by its number.
    case fsgetpath(FsgetpathEvent)
    /// A process searches a volume.
    case searchfs(SearchfsEvent)

    // File attributes, mounts and file providers
    /// A process reads attributes of a file with `getattrlist`.
    case getattrlist(GetattrlistEvent)
    /// A process changes attributes of a file with `setattrlist`.
    case setattrlist(SetattrlistEvent)
    /// A process reads an extended attribute.
    case getExtendedAttribute(GetExtendedAttributeEvent)
    /// A process sets an extended attribute.
    case setExtendedAttribute(SetExtendedAttributeEvent)
    /// A process lists the extended attributes of a file.
    case listExtendedAttributes(ListExtendedAttributesEvent)
    /// A process deletes an extended attribute.
    case deleteExtendedAttribute(DeleteExtendedAttributeEvent)
    /// A process changes the flags of a file, such as `UF_HIDDEN`.
    case setFlags(SetFlagsEvent)
    /// A process changes the permissions of a file.
    case setMode(SetModeEvent)
    /// A process changes the owner of a file.
    case setOwner(SetOwnerEvent)
    /// A process sets or clears the access control list of a file.
    case setAccessControlList(SetAccessControlListEvent)
    /// A process changes the times of a file.
    case utimes(UtimesEvent)
    /// A process mounts a file system.
    case mount(MountEvent)
    /// A process unmounts a file system.
    case unmount(UnmountEvent)
    /// A process mounts a file system again with other options.
    case remount(RemountEvent)
    /// The contents of a file in cloud storage arrive on the Mac.
    case fileProviderMaterialize(FileProviderMaterializeEvent)
    /// The contents of a file in cloud storage are updated.
    case fileProviderUpdate(FileProviderUpdateEvent)

    // Kernel, devices and communication
    /// A kernel extension is loaded.
    case kernelExtensionLoad(KernelExtensionLoadEvent)
    /// A kernel extension is unloaded.
    case kernelExtensionUnload(KernelExtensionUnloadEvent)
    /// A process opens a connection to a driver.
    case ioKitOpen(IOKitOpenEvent)
    /// A process sets the clock.
    case setTime(SetTimeEvent)
    /// A pseudoterminal is handed out.
    case pseudoTerminalGrant(PseudoTerminalGrantEvent)
    /// A pseudoterminal is closed.
    case pseudoTerminalClose(PseudoTerminalCloseEvent)
    /// A process creates a Unix-domain socket with a path.
    case unixDomainSocketBind(UnixDomainSocketBindEvent)
    /// A process connects to a Unix-domain socket.
    case unixDomainSocketConnect(UnixDomainSocketConnectEvent)
    /// A process connects to an XPC service.
    case xpcConnect(XPCConnectEvent)
#if compiler(>=6.4)
    /// A process registers a service with `launchd`.
    case bootstrapCheckIn(BootstrapCheckInEvent)
#endif
#if compiler(>=6.4)
    /// A process looks up a service of `launchd`.
    case bootstrapLookUp(BootstrapLookUpEvent)
#endif

    // Login, authorization and privacy
    /// Somebody proves who they are, or fails to.
    case authentication(AuthenticationEvent)
    /// The login window logs a user in.
    case loginWindowSessionLogin(LoginWindowSessionLoginEvent)
    /// The login window logs a user out.
    case loginWindowSessionLogout(LoginWindowSessionLogoutEvent)
    /// The screen of a session is locked.
    case loginWindowSessionLock(LoginWindowSessionLockEvent)
    /// The screen of a session is unlocked.
    case loginWindowSessionUnlock(LoginWindowSessionUnlockEvent)
    /// Somebody connects with Screen Sharing.
    case screenSharingAttach(ScreenSharingAttachEvent)
    /// A Screen Sharing connection ends.
    case screenSharingDetach(ScreenSharingDetachEvent)
    /// Somebody logs in with `ssh`.
    case openSSHLogin(OpenSSHLoginEvent)
    /// An `ssh` connection ends.
    case openSSHLogout(OpenSSHLogoutEvent)
    /// Somebody logs in through `/usr/bin/login`.
    case loginLogin(LoginLoginEvent)
    /// A login through `/usr/bin/login` ends.
    case loginLogout(LoginLogoutEvent)
    /// Somebody uses `su`.
    case su(SuEvent)
    /// Somebody uses `sudo`.
    case sudo(SudoEvent)
    /// A process asks for rights of Authorization Services, such as `system.preferences`.
    case authorizationPetition(AuthorizationPetitionEvent)
    /// A request for rights of Authorization Services is decided.
    case authorizationJudgement(AuthorizationJudgementEvent)
    /// A privacy permission, such as access to the camera, is granted or revoked.
    case tccModify(TCCModifyEvent)

    // System management
    /// XProtect finds malware.
    case xProtectMalwareDetected(XProtectMalwareDetectedEvent)
    /// XProtect removes malware, or tries to.
    case xProtectMalwareRemediated(XProtectMalwareRemediatedEvent)
    /// A login item, launch agent or launch daemon becomes known.
    case backgroundTaskManagementLaunchItemAdd(BackgroundTaskManagementLaunchItemAddEvent)
    /// A login item, launch agent or launch daemon is removed.
    case backgroundTaskManagementLaunchItemRemove(BackgroundTaskManagementLaunchItemRemoveEvent)
    /// A configuration profile is installed or updated.
    case profileAdd(ProfileAddEvent)
    /// A configuration profile is removed.
    case profileRemove(ProfileRemoveEvent)
    /// The user opens a file although Gatekeeper warns about it.
    case gatekeeperUserOverride(GatekeeperUserOverrideEvent)
    /// A member is added to a group, even when it was one already.
    case openDirectoryGroupAdd(OpenDirectoryGroupAddEvent)
    /// A member is removed from a group, even when it was none.
    case openDirectoryGroupRemove(OpenDirectoryGroupRemoveEvent)
    /// The members of a group are replaced.
    case openDirectoryGroupSet(OpenDirectoryGroupSetEvent)
    /// The password of an account is changed.
    case openDirectoryModifyPassword(OpenDirectoryModifyPasswordEvent)
    /// A user account is disabled.
    case openDirectoryDisableUser(OpenDirectoryDisableUserEvent)
    /// A user account is enabled.
    case openDirectoryEnableUser(OpenDirectoryEnableUserEvent)
    /// A value is added to an attribute of a directory record.
    case openDirectoryAttributeValueAdd(OpenDirectoryAttributeValueAddEvent)
    /// A value is removed from an attribute of a directory record, even when it was not there.
    case openDirectoryAttributeValueRemove(OpenDirectoryAttributeValueRemoveEvent)
    /// All values of an attribute of a directory record are replaced.
    case openDirectoryAttributeSet(OpenDirectoryAttributeSetEvent)
    /// A user account is created.
    case openDirectoryCreateUser(OpenDirectoryCreateUserEvent)
    /// A group is created.
    case openDirectoryCreateGroup(OpenDirectoryCreateGroupEvent)
    /// A user account is deleted.
    case openDirectoryDeleteUser(OpenDirectoryDeleteUserEvent)
    /// A group is deleted.
    case openDirectoryDeleteGroup(OpenDirectoryDeleteGroupEvent)

    /// An event this version of the library has no model for. Its fields are
    /// in ``EventMessage/message``.
    case unknown(EventType)

    public init(_ message: Message) {
        self = Self.readers[message.type]?(message) ?? .unknown(message.type)
    }
}

extension SecurityEvent {
    /// A kind of event in a subscription to several kinds.
    public struct Kind: Hashable, Sendable {
        let identity: EventIdentity

        init(identity: EventIdentity) {
            self.identity = identity
        }

        /// The same kind, without its payload type.
        public init<Event>(_ kind: EventKind<Event>) {
            identity = kind.identity
        }

        /// The type of the messages that report the event after the fact.
        public var notificationType: EventType {
            identity.notificationType
        }

        /// The type of the messages that ask for permission, or `nil` when the
        /// event cannot be authorized.
        public var authorizationType: EventType? {
            identity.authorizationType
        }
    }
}

extension SecurityEvent.Kind {
    /// A process starts running a program.
    public static var exec: SecurityEvent.Kind {
        SecurityEvent.Kind(.exec)
    }

    /// A process creates a child.
    public static var fork: SecurityEvent.Kind {
        SecurityEvent.Kind(.fork)
    }

    /// A process ends.
    public static var exit: SecurityEvent.Kind {
        SecurityEvent.Kind(.exit)
    }

    /// A process sends a signal to another one.
    public static var signal: SecurityEvent.Kind {
        SecurityEvent.Kind(.signal)
    }

    /// A process obtains the port that controls another process.
    public static var getTask: SecurityEvent.Kind {
        SecurityEvent.Kind(.getTask)
    }

    /// A process obtains a port that can read another process.
    public static var getTaskRead: SecurityEvent.Kind {
        SecurityEvent.Kind(.getTaskRead)
    }

    /// A process obtains a port that can inspect another process.
    public static var getTaskInspect: SecurityEvent.Kind {
        SecurityEvent.Kind(.getTaskInspect)
    }

    /// A process obtains a port that names another process.
    public static var getTaskName: SecurityEvent.Kind {
        SecurityEvent.Kind(.getTaskName)
    }

    /// A process asks for information about another one.
    public static var processCheck: SecurityEvent.Kind {
        SecurityEvent.Kind(.processCheck)
    }

    /// A process suspends or resumes another one.
    public static var processSuspendResume: SecurityEvent.Kind {
        SecurityEvent.Kind(.processSuspendResume)
    }

    /// A process creates a thread in another one.
    public static var remoteThreadCreate: SecurityEvent.Kind {
        SecurityEvent.Kind(.remoteThreadCreate)
    }

    /// A process attaches to another one to trace it.
    public static var trace: SecurityEvent.Kind {
        SecurityEvent.Kind(.trace)
    }

    /// The code signature of a running process becomes invalid.
    public static var codeSignatureInvalidated: SecurityEvent.Kind {
        SecurityEvent.Kind(.codeSignatureInvalidated)
    }

    /// A process calls `setuid`.
    public static var setuid: SecurityEvent.Kind {
        SecurityEvent.Kind(.setuid)
    }

    /// A process calls `setgid`.
    public static var setgid: SecurityEvent.Kind {
        SecurityEvent.Kind(.setgid)
    }

    /// A process calls `seteuid`.
    public static var seteuid: SecurityEvent.Kind {
        SecurityEvent.Kind(.seteuid)
    }

    /// A process calls `setegid`.
    public static var setegid: SecurityEvent.Kind {
        SecurityEvent.Kind(.setegid)
    }

    /// A process calls `setreuid`.
    public static var setreuid: SecurityEvent.Kind {
        SecurityEvent.Kind(.setreuid)
    }

    /// A process calls `setregid`.
    public static var setregid: SecurityEvent.Kind {
        SecurityEvent.Kind(.setregid)
    }

    /// A process opens a file.
    public static var open: SecurityEvent.Kind {
        SecurityEvent.Kind(.open)
    }

    /// A process closes a file.
    public static var close: SecurityEvent.Kind {
        SecurityEvent.Kind(.close)
    }

    /// A process creates a file, a directory or another file system object.
    public static var create: SecurityEvent.Kind {
        SecurityEvent.Kind(.create)
    }

    /// A process writes to a file.
    public static var write: SecurityEvent.Kind {
        SecurityEvent.Kind(.write)
    }

    /// A process changes the size of a file.
    public static var truncate: SecurityEvent.Kind {
        SecurityEvent.Kind(.truncate)
    }

    /// A process renames or moves a file.
    public static var rename: SecurityEvent.Kind {
        SecurityEvent.Kind(.rename)
    }

    /// A process deletes a file.
    public static var unlink: SecurityEvent.Kind {
        SecurityEvent.Kind(.unlink)
    }

    /// A process creates a hard link.
    public static var link: SecurityEvent.Kind {
        SecurityEvent.Kind(.link)
    }

    /// A process clones a file, so that both copies share their storage.
    public static var clone: SecurityEvent.Kind {
        SecurityEvent.Kind(.clone)
    }

    /// A process calls the `copyfile` system call, which is not the library function of the same name.
    public static var copyfile: SecurityEvent.Kind {
        SecurityEvent.Kind(.copyfile)
    }

    /// A process swaps the contents of two files.
    public static var exchangedata: SecurityEvent.Kind {
        SecurityEvent.Kind(.exchangedata)
    }

    /// A process looks up a path.
    public static var lookup: SecurityEvent.Kind {
        SecurityEvent.Kind(.lookup)
    }

    /// A process lists a directory.
    public static var readdir: SecurityEvent.Kind {
        SecurityEvent.Kind(.readdir)
    }

    /// A process resolves a symbolic link, by itself or while it looks up a path.
    public static var readlink: SecurityEvent.Kind {
        SecurityEvent.Kind(.readlink)
    }

    /// A process asks for the status of a file.
    public static var stat: SecurityEvent.Kind {
        SecurityEvent.Kind(.stat)
    }

    /// A process asks whether it may access a file.
    public static var access: SecurityEvent.Kind {
        SecurityEvent.Kind(.access)
    }

    /// A process changes its working directory.
    public static var chdir: SecurityEvent.Kind {
        SecurityEvent.Kind(.chdir)
    }

    /// A process changes its root directory.
    public static var chroot: SecurityEvent.Kind {
        SecurityEvent.Kind(.chroot)
    }

    /// A process duplicates a file descriptor.
    public static var dup: SecurityEvent.Kind {
        SecurityEvent.Kind(.dup)
    }

    /// A process calls `fcntl`.
    public static var fcntl: SecurityEvent.Kind {
        SecurityEvent.Kind(.fcntl)
    }

    /// A process maps a file into memory.
    public static var mmap: SecurityEvent.Kind {
        SecurityEvent.Kind(.mmap)
    }

    /// A process changes the access to a part of its memory.
    public static var mprotect: SecurityEvent.Kind {
        SecurityEvent.Kind(.mprotect)
    }

    /// A process asks for the path of a file by its number.
    public static var fsgetpath: SecurityEvent.Kind {
        SecurityEvent.Kind(.fsgetpath)
    }

    /// A process searches a volume.
    public static var searchfs: SecurityEvent.Kind {
        SecurityEvent.Kind(.searchfs)
    }

    /// A process reads attributes of a file with `getattrlist`.
    public static var getattrlist: SecurityEvent.Kind {
        SecurityEvent.Kind(.getattrlist)
    }

    /// A process changes attributes of a file with `setattrlist`.
    public static var setattrlist: SecurityEvent.Kind {
        SecurityEvent.Kind(.setattrlist)
    }

    /// A process reads an extended attribute.
    public static var getExtendedAttribute: SecurityEvent.Kind {
        SecurityEvent.Kind(.getExtendedAttribute)
    }

    /// A process sets an extended attribute.
    public static var setExtendedAttribute: SecurityEvent.Kind {
        SecurityEvent.Kind(.setExtendedAttribute)
    }

    /// A process lists the extended attributes of a file.
    public static var listExtendedAttributes: SecurityEvent.Kind {
        SecurityEvent.Kind(.listExtendedAttributes)
    }

    /// A process deletes an extended attribute.
    public static var deleteExtendedAttribute: SecurityEvent.Kind {
        SecurityEvent.Kind(.deleteExtendedAttribute)
    }

    /// A process changes the flags of a file, such as `UF_HIDDEN`.
    public static var setFlags: SecurityEvent.Kind {
        SecurityEvent.Kind(.setFlags)
    }

    /// A process changes the permissions of a file.
    public static var setMode: SecurityEvent.Kind {
        SecurityEvent.Kind(.setMode)
    }

    /// A process changes the owner of a file.
    public static var setOwner: SecurityEvent.Kind {
        SecurityEvent.Kind(.setOwner)
    }

    /// A process sets or clears the access control list of a file.
    public static var setAccessControlList: SecurityEvent.Kind {
        SecurityEvent.Kind(.setAccessControlList)
    }

    /// A process changes the times of a file.
    public static var utimes: SecurityEvent.Kind {
        SecurityEvent.Kind(.utimes)
    }

    /// A process mounts a file system.
    public static var mount: SecurityEvent.Kind {
        SecurityEvent.Kind(.mount)
    }

    /// A process unmounts a file system.
    public static var unmount: SecurityEvent.Kind {
        SecurityEvent.Kind(.unmount)
    }

    /// A process mounts a file system again with other options.
    public static var remount: SecurityEvent.Kind {
        SecurityEvent.Kind(.remount)
    }

    /// The contents of a file in cloud storage arrive on the Mac.
    public static var fileProviderMaterialize: SecurityEvent.Kind {
        SecurityEvent.Kind(.fileProviderMaterialize)
    }

    /// The contents of a file in cloud storage are updated.
    public static var fileProviderUpdate: SecurityEvent.Kind {
        SecurityEvent.Kind(.fileProviderUpdate)
    }

    /// A kernel extension is loaded.
    public static var kernelExtensionLoad: SecurityEvent.Kind {
        SecurityEvent.Kind(.kernelExtensionLoad)
    }

    /// A kernel extension is unloaded.
    public static var kernelExtensionUnload: SecurityEvent.Kind {
        SecurityEvent.Kind(.kernelExtensionUnload)
    }

    /// A process opens a connection to a driver.
    public static var ioKitOpen: SecurityEvent.Kind {
        SecurityEvent.Kind(.ioKitOpen)
    }

    /// A process sets the clock.
    public static var setTime: SecurityEvent.Kind {
        SecurityEvent.Kind(.setTime)
    }

    /// A pseudoterminal is handed out.
    public static var pseudoTerminalGrant: SecurityEvent.Kind {
        SecurityEvent.Kind(.pseudoTerminalGrant)
    }

    /// A pseudoterminal is closed.
    public static var pseudoTerminalClose: SecurityEvent.Kind {
        SecurityEvent.Kind(.pseudoTerminalClose)
    }

    /// A process creates a Unix-domain socket with a path.
    public static var unixDomainSocketBind: SecurityEvent.Kind {
        SecurityEvent.Kind(.unixDomainSocketBind)
    }

    /// A process connects to a Unix-domain socket.
    public static var unixDomainSocketConnect: SecurityEvent.Kind {
        SecurityEvent.Kind(.unixDomainSocketConnect)
    }

    /// A process connects to an XPC service.
    @available(macOS 14.0, *)
    public static var xpcConnect: SecurityEvent.Kind {
        SecurityEvent.Kind(.xpcConnect)
    }

#if compiler(>=6.4)
    /// A process registers a service with `launchd`.
    @available(macOS 27.0, *)
    public static var bootstrapCheckIn: SecurityEvent.Kind {
        SecurityEvent.Kind(.bootstrapCheckIn)
    }
#endif

#if compiler(>=6.4)
    /// A process looks up a service of `launchd`.
    @available(macOS 27.0, *)
    public static var bootstrapLookUp: SecurityEvent.Kind {
        SecurityEvent.Kind(.bootstrapLookUp)
    }
#endif

    /// Somebody proves who they are, or fails to.
    public static var authentication: SecurityEvent.Kind {
        SecurityEvent.Kind(.authentication)
    }

    /// The login window logs a user in.
    public static var loginWindowSessionLogin: SecurityEvent.Kind {
        SecurityEvent.Kind(.loginWindowSessionLogin)
    }

    /// The login window logs a user out.
    public static var loginWindowSessionLogout: SecurityEvent.Kind {
        SecurityEvent.Kind(.loginWindowSessionLogout)
    }

    /// The screen of a session is locked.
    public static var loginWindowSessionLock: SecurityEvent.Kind {
        SecurityEvent.Kind(.loginWindowSessionLock)
    }

    /// The screen of a session is unlocked.
    public static var loginWindowSessionUnlock: SecurityEvent.Kind {
        SecurityEvent.Kind(.loginWindowSessionUnlock)
    }

    /// Somebody connects with Screen Sharing.
    public static var screenSharingAttach: SecurityEvent.Kind {
        SecurityEvent.Kind(.screenSharingAttach)
    }

    /// A Screen Sharing connection ends.
    public static var screenSharingDetach: SecurityEvent.Kind {
        SecurityEvent.Kind(.screenSharingDetach)
    }

    /// Somebody logs in with `ssh`.
    public static var openSSHLogin: SecurityEvent.Kind {
        SecurityEvent.Kind(.openSSHLogin)
    }

    /// An `ssh` connection ends.
    public static var openSSHLogout: SecurityEvent.Kind {
        SecurityEvent.Kind(.openSSHLogout)
    }

    /// Somebody logs in through `/usr/bin/login`.
    public static var loginLogin: SecurityEvent.Kind {
        SecurityEvent.Kind(.loginLogin)
    }

    /// A login through `/usr/bin/login` ends.
    public static var loginLogout: SecurityEvent.Kind {
        SecurityEvent.Kind(.loginLogout)
    }

    /// Somebody uses `su`.
    @available(macOS 14.0, *)
    public static var su: SecurityEvent.Kind {
        SecurityEvent.Kind(.su)
    }

    /// Somebody uses `sudo`.
    @available(macOS 14.0, *)
    public static var sudo: SecurityEvent.Kind {
        SecurityEvent.Kind(.sudo)
    }

    /// A process asks for rights of Authorization Services, such as `system.preferences`.
    @available(macOS 14.0, *)
    public static var authorizationPetition: SecurityEvent.Kind {
        SecurityEvent.Kind(.authorizationPetition)
    }

    /// A request for rights of Authorization Services is decided.
    @available(macOS 14.0, *)
    public static var authorizationJudgement: SecurityEvent.Kind {
        SecurityEvent.Kind(.authorizationJudgement)
    }

    /// A privacy permission, such as access to the camera, is granted or revoked.
    @available(macOS 15.4, *)
    public static var tccModify: SecurityEvent.Kind {
        SecurityEvent.Kind(.tccModify)
    }

    /// XProtect finds malware.
    public static var xProtectMalwareDetected: SecurityEvent.Kind {
        SecurityEvent.Kind(.xProtectMalwareDetected)
    }

    /// XProtect removes malware, or tries to.
    public static var xProtectMalwareRemediated: SecurityEvent.Kind {
        SecurityEvent.Kind(.xProtectMalwareRemediated)
    }

    /// A login item, launch agent or launch daemon becomes known.
    public static var backgroundTaskManagementLaunchItemAdd: SecurityEvent.Kind {
        SecurityEvent.Kind(.backgroundTaskManagementLaunchItemAdd)
    }

    /// A login item, launch agent or launch daemon is removed.
    public static var backgroundTaskManagementLaunchItemRemove: SecurityEvent.Kind {
        SecurityEvent.Kind(.backgroundTaskManagementLaunchItemRemove)
    }

    /// A configuration profile is installed or updated.
    @available(macOS 14.0, *)
    public static var profileAdd: SecurityEvent.Kind {
        SecurityEvent.Kind(.profileAdd)
    }

    /// A configuration profile is removed.
    @available(macOS 14.0, *)
    public static var profileRemove: SecurityEvent.Kind {
        SecurityEvent.Kind(.profileRemove)
    }

    /// The user opens a file although Gatekeeper warns about it.
    @available(macOS 15.0, *)
    public static var gatekeeperUserOverride: SecurityEvent.Kind {
        SecurityEvent.Kind(.gatekeeperUserOverride)
    }

    /// A member is added to a group, even when it was one already.
    @available(macOS 14.0, *)
    public static var openDirectoryGroupAdd: SecurityEvent.Kind {
        SecurityEvent.Kind(.openDirectoryGroupAdd)
    }

    /// A member is removed from a group, even when it was none.
    @available(macOS 14.0, *)
    public static var openDirectoryGroupRemove: SecurityEvent.Kind {
        SecurityEvent.Kind(.openDirectoryGroupRemove)
    }

    /// The members of a group are replaced.
    @available(macOS 14.0, *)
    public static var openDirectoryGroupSet: SecurityEvent.Kind {
        SecurityEvent.Kind(.openDirectoryGroupSet)
    }

    /// The password of an account is changed.
    @available(macOS 14.0, *)
    public static var openDirectoryModifyPassword: SecurityEvent.Kind {
        SecurityEvent.Kind(.openDirectoryModifyPassword)
    }

    /// A user account is disabled.
    @available(macOS 14.0, *)
    public static var openDirectoryDisableUser: SecurityEvent.Kind {
        SecurityEvent.Kind(.openDirectoryDisableUser)
    }

    /// A user account is enabled.
    @available(macOS 14.0, *)
    public static var openDirectoryEnableUser: SecurityEvent.Kind {
        SecurityEvent.Kind(.openDirectoryEnableUser)
    }

    /// A value is added to an attribute of a directory record.
    @available(macOS 14.0, *)
    public static var openDirectoryAttributeValueAdd: SecurityEvent.Kind {
        SecurityEvent.Kind(.openDirectoryAttributeValueAdd)
    }

    /// A value is removed from an attribute of a directory record, even when it was not there.
    @available(macOS 14.0, *)
    public static var openDirectoryAttributeValueRemove: SecurityEvent.Kind {
        SecurityEvent.Kind(.openDirectoryAttributeValueRemove)
    }

    /// All values of an attribute of a directory record are replaced.
    @available(macOS 14.0, *)
    public static var openDirectoryAttributeSet: SecurityEvent.Kind {
        SecurityEvent.Kind(.openDirectoryAttributeSet)
    }

    /// A user account is created.
    @available(macOS 14.0, *)
    public static var openDirectoryCreateUser: SecurityEvent.Kind {
        SecurityEvent.Kind(.openDirectoryCreateUser)
    }

    /// A group is created.
    @available(macOS 14.0, *)
    public static var openDirectoryCreateGroup: SecurityEvent.Kind {
        SecurityEvent.Kind(.openDirectoryCreateGroup)
    }

    /// A user account is deleted.
    @available(macOS 14.0, *)
    public static var openDirectoryDeleteUser: SecurityEvent.Kind {
        SecurityEvent.Kind(.openDirectoryDeleteUser)
    }

    /// A group is deleted.
    @available(macOS 14.0, *)
    public static var openDirectoryDeleteGroup: SecurityEvent.Kind {
        SecurityEvent.Kind(.openDirectoryDeleteGroup)
    }
}

// MARK: - Reading

extension SecurityEvent {
    fileprivate typealias Reader = @Sendable (Message) -> SecurityEvent?

    private static let readers: [EventType: Reader] = {
        var readers: [EventType: Reader] = [:]
        for model in models {
            for type in [model.identity.notificationType, model.identity.authorizationType].compactMap(\.self) {
                readers[type] = model.read
            }
        }
        return readers
    }()

    /// A kind of event and the type that models it.
    struct Model: Sendable {
        var identity: EventIdentity
        var type: any EndpointSecurityEvent.Type
        fileprivate var read: Reader
    }

    static let models: [Model] = {
        var models: [Model] = []
        func add<Event: EndpointSecurityEvent>(
            _ identity: EventIdentity, _ makeEvent: @escaping @Sendable (Event) -> SecurityEvent
        ) {
            models.append(Model(identity: identity, type: Event.self) { message in
                Event(message).map(makeEvent)
            })
        }
        add(ExecEvent.identity, SecurityEvent.exec)
        add(ForkEvent.identity, SecurityEvent.fork)
        add(ExitEvent.identity, SecurityEvent.exit)
        add(SignalEvent.identity, SecurityEvent.signal)
        add(GetTaskEvent.identity, SecurityEvent.getTask)
        add(GetTaskReadEvent.identity, SecurityEvent.getTaskRead)
        add(GetTaskInspectEvent.identity, SecurityEvent.getTaskInspect)
        add(GetTaskNameEvent.identity, SecurityEvent.getTaskName)
        add(ProcessCheckEvent.identity, SecurityEvent.processCheck)
        add(ProcessSuspendResumeEvent.identity, SecurityEvent.processSuspendResume)
        add(RemoteThreadCreateEvent.identity, SecurityEvent.remoteThreadCreate)
        add(TraceEvent.identity, SecurityEvent.trace)
        add(CodeSignatureInvalidatedEvent.identity, SecurityEvent.codeSignatureInvalidated)
        add(SetuidEvent.identity, SecurityEvent.setuid)
        add(SetgidEvent.identity, SecurityEvent.setgid)
        add(SeteuidEvent.identity, SecurityEvent.seteuid)
        add(SetegidEvent.identity, SecurityEvent.setegid)
        add(SetreuidEvent.identity, SecurityEvent.setreuid)
        add(SetregidEvent.identity, SecurityEvent.setregid)
        add(OpenEvent.identity, SecurityEvent.open)
        add(CloseEvent.identity, SecurityEvent.close)
        add(CreateEvent.identity, SecurityEvent.create)
        add(WriteEvent.identity, SecurityEvent.write)
        add(TruncateEvent.identity, SecurityEvent.truncate)
        add(RenameEvent.identity, SecurityEvent.rename)
        add(UnlinkEvent.identity, SecurityEvent.unlink)
        add(LinkEvent.identity, SecurityEvent.link)
        add(CloneEvent.identity, SecurityEvent.clone)
        add(CopyfileEvent.identity, SecurityEvent.copyfile)
        add(ExchangedataEvent.identity, SecurityEvent.exchangedata)
        add(LookupEvent.identity, SecurityEvent.lookup)
        add(ReaddirEvent.identity, SecurityEvent.readdir)
        add(ReadlinkEvent.identity, SecurityEvent.readlink)
        add(StatEvent.identity, SecurityEvent.stat)
        add(AccessEvent.identity, SecurityEvent.access)
        add(ChdirEvent.identity, SecurityEvent.chdir)
        add(ChrootEvent.identity, SecurityEvent.chroot)
        add(DupEvent.identity, SecurityEvent.dup)
        add(FcntlEvent.identity, SecurityEvent.fcntl)
        add(MmapEvent.identity, SecurityEvent.mmap)
        add(MprotectEvent.identity, SecurityEvent.mprotect)
        add(FsgetpathEvent.identity, SecurityEvent.fsgetpath)
        add(SearchfsEvent.identity, SecurityEvent.searchfs)
        add(GetattrlistEvent.identity, SecurityEvent.getattrlist)
        add(SetattrlistEvent.identity, SecurityEvent.setattrlist)
        add(GetExtendedAttributeEvent.identity, SecurityEvent.getExtendedAttribute)
        add(SetExtendedAttributeEvent.identity, SecurityEvent.setExtendedAttribute)
        add(ListExtendedAttributesEvent.identity, SecurityEvent.listExtendedAttributes)
        add(DeleteExtendedAttributeEvent.identity, SecurityEvent.deleteExtendedAttribute)
        add(SetFlagsEvent.identity, SecurityEvent.setFlags)
        add(SetModeEvent.identity, SecurityEvent.setMode)
        add(SetOwnerEvent.identity, SecurityEvent.setOwner)
        add(SetAccessControlListEvent.identity, SecurityEvent.setAccessControlList)
        add(UtimesEvent.identity, SecurityEvent.utimes)
        add(MountEvent.identity, SecurityEvent.mount)
        add(UnmountEvent.identity, SecurityEvent.unmount)
        add(RemountEvent.identity, SecurityEvent.remount)
        add(FileProviderMaterializeEvent.identity, SecurityEvent.fileProviderMaterialize)
        add(FileProviderUpdateEvent.identity, SecurityEvent.fileProviderUpdate)
        add(KernelExtensionLoadEvent.identity, SecurityEvent.kernelExtensionLoad)
        add(KernelExtensionUnloadEvent.identity, SecurityEvent.kernelExtensionUnload)
        add(IOKitOpenEvent.identity, SecurityEvent.ioKitOpen)
        add(SetTimeEvent.identity, SecurityEvent.setTime)
        add(PseudoTerminalGrantEvent.identity, SecurityEvent.pseudoTerminalGrant)
        add(PseudoTerminalCloseEvent.identity, SecurityEvent.pseudoTerminalClose)
        add(UnixDomainSocketBindEvent.identity, SecurityEvent.unixDomainSocketBind)
        add(UnixDomainSocketConnectEvent.identity, SecurityEvent.unixDomainSocketConnect)
        add(XPCConnectEvent.identity, SecurityEvent.xpcConnect)
#if compiler(>=6.4)
        add(BootstrapCheckInEvent.identity, SecurityEvent.bootstrapCheckIn)
#endif
#if compiler(>=6.4)
        add(BootstrapLookUpEvent.identity, SecurityEvent.bootstrapLookUp)
#endif
        add(AuthenticationEvent.identity, SecurityEvent.authentication)
        add(LoginWindowSessionLoginEvent.identity, SecurityEvent.loginWindowSessionLogin)
        add(LoginWindowSessionLogoutEvent.identity, SecurityEvent.loginWindowSessionLogout)
        add(LoginWindowSessionLockEvent.identity, SecurityEvent.loginWindowSessionLock)
        add(LoginWindowSessionUnlockEvent.identity, SecurityEvent.loginWindowSessionUnlock)
        add(ScreenSharingAttachEvent.identity, SecurityEvent.screenSharingAttach)
        add(ScreenSharingDetachEvent.identity, SecurityEvent.screenSharingDetach)
        add(OpenSSHLoginEvent.identity, SecurityEvent.openSSHLogin)
        add(OpenSSHLogoutEvent.identity, SecurityEvent.openSSHLogout)
        add(LoginLoginEvent.identity, SecurityEvent.loginLogin)
        add(LoginLogoutEvent.identity, SecurityEvent.loginLogout)
        add(SuEvent.identity, SecurityEvent.su)
        add(SudoEvent.identity, SecurityEvent.sudo)
        add(AuthorizationPetitionEvent.identity, SecurityEvent.authorizationPetition)
        add(AuthorizationJudgementEvent.identity, SecurityEvent.authorizationJudgement)
        add(TCCModifyEvent.identity, SecurityEvent.tccModify)
        add(XProtectMalwareDetectedEvent.identity, SecurityEvent.xProtectMalwareDetected)
        add(XProtectMalwareRemediatedEvent.identity, SecurityEvent.xProtectMalwareRemediated)
        add(BackgroundTaskManagementLaunchItemAddEvent.identity, SecurityEvent.backgroundTaskManagementLaunchItemAdd)
        add(BackgroundTaskManagementLaunchItemRemoveEvent.identity, SecurityEvent.backgroundTaskManagementLaunchItemRemove)
        add(ProfileAddEvent.identity, SecurityEvent.profileAdd)
        add(ProfileRemoveEvent.identity, SecurityEvent.profileRemove)
        add(GatekeeperUserOverrideEvent.identity, SecurityEvent.gatekeeperUserOverride)
        add(OpenDirectoryGroupAddEvent.identity, SecurityEvent.openDirectoryGroupAdd)
        add(OpenDirectoryGroupRemoveEvent.identity, SecurityEvent.openDirectoryGroupRemove)
        add(OpenDirectoryGroupSetEvent.identity, SecurityEvent.openDirectoryGroupSet)
        add(OpenDirectoryModifyPasswordEvent.identity, SecurityEvent.openDirectoryModifyPassword)
        add(OpenDirectoryDisableUserEvent.identity, SecurityEvent.openDirectoryDisableUser)
        add(OpenDirectoryEnableUserEvent.identity, SecurityEvent.openDirectoryEnableUser)
        add(OpenDirectoryAttributeValueAddEvent.identity, SecurityEvent.openDirectoryAttributeValueAdd)
        add(OpenDirectoryAttributeValueRemoveEvent.identity, SecurityEvent.openDirectoryAttributeValueRemove)
        add(OpenDirectoryAttributeSetEvent.identity, SecurityEvent.openDirectoryAttributeSet)
        add(OpenDirectoryCreateUserEvent.identity, SecurityEvent.openDirectoryCreateUser)
        add(OpenDirectoryCreateGroupEvent.identity, SecurityEvent.openDirectoryCreateGroup)
        add(OpenDirectoryDeleteUserEvent.identity, SecurityEvent.openDirectoryDeleteUser)
        add(OpenDirectoryDeleteGroupEvent.identity, SecurityEvent.openDirectoryDeleteGroup)
        return models
    }()

    /// All kinds, for the program that checks them against the system.
    package static var modeledKinds: [Kind] {
        models.map { Kind(identity: $0.identity) }
    }
}
