import Darwin
import EndpointSecurity
import EndpointSecurityEvents
import EndpointSecurityTestSupport
import System
import Testing

@Suite
struct ProcessEventTests {
    @Test("a launch reports the program, the script and the surroundings")
    func exec() throws {
        let fabricated = FabricatedMessage(ES_EVENT_TYPE_AUTH_EXEC, action: ES_ACTION_TYPE_AUTH)
        fabricated.configure {
            $0.event.exec.target = fabricated.process(identifier: 100, executablePath: "/bin/sh")
            $0.event.exec.script = fabricated.file(path: "/tmp/script.sh")
            $0.event.exec.cwd = fabricated.file(path: "/tmp")
            $0.event.exec.last_fd = 5
            $0.event.exec.dyld_exec_path = fabricated.string("/link/to/sh")
            $0.event.exec.image_cputype = CPU_TYPE_ARM64
            $0.event.exec.image_cpusubtype = 2
        }
        let event = try #require(ExecEvent(fabricated.message))
        #expect(event.target.executable.path == "/bin/sh")
        #expect(event.script?.path == "/tmp/script.sh")
        #expect(event.workingDirectory?.path == "/tmp")
        #expect(event.lastFileDescriptor == 5)
        #expect(event.requestedPath == "/link/to/sh")
        #expect(event.processorType == CPU_TYPE_ARM64)
        #expect(event.processorSubtype == 2)
    }

    @Test("a launch in an old message leaves out what it cannot know")
    func oldExec() throws {
        let fabricated = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_EXEC, version: 1)
        fabricated.configure { $0.event.exec.target = fabricated.process(identifier: 1, executablePath: "/bin/sh") }
        let event = try #require(ExecEvent(fabricated.message))
        #expect(event.script == nil)
        #expect(event.workingDirectory == nil)
        #expect(event.lastFileDescriptor == nil)
        #expect(event.requestedPath == nil)
        #expect(event.processorType == nil)
        #expect(event.processorSubtype == nil)
    }

    @Test("an exit tells a status from a signal", arguments: [
        (rawStatus: 0x0000, exitStatus: 0, signal: nil),
        (rawStatus: 0x0300, exitStatus: 3, signal: nil),
        (rawStatus: 0x0009, exitStatus: nil, signal: .kill),
        // The core dump flag is not part of the signal.
        (rawStatus: 0x0086, exitStatus: nil, signal: Signal(rawValue: SIGABRT)),
    ] as [(Int32, Int32?, Signal?)])
    func exit(rawStatus: Int32, exitStatus: Int32?, signal: Signal?) throws {
        let fabricated = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_EXIT)
        fabricated.configure { $0.event.exit.stat = rawStatus }
        let event = try #require(ExitEvent(fabricated.message))
        #expect(event.rawStatus == rawStatus)
        #expect(event.exitStatus == exitStatus)
        #expect(event.terminationSignal == signal)
    }

    @Test("a signal reports its target and who asked for it")
    func signal() throws {
        let fabricated = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_SIGNAL)
        fabricated.configure {
            $0.event.signal.sig = SIGTERM
            $0.event.signal.target = fabricated.process(identifier: 300, executablePath: "/bin/target")
            $0.event.signal.instigator = fabricated.process(identifier: 301, executablePath: "/bin/launchctl")
        }
        let event = try #require(SignalEvent(fabricated.message))
        #expect(event.signal == .terminate)
        #expect(event.target.processIdentifier == 300)
        #expect(event.instigator?.processIdentifier == 301)
    }

    @Test("a signal sent directly has no instigator, nor has an old message")
    func signalWithoutInstigator() throws {
        for version in [UInt32(8), 9] {
            let fabricated = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_SIGNAL, version: version)
            fabricated.configure {
                $0.event.signal.target = fabricated.process(identifier: 300, executablePath: "/bin/target")
                $0.event.signal.instigator = version < 9 ? UnsafeMutablePointer(bitPattern: 0xDEAD_BEEF) : nil
            }
            #expect(try #require(SignalEvent(fabricated.message)).instigator == nil)
        }
    }

    @Test("each kind of task port has its own event")
    func taskPorts() throws {
        func message(_ type: es_event_type_t) -> Message {
            let fabricated = FabricatedMessage(type)
            // The four structures have the same layout.
            fabricated.configure {
                $0.event.get_task.target = fabricated.process(identifier: 300, executablePath: "/bin/target")
                $0.event.get_task.type = ES_GET_TASK_TYPE_IDENTITY_TOKEN
            }
            return fabricated.message
        }
        let control = try #require(GetTaskEvent(message(ES_EVENT_TYPE_NOTIFY_GET_TASK)))
        #expect(control.target.processIdentifier == 300)
        #expect(control.method == .identityToken)
        let read = try #require(GetTaskReadEvent(message(ES_EVENT_TYPE_NOTIFY_GET_TASK_READ)))
        #expect(read.target.processIdentifier == 300)
        #expect(read.method == .identityToken)
        let inspect = try #require(GetTaskInspectEvent(message(ES_EVENT_TYPE_NOTIFY_GET_TASK_INSPECT)))
        #expect(inspect.target.processIdentifier == 300)
        #expect(inspect.method == .identityToken)
        let name = try #require(GetTaskNameEvent(message(ES_EVENT_TYPE_NOTIFY_GET_TASK_NAME)))
        #expect(name.target.processIdentifier == 300)
        #expect(name.method == .identityToken)
    }

    @Test("asking about processes can be about no process in particular")
    func processCheck() throws {
        let fabricated = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_PROC_CHECK)
        fabricated.configure {
            $0.event.proc_check.type = ES_PROC_CHECK_TYPE_PIDINFO
            $0.event.proc_check.flavor = 3
        }
        let event = try #require(ProcessCheckEvent(fabricated.message))
        #expect(event.target == nil)
        #expect(event.operation == .processInformation)
        #expect(event.flavor == 3)
    }

    @Test("suspending reports the process and what is done to it")
    func suspend() throws {
        let fabricated = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_PROC_SUSPEND_RESUME)
        fabricated.configure {
            $0.event.proc_suspend_resume.target = fabricated.process(identifier: 300, executablePath: "/bin/target")
            $0.event.proc_suspend_resume.type = ES_PROC_SUSPEND_RESUME_TYPE_SHUTDOWN_SOCKETS
        }
        let event = try #require(ProcessSuspendResumeEvent(fabricated.message))
        #expect(event.target?.processIdentifier == 300)
        #expect(event.operation == .shutDownSockets)
    }

    @Test("a remote thread has a state only when it starts running")
    func remoteThread() throws {
        let running = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE)
        let state = running.allocate(es_thread_state_t.self)
        state.pointee.flavor = 6
        state.pointee.state = running.token([1, 2, 3, 4])
        running.configure {
            $0.event.remote_thread_create.target = running.process(identifier: 300, executablePath: "/bin/target")
            $0.event.remote_thread_create.thread_state = state
        }
        let event = try #require(RemoteThreadCreateEvent(running.message))
        #expect(event.target.processIdentifier == 300)
        #expect(event.threadState?.flavor == 6)
        #expect(event.threadState?.bytes == [1, 2, 3, 4])

        let created = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE)
        #expect(try #require(RemoteThreadCreateEvent(created.message)).threadState == nil)
    }

    @Test("tracing reports its target")
    func trace() throws {
        let fabricated = FabricatedMessage(ES_EVENT_TYPE_NOTIFY_TRACE)
        fabricated.configure {
            $0.event.trace.target = fabricated.process(identifier: 300, executablePath: "/bin/target")
        }
        #expect(try #require(TraceEvent(fabricated.message)).target.processIdentifier == 300)
    }

    @Test("changing credentials reports the arguments of the call")
    func credentials() throws {
        func message(_ type: es_event_type_t, _ configure: (inout es_events_t) -> Void) -> Message {
            FabricatedMessage(type).configure { configure(&$0.event) }.message
        }
        let setuid = SetuidEvent(message(ES_EVENT_TYPE_NOTIFY_SETUID) { $0.setuid.uid = 1 })
        #expect(setuid?.userIdentifier.rawValue == 1)
        let setgid = SetgidEvent(message(ES_EVENT_TYPE_NOTIFY_SETGID) { $0.setgid.gid = 2 })
        #expect(setgid?.groupIdentifier.rawValue == 2)
        let seteuid = SeteuidEvent(message(ES_EVENT_TYPE_NOTIFY_SETEUID) { $0.seteuid.euid = 3 })
        #expect(seteuid?.effectiveUserIdentifier.rawValue == 3)
        let setegid = SetegidEvent(message(ES_EVENT_TYPE_NOTIFY_SETEGID) { $0.setegid.egid = 4 })
        #expect(setegid?.effectiveGroupIdentifier.rawValue == 4)
        let setreuid = SetreuidEvent(message(ES_EVENT_TYPE_NOTIFY_SETREUID) {
            $0.setreuid.ruid = 5
            $0.setreuid.euid = 6
        })
        #expect(setreuid?.realUserIdentifier.rawValue == 5)
        #expect(setreuid?.effectiveUserIdentifier.rawValue == 6)
        let setregid = SetregidEvent(message(ES_EVENT_TYPE_NOTIFY_SETREGID) {
            $0.setregid.rgid = 7
            $0.setregid.egid = 8
        })
        #expect(setregid?.realGroupIdentifier.rawValue == 7)
        #expect(setregid?.effectiveGroupIdentifier.rawValue == 8)
    }
}
