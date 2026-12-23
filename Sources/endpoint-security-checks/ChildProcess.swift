import Darwin
import EndpointSecurityCore

/// A child process that a check starts to cause events.
struct ChildProcess {
    var identifier: pid_t

    init(_ path: String, _ arguments: String..., environment: [String] = []) throws(CheckFailure) {
        try self.init(path, arguments: arguments, environment: environment)
    }

    init(_ path: String, arguments: [String], environment: [String] = []) throws(CheckFailure) {
        var argumentPointers = ([path] + arguments).map { strdup($0) } + [nil]
        var environmentPointers = environment.map { strdup($0) } + [nil]
        defer {
            for pointer in argumentPointers + environmentPointers {
                free(pointer)
            }
        }
        // The threads that run tasks block all signals, and a child inherits
        // that unless told otherwise.
        var attributes: posix_spawnattr_t?
        posix_spawnattr_init(&attributes)
        defer {
            posix_spawnattr_destroy(&attributes)
        }
        var noSignals = sigset_t()
        sigemptyset(&noSignals)
        posix_spawnattr_setsigmask(&attributes, &noSignals)
        posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_SETSIGMASK))

        var identifier: pid_t = 0
        let result = posix_spawn(&identifier, path, nil, &attributes, &argumentPointers, &environmentPointers)
        guard result == 0 else {
            throw CheckFailure("posix_spawn of \(path) failed: \(String(cString: strerror(result)))")
        }
        self.identifier = identifier
        Self.running.withValue { [identifier] in _ = $0.insert(identifier) }
    }

    private static let running = LockedValue<Set<pid_t>>([])

    /// Ends the children that failed checks left behind. They would keep the
    /// output of this program open, and whoever reads it would wait for them.
    static func killRemaining() {
        for identifier in running.withValue({ $0 }) {
            kill(identifier, SIGKILL)
        }
    }

    enum Outcome: Equatable {
        case exited(status: Int32)
        case killed(signal: Int32)
    }

    @discardableResult
    func wait() -> Outcome {
        var status: Int32 = 0
        while waitpid(identifier, &status, 0) == -1, errno == EINTR {}
        Self.running.withValue { [identifier] in _ = $0.remove(identifier) }
        let signal = status & 0x7F
        return signal == 0 ? .exited(status: (status >> 8) & 0xFF) : .killed(signal: signal)
    }
}
