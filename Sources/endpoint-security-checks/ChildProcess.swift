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
        var identifier: pid_t = 0
        let result = posix_spawn(&identifier, path, nil, nil, &argumentPointers, &environmentPointers)
        guard result == 0 else {
            throw CheckFailure("posix_spawn of \(path) failed: \(String(cString: strerror(result)))")
        }
        self.identifier = identifier
    }

    enum Outcome: Equatable {
        case exited(status: Int32)
        case killed(signal: Int32)
    }

    @discardableResult
    func wait() -> Outcome {
        var status: Int32 = 0
        while waitpid(identifier, &status, 0) == -1, errno == EINTR {}
        let signal = status & 0x7F
        return signal == 0 ? .exited(status: (status >> 8) & 0xFF) : .killed(signal: signal)
    }
}
