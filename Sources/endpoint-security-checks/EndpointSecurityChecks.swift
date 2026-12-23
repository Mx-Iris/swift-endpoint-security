import Darwin

/// Runs the checks that suit the process and prints one line for each.
///
///     endpoint-security-checks <root|ordinaryUser|unentitled|descendants> [<part of a name>]
///
/// Authorization stops other processes until this program answers, so the
/// program refuses to run outside a virtual machine. The exception are the
/// checks of `descendants`, whose clients only see this program's children.
@main
struct EndpointSecurityChecks {
    static let checks = connectionChecks + notificationChecks + authorizationChecks
        + eventScenarioChecks + descendantChecks

    static func main() async {
        setvbuf(stdout, nil, _IOLBF, 0)
        let arguments = CommandLine.arguments.dropFirst()
        guard let requirement = arguments.first.flatMap(Check.Requirement.init(rawValue:)) else {
            print("usage: endpoint-security-checks <root|ordinaryUser|unentitled|descendants> [<part of a name>]")
            exit(2)
        }
        guard requirement == .descendants || isInVirtualMachine else {
            print("refusing to run outside a virtual machine")
            exit(2)
        }
        let filter = arguments.dropFirst().first
        let selected = checks.filter { $0.requirement == requirement && (filter.map($0.name.contains) ?? true) }
        var results: [Bool] = []
        for check in selected where !check.isSlow {
            results.append(await run(check))
        }
        results += await withTaskGroup(of: Bool.self) { group in
            for check in selected where check.isSlow {
                group.addTask { await run(check) }
            }
            var results: [Bool] = []
            for await hasPassed in group {
                results.append(hasPassed)
            }
            return results
        }
        let passedCount = results.count { $0 }
        let failedCount = results.count - passedCount
        ChildProcess.killRemaining()
        if requirement == .root, filter?.isEmpty ?? true {
            print("not caused by any check: \(namesOfUnseenKinds().joined(separator: ", "))")
        }
        print("\(requirement.rawValue): \(passedCount) passed, \(failedCount) failed")
        exit(failedCount == 0 && passedCount > 0 ? 0 : 1)
    }

    /// The system may allow 30 seconds for an answer, so a slow check can take
    /// that long.
    private static let timeLimit = Duration.seconds(45)

    private static func run(_ check: Check) async -> Bool {
        let start = ContinuousClock.now
        // A check may hang in a call that cannot be cancelled. Unlike a task
        // group, a stream does not wait for it.
        let (results, continuation) = AsyncStream.makeStream(of: Result<Void, any Error>.self)
        let body = Task {
            do {
                try await check.body()
                continuation.yield(.success(()))
            } catch {
                continuation.yield(.failure(error))
            }
        }
        let timeout = Task {
            try await Task.sleep(for: timeLimit)
            continuation.yield(.failure(CheckFailure("still running after \(timeLimit)")))
        }
        defer {
            body.cancel()
            timeout.cancel()
        }
        for await result in results {
            switch result {
            case .success:
                print("PASS  \(check.name) (\(milliseconds(since: start)) ms)")
                return true
            case .failure(let error):
                print("FAIL  \(check.name): \(error)")
                return false
            }
        }
        return false
    }

    private static func milliseconds(since start: ContinuousClock.Instant) -> Int64 {
        let components = start.duration(to: .now).components
        return components.seconds * 1000 + components.attoseconds / 1_000_000_000_000_000
    }

    private static var isInVirtualMachine: Bool {
        var value: Int32 = 0
        var size = MemoryLayout<Int32>.size
        return sysctlbyname("kern.hv_vmm_present", &value, &size, nil, 0) == 0 && value == 1
    }
}
