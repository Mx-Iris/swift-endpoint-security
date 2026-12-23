import Darwin

/// Runs the checks that suit the process and prints one line for each.
///
///     endpoint-security-checks <root|ordinaryUser|unentitled> [<part of a name>]
///
/// Authorization stops other processes until this program answers, so the
/// program refuses to run outside a virtual machine.
@main
struct EndpointSecurityChecks {
    static let checks = connectionChecks + notificationChecks

    static func main() async {
        setvbuf(stdout, nil, _IOLBF, 0)
        guard isInVirtualMachine else {
            print("refusing to run outside a virtual machine")
            exit(2)
        }
        let arguments = CommandLine.arguments.dropFirst()
        guard let requirement = arguments.first.flatMap(Check.Requirement.init(rawValue:)) else {
            print("usage: endpoint-security-checks <root|ordinaryUser|unentitled> [<part of a name>]")
            exit(2)
        }
        let filter = arguments.dropFirst().first
        var passedCount = 0
        var failedCount = 0
        for check in checks where check.requirement == requirement && (filter.map(check.name.contains) ?? true) {
            let start = ContinuousClock.now
            do {
                try await check.body()
                passedCount += 1
                print("PASS  \(check.name) (\(milliseconds(since: start)) ms)")
            } catch {
                failedCount += 1
                print("FAIL  \(check.name): \(error)")
            }
        }
        print("\(requirement.rawValue): \(passedCount) passed, \(failedCount) failed")
        exit(failedCount == 0 && passedCount > 0 ? 0 : 1)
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
