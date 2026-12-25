internal import Darwin
internal import Foundation

/// The Endpoint Security headers of the selected Xcode, the independent source
/// of truth for which events exist.
package enum SDKHeader {
    /// The names of all event types, without `ES_EVENT_TYPE_` and without the
    /// reserved ones.
    package static func eventTypeNames() throws -> Set<String> {
        try Set(eventTypeValues().keys)
    }

    /// The value of each event type by its name, without `ES_EVENT_TYPE_` and
    /// without the reserved ones.
    ///
    /// The values follow from the order in the header, which gives none
    /// explicitly, so they do not depend on the imported constants.
    package static func eventTypeValues() throws -> [String: UInt32] {
        try Dictionary(uniqueKeysWithValues: eventTypes().map { ($0.name, $0.value) })
    }

    /// The same for the event types that the running system has, which can be
    /// older than the headers.
    package static func eventTypeValuesOfThisSystem() throws -> [String: UInt32] {
        let version = ProcessInfo.processInfo.operatingSystemVersion
        let system = [version.majorVersion, version.minorVersion, version.patchVersion]
        let eventTypes = try eventTypes().filter { !system.lexicographicallyPrecedes($0.introduction) }
        return Dictionary(uniqueKeysWithValues: eventTypes.map { ($0.name, $0.value) })
    }

    /// The event types in the order of the header, each with the version of
    /// macOS that a comment above its group gives.
    private static func eventTypes() throws -> [(name: String, value: UInt32, introduction: [Int])] {
        let header = try String(contentsOf: directory().appending(path: "ESTypes.h"), encoding: .utf8)
        var eventTypes: [(name: String, value: UInt32, introduction: [Int])] = []
        var introduction: [Int] = []
        var nextValue: UInt32 = 0
        for line in header.split(separator: "\n") {
            if let comment = line.firstMatch(of: /events are available beginning in macOS ([0-9.]+)/) {
                introduction = comment.1.split(separator: ".").compactMap { Int($0) }
            } else if let declaration = line.wholeMatch(of: /\s*ES_EVENT_TYPE_([A-Z_0-9]+),?\s*/) {
                let name = String(declaration.1)
                if name.hasPrefix("AUTH_") || name.hasPrefix("NOTIFY_") {
                    eventTypes.append((name, nextValue, introduction))
                }
                nextValue += 1
            }
        }
        return eventTypes
    }

    private static func directory() throws -> URL {
        let developerDirectory = if let override = ProcessInfo.processInfo.environment["DEVELOPER_DIR"] {
            URL(filePath: override)
        } else {
            // `xcode-select` records its choice in this link.
            URL(filePath: "/var/db/xcode_select_link").resolvingSymlinksInPath()
        }
        return developerDirectory.appending(
            path: "Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk/usr/include/EndpointSecurity"
        )
    }
}
