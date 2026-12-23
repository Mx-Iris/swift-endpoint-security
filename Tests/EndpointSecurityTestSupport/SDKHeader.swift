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
        let header = try String(contentsOf: directory().appending(path: "ESTypes.h"), encoding: .utf8)
        let names = header.matches(of: /(?m)^\s*ES_EVENT_TYPE_([A-Z_0-9]+),?\s*$/).map { String($0.1) }
        let values = zip(names, 0 as UInt32 ..< .max).filter { name, _ in
            name.hasPrefix("AUTH_") || name.hasPrefix("NOTIFY_")
        }
        return Dictionary(uniqueKeysWithValues: values)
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
