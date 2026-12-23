internal import Darwin
internal import Foundation

/// The Endpoint Security headers of the selected Xcode, the independent source
/// of truth for which events exist.
package enum SDKHeader {
    /// The names of all event types, without `ES_EVENT_TYPE_` and without the
    /// reserved ones.
    package static func eventTypeNames() throws -> Set<String> {
        let header = try String(contentsOf: directory().appending(path: "ESTypes.h"), encoding: .utf8)
        let names = header.matches(of: /ES_EVENT_TYPE_((?:AUTH|NOTIFY)_[A-Z_]+)/).map { String($0.1) }
        return Set(names)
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
