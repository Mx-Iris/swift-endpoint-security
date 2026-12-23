public import Darwin
internal import EndpointSecurity
public import System

/// A file that an event involves.
///
/// The corresponding C type is `es_file_t`.
public struct SecurityFile: Sendable {
    private let file: MessagePart<es_file_t>

    init(_ file: MessagePart<es_file_t>) {
        self.file = file
    }

    /// The absolute path.
    ///
    /// For a file with several hard links this is one of its paths, and not
    /// necessarily the one that was used. Check ``isPathTruncated`` before
    /// trusting the end of a very long path.
    ///
    /// The corresponding C field is `path`.
    public var path: FilePath {
        FilePath(file.string { $0.pointee.path })
    }

    /// Whether ``path`` was too long and lost its end.
    ///
    /// The corresponding C field is `path_truncated`.
    public var isPathTruncated: Bool {
        file.read { $0.pointee.path_truncated }
    }

    /// The file's status, as `stat(2)` reports it.
    ///
    /// The corresponding C field is `stat`.
    public var status: stat {
        file.read { $0.pointee.stat }
    }
}

extension SecurityFile: CustomStringConvertible {
    public var description: String {
        path.description
    }
}
