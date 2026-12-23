import Darwin

/// Runs a closure on a new thread, for calls that block.
final class ThreadBody: Sendable {
    private let body: @Sendable () -> Void

    init(_ body: @escaping @Sendable () -> Void) {
        self.body = body
    }

    func start() {
        var thread: pthread_t?
        let result = pthread_create(&thread, nil, { argument in
            Unmanaged<ThreadBody>.fromOpaque(argument).takeRetainedValue().body()
            return nil
        }, Unmanaged.passRetained(self).toOpaque())
        precondition(result == 0, "pthread_create failed: \(result)")
        if let thread {
            pthread_detach(thread)
        }
    }
}
