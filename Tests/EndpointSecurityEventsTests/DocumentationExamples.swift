import EndpointSecurityEvents
import System

// The examples of the README and the guide. They only have to compile.

private func watching() async throws {
    let client = try EndpointSecurityClient()

    for await message in try client.notifications(of: .exec) {
        print(message.event.target.executable.path, message.event.arguments)
    }
}

private func watchingSeveralKinds(_ client: EndpointSecurityClient) async throws {
    for await message in try client.notifications(of: [.exec, .signal, .exit]) {
        switch message.event {
        case .exec(let event):
            print("started", event.target)
        case .signal(let event):
            print(message.process, "sent", event.signal, "to", event.target)
        case .exit(let event):
            print("ended", message.process, event.exitStatus ?? -1)
        default:
            break
        }
    }
}

private func deciding(_ client: EndpointSecurityClient) throws {
    try client.authorize(.exec, fallback: .allow) { request in
        request.event.target.executable.path == "/usr/bin/pkill" ? .deny : .allow
    }
}

private func decidingAboutFiles(_ client: EndpointSecurityClient) throws {
    try client.authorize(.open, fallback: .allow) { request in
        guard request.event.file.path.starts(with: "/Library/Precious") else {
            return .allow(cachesResult: true)
        }
        return request.event.flags.contains(.write) ? .deny : .allow
    }
}

private func muting(_ client: EndpointSecurityClient) throws {
    try client.withConnection { connection in
        try connection.mute("/usr/libexec", matching: .programPrefix, for: [.notifyOpen])
    }
}
