package import EndpointSecurity

extension String {
    /// Copies the text of `token`, repairing invalid UTF-8.
    package init(_ token: es_string_token_t) {
        guard unsafe token.length > 0, let data = unsafe token.data else {
            self = ""
            return
        }
        self = unsafe String(
            decoding: UnsafeRawBufferPointer(start: data, count: token.length), as: UTF8.self
        )
    }
}

extension [UInt8] {
    /// Copies the bytes of `token`.
    package init(_ token: es_token_t) {
        guard unsafe token.size > 0, let data = unsafe token.data else {
            self = []
            return
        }
        self = unsafe Array(UnsafeBufferPointer(start: data, count: token.size))
    }
}
