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

    /// Copies the text of `token`, or `nil` when it has no data, which some fields
    /// use to tell a missing text from an empty one.
    package init?(ifPresent token: es_string_token_t) {
        guard unsafe token.data != nil else {
            return nil
        }
        unsafe self.init(token)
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
