import EndpointSecurity
import EndpointSecurityCore
import Testing

@Suite
struct EndpointSecurityErrorTests {
    @Test("each way of failing to create a client has its own code", arguments: [
        (ES_NEW_CLIENT_RESULT_ERR_INVALID_ARGUMENT, EndpointSecurityError.Code.invalidArgument),
        (ES_NEW_CLIENT_RESULT_ERR_INTERNAL, .operationFailed),
        (ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED, .notEntitled),
        (ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED, .notPermitted),
        (ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED, .notPrivileged),
        (ES_NEW_CLIENT_RESULT_ERR_TOO_MANY_CLIENTS, .tooManyClients),
    ])
    func newClientResults(result: es_new_client_result_t, code: EndpointSecurityError.Code) throws {
        let error = try #require(EndpointSecurityError(result, functionName: "es_new_client"))
        #expect(error.code == code)
    }

    @Test("each way of failing to answer has its own code", arguments: [
        (ES_RESPOND_RESULT_ERR_INVALID_ARGUMENT, EndpointSecurityError.Code.invalidArgument),
        (ES_RESPOND_RESULT_ERR_INTERNAL, .operationFailed),
        (ES_RESPOND_RESULT_NOT_FOUND, .messageNotFound),
        (ES_RESPOND_RESULT_ERR_DUPLICATE_RESPONSE, .duplicateResponse),
        (ES_RESPOND_RESULT_ERR_EVENT_TYPE, .wrongResponseKind),
    ])
    func respondResults(result: es_respond_result_t, code: EndpointSecurityError.Code) throws {
        let error = try #require(EndpointSecurityError(result, functionName: "es_respond_auth_result"))
        #expect(error.code == code)
    }

    @Test("clearing the cache too often is told apart from other failures")
    func clearCacheResults() {
        #expect(EndpointSecurityError(ES_CLEAR_CACHE_RESULT_ERR_THROTTLE, functionName: "es_clear_cache")?.code == .throttled)
        #expect(EndpointSecurityError(ES_CLEAR_CACHE_RESULT_ERR_INTERNAL, functionName: "es_clear_cache")?.code == .operationFailed)
    }

    @Test("success is not an error")
    func success() {
        #expect(EndpointSecurityError(ES_NEW_CLIENT_RESULT_SUCCESS, functionName: "") == nil)
        #expect(EndpointSecurityError(ES_RETURN_SUCCESS, functionName: "") == nil)
        #expect(EndpointSecurityError(ES_RESPOND_RESULT_SUCCESS, functionName: "") == nil)
        #expect(EndpointSecurityError(ES_CLEAR_CACHE_RESULT_SUCCESS, functionName: "") == nil)
    }

    @Test("the description names the function and the reason")
    func description() {
        let error = EndpointSecurityError(ES_RETURN_ERROR, functionName: "es_subscribe")
        #expect(error?.description == "es_subscribe failed: operationFailed")
    }
}
