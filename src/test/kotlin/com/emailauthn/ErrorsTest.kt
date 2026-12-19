package com.emailauthn

import com.connectrpc.ResponseMessage
import com.emailauthn.v1.ErrorReason
import com.emailauthn.v1.getFlowRequest
import com.google.rpc.ErrorInfo
import kotlinx.coroutines.runBlocking
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

class ErrorsTest {
    private val cases = mapOf(
        "a known reason" to (listOf("CODE_INCORRECT" to ERROR_DOMAIN) to ErrorReason.ERROR_REASON_CODE_INCORRECT),
        "after another domain's detail" to
            (listOf("OTHER" to "example.com", "FLOW_EXPIRED" to ERROR_DOMAIN) to ErrorReason.ERROR_REASON_FLOW_EXPIRED),
        "a reason from a newer server" to (listOf("FROM_THE_FUTURE" to ERROR_DOMAIN) to ErrorReason.ERROR_REASON_UNSPECIFIED),
        "another domain" to (listOf("CODE_INCORRECT" to "example.com") to ErrorReason.ERROR_REASON_UNSPECIFIED),
        "no details" to (emptyList<Pair<String, String>>() to ErrorReason.ERROR_REASON_UNSPECIFIED),
    )

    private fun detail(reason: String, domain: String): String {
        val info = ErrorInfo.newBuilder().setReason(reason).setDomain(domain).build()
        val value = Base64.getEncoder().withoutPadding().encodeToString(info.toByteArray())
        return """{"type":"google.rpc.ErrorInfo","value":"$value"}"""
    }

    @Test
    fun readsTheReasonOfAFailedCall() = runBlocking {
        MockWebServer().use { server ->
            server.start()
            val emailAuthn = EmailAuthn("ea_sk_placeholder", server.url("/api").toString())
            for ((name, case) in cases) {
                val (details, want) = case
                val body = details.joinToString(",") { (reason, domain) -> detail(reason, domain) }
                server.enqueue(
                    MockResponse.Builder()
                        .code(400)
                        .addHeader("Content-Type", "application/json")
                        .body("""{"code":"invalid_argument","message":"refused","details":[$body]}""")
                        .build(),
                )
                val failure = assertIs<ResponseMessage.Failure<*>>(emailAuthn.flows.getFlow(getFlowRequest { }), name)
                assertEquals(want, reasonOf(failure.cause), name)
            }
        }
    }

    @Test
    fun hasNoReasonForAnythingElse() {
        assertEquals(ErrorReason.ERROR_REASON_UNSPECIFIED, reasonOf(IllegalStateException("not a Connect error")))
        assertEquals(ErrorReason.ERROR_REASON_UNSPECIFIED, reasonOf(null))
    }
}
