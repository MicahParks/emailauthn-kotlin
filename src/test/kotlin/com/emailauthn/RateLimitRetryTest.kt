package com.emailauthn

import com.connectrpc.Code
import com.connectrpc.ResponseMessage
import com.emailauthn.v1.FlowIntent
import com.emailauthn.v1.createFlowRequest
import com.emailauthn.v1.createFlowResponse
import com.google.protobuf.Message
import com.google.rpc.ErrorInfo
import com.google.rpc.RetryInfo
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import okio.Buffer
import java.time.Duration
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

class RateLimitRetryTest {
    private data class Case(
        val failures: Int,
        val reason: String = "RATE_LIMITED",
        val delay: Duration? = Duration.ofMillis(10),
        val maxRetries: Int = EmailAuthn.DEFAULT_MAX_RETRIES,
        val maxRetryDelay: Duration = EmailAuthn.DEFAULT_MAX_RETRY_DELAY,
        val calls: Int,
        val succeeds: Boolean,
    )

    private val cases = mapOf(
        "retried after the delay" to Case(failures = 2, calls = 3, succeeds = true),
        "gives up after two retries" to Case(failures = 3, calls = 3, succeeds = false),
        "a delay above the cap" to Case(failures = 1, delay = Duration.ofHours(1), calls = 1, succeeds = false),
        "no RetryInfo" to Case(failures = 1, delay = null, calls = 1, succeeds = false),
        "another reason" to Case(failures = 1, reason = "PLAN_LIMIT_REACHED", calls = 1, succeeds = false),
        "turned off" to Case(failures = 1, maxRetries = 0, calls = 1, succeeds = false),
        "one retry" to Case(failures = 2, maxRetries = 1, calls = 2, succeeds = false),
        "a lowered cap" to Case(failures = 1, maxRetryDelay = Duration.ofMillis(5), calls = 1, succeeds = false),
        "a delay equal to the cap" to Case(failures = 1, maxRetryDelay = Duration.ofMillis(10), calls = 2, succeeds = true),
    )

    private val signIn = createFlowRequest {
        intent = FlowIntent.FLOW_INTENT_SIGN_IN
        email = "ada@example.com"
    }

    private fun detail(type: String, message: Message): String {
        val value = Base64.getEncoder().withoutPadding().encodeToString(message.toByteArray())
        return """{"type":"$type","value":"$value"}"""
    }

    private fun limited(case: Case): MockResponse {
        val info = ErrorInfo.newBuilder().setReason(case.reason).setDomain("emailauthn.com").build()
        val details = mutableListOf(detail("google.rpc.ErrorInfo", info))
        if (case.delay != null) {
            val delay = com.google.protobuf.Duration.newBuilder().setSeconds(case.delay.seconds).setNanos(case.delay.nano).build()
            details += detail("google.rpc.RetryInfo", RetryInfo.newBuilder().setRetryDelay(delay).build())
        }
        return MockResponse.Builder()
            .code(429)
            .addHeader("Content-Type", "application/json")
            .body("""{"code":"resource_exhausted","message":"slow down","details":[${details.joinToString(",")}]}""")
            .build()
    }

    private fun ok(): MockResponse = MockResponse.Builder()
        .addHeader("Content-Type", "application/proto")
        .body(Buffer().write(createFlowResponse { flowToken = "ea_ft_placeholder" }.toByteArray()))
        .build()

    @Test
    fun retriesOnlyWhatTheServerAsks() = runBlocking {
        for ((name, case) in cases) {
            MockWebServer().use { server ->
                repeat(case.failures) { server.enqueue(limited(case)) }
                server.enqueue(ok())
                server.start()
                val emailAuthn = EmailAuthn(
                    "ea_sk_placeholder",
                    server.url("/api").toString(),
                    maxRetries = case.maxRetries,
                    maxRetryDelay = case.maxRetryDelay,
                )

                val response = emailAuthn.flows.createFlow(signIn)

                assertEquals(case.calls, server.requestCount, name)
                if (case.succeeds) {
                    assertIs<ResponseMessage.Success<*>>(response, name)
                } else {
                    val failure = assertIs<ResponseMessage.Failure<*>>(response, name)
                    assertEquals(Code.RESOURCE_EXHAUSTED, failure.cause.code, name)
                }
            }
        }
    }

    @Test
    fun stopsWaitingWhenCanceled() = runBlocking {
        MockWebServer().use { server ->
            server.enqueue(limited(Case(failures = 1, delay = Duration.ofMillis(1500), calls = 1, succeeds = false)))
            server.enqueue(ok())
            server.start()
            val emailAuthn = EmailAuthn("ea_sk_placeholder", server.url("/api").toString())
            val started = System.nanoTime()

            val result = runCatching {
                withTimeout(200) { emailAuthn.flows.createFlow(signIn) }
            }

            assertTrue(result.isFailure)
            assertEquals(1, server.requestCount)
            assertTrue(Duration.ofNanos(System.nanoTime() - started) < Duration.ofSeconds(1))
        }
    }
}
