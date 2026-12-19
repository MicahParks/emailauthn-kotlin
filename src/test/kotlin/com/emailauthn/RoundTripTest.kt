package com.emailauthn

import com.connectrpc.Code
import com.connectrpc.ResponseMessage
import com.connectrpc.getOrThrow
import com.emailauthn.readme.Authenticator
import com.emailauthn.v1.EmailDelivery
import com.emailauthn.v1.ErrorReason
import com.emailauthn.v1.FlowIntent
import com.emailauthn.v1.FlowState
import com.emailauthn.v1.FlowStep
import com.emailauthn.v1.advanceFlowRequest
import com.emailauthn.v1.authenticateSessionRequest
import com.emailauthn.v1.createFlowRequest
import com.emailauthn.v1.flowInput
import com.emailauthn.v1.getFlowRequest
import com.emailauthn.v1.listUsersRequest
import com.emailauthn.v1.refreshSessionRequest
import com.emailauthn.v1.revokeSessionRequest
import com.emailauthn.v1.sendEmailInput
import com.emailauthn.v1.verifyEmailLinkRequest
import kotlinx.coroutines.runBlocking
import okhttp3.HttpUrl.Companion.toHttpUrl
import org.junit.jupiter.api.Assumptions.assumeTrue
import java.util.UUID
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue
import kotlin.test.fail

class RoundTripTest {
    private val apiKey: String? = System.getenv("EMAILAUTHN_API_KEY")
    private val baseUrl: String? = System.getenv("EMAILAUTHN_BASE_URL")
    private val issuer: String? = System.getenv("EMAILAUTHN_ISSUER")
    private val publishableKey: String? = System.getenv("EMAILAUTHN_PUBLISHABLE_KEY")

    private fun <T> ResponseMessage<T>.reason(): ErrorReason = when (this) {
        is ResponseMessage.Success -> fail("expected a failure, got $message")

        is ResponseMessage.Failure -> {
            println("failure: code=${cause.code} reason=${reasonOf(cause)} message=${cause.message}")
            reasonOf(cause)
        }
    }

    private fun signIn(address: String) = createFlowRequest {
        intent = FlowIntent.FLOW_INTENT_SIGN_IN
        email = address
        sendEmail = sendEmailInput { delivery = EmailDelivery.EMAIL_DELIVERY_RETURNED }
    }

    @Test
    fun signsInByCodeAndByLink() = runBlocking {
        assumeTrue(apiKey != null && baseUrl != null, "EMAILAUTHN_API_KEY or EMAILAUTHN_BASE_URL is not set")
        val emailAuthn = EmailAuthn(apiKey!!, baseUrl!!)
        val address = "sdk-kotlin-${UUID.randomUUID()}@example.com"

        val created = emailAuthn.flows.createFlow(signIn(address)).getOrThrow()
        println("created ${created.flow.name} step=${created.flow.step} link=${created.link.substringBefore('?')}")

        val wrong = emailAuthn.flows.advanceFlow(
            advanceFlowRequest {
                name = created.flow.name
                flowToken = created.flowToken
                input = flowInput { emailCode = if (created.code == "000000") "111111" else "000000" }
            },
        )
        assertEquals(ErrorReason.ERROR_REASON_CODE_INCORRECT, wrong.reason())
        assertEquals(Code.INVALID_ARGUMENT, (wrong as ResponseMessage.Failure).cause.code)

        val advanced = emailAuthn.flows.advanceFlow(
            advanceFlowRequest {
                name = created.flow.name
                flowToken = created.flowToken
                input = flowInput { emailCode = created.code }
            },
        ).getOrThrow()
        assertEquals(FlowStep.FLOW_STEP_DONE, advanced.flow.step)
        val result = advanced.result
        assertEquals(address, result.user.email)
        assertTrue(result.userCreated)
        assertTrue(result.session.name.startsWith("${result.user.name}/sessions/"))
        println("signed in ${result.user.name} session=${result.session.name}")

        if (issuer != null) {
            val signedIn = Authenticator(issuer).authenticate(result.accessToken)
            assertEquals(result.user.name, signedIn.user)
            assertEquals(result.session.name, signedIn.session)
            val (_, user, session) = parseSessionName(result.session.name)
            assertEquals(user to session, signedIn.claims.subject to signedIn.claims.sessionId)
            assertEquals(address, signedIn.claims.email)
            assertTrue(signedIn.claims.emailVerified)
            println("access token verified locally: aud=${signedIn.claims.audience} exp=${signedIn.claims.expiresAt}")
        }

        val authenticated = emailAuthn.sessions.authenticateSession(
            authenticateSessionRequest { accessToken = result.accessToken },
        ).getOrThrow()
        assertEquals(result.session.name, authenticated.session.name)
        assertEquals(result.user.name, authenticated.user.name)

        val refreshed = emailAuthn.sessions.refreshSession(
            refreshSessionRequest { refreshToken = result.refreshToken },
        ).getOrThrow()
        assertEquals(result.session.name, refreshed.session.name)
        assertNotEquals(result.refreshToken, refreshed.refreshToken)
        println("refreshed ${refreshed.session.name}")

        var refreshToken = refreshed.refreshToken
        val second = emailAuthn.flows.createFlow(signIn(address)).getOrThrow()
        if (second.link.isEmpty()) {
            println("the project has no redirect URI, so no link to verify")
        } else {
            val byLink = emailAuthn.flows.verifyEmailLink(
                verifyEmailLinkRequest {
                    linkToken = second.link.toHttpUrl().queryParameter("token")!!
                    flow = second.flow.name
                },
            ).getOrThrow()
            assertEquals(result.user.name, byLink.result.user.name)
            assertFalse(byLink.result.userCreated)
            val done = emailAuthn.flows.getFlow(getFlowRequest { name = second.flow.name }).getOrThrow().flow
            assertEquals(FlowState.FLOW_STATE_COMPLETED, done.state)
            refreshToken = byLink.result.refreshToken
            println("signed in by link, session=${byLink.result.session.name}")
        }

        val revoked = emailAuthn.sessions.revokeSession(
            revokeSessionRequest { this.refreshToken = refreshToken },
        ).getOrThrow()
        assertTrue(revoked.session.hasRevokeTime())
        val afterRevoke = emailAuthn.sessions.refreshSession(
            refreshSessionRequest { this.refreshToken = refreshToken },
        )
        assertEquals(ErrorReason.ERROR_REASON_SESSION_REVOKED, afterRevoke.reason())
    }

    @Test
    fun publishableKeysAreRefusedOutsideTheirMethods() = runBlocking {
        assumeTrue(publishableKey != null && baseUrl != null, "EMAILAUTHN_PUBLISHABLE_KEY or EMAILAUTHN_BASE_URL is not set")
        val emailAuthn = EmailAuthn(publishableKey!!, baseUrl!!)

        val users = emailAuthn.users.listUsers(listUsersRequest { })
        assertEquals(ErrorReason.ERROR_REASON_SECRET_KEY_REQUIRED, users.reason())

        val returned = emailAuthn.flows.createFlow(signIn("sdk-kotlin-${UUID.randomUUID()}@example.com"))
        assertEquals(ErrorReason.ERROR_REASON_SECRET_KEY_REQUIRED, returned.reason())
    }
}
