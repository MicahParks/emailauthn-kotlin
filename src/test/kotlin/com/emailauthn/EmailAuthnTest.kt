package com.emailauthn

import com.connectrpc.getOrThrow
import com.emailauthn.v1.BeginTotpEnrollmentRequest
import com.emailauthn.v1.FlowIntent
import com.emailauthn.v1.GetProjectConfigRequest
import com.emailauthn.v1.GetUserRequest
import com.emailauthn.v1.ListGroupsRequest
import com.emailauthn.v1.ListPasskeysRequest
import com.emailauthn.v1.ListSocialIdentitiesRequest
import com.emailauthn.v1.ListUserEmailsRequest
import com.emailauthn.v1.RefreshSessionRequest
import com.emailauthn.v1.SetUserPasswordRequest
import com.emailauthn.v1.createFlowRequest
import com.emailauthn.v1.createFlowResponse
import com.emailauthn.v1.flow
import kotlinx.coroutines.runBlocking
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import okio.Buffer
import kotlin.test.Test
import kotlin.test.assertEquals

class EmailAuthnTest {
    private fun proto(body: ByteArray = ByteArray(0)): MockResponse = MockResponse.Builder()
        .addHeader("Content-Type", "application/proto")
        .body(Buffer().write(body))
        .build()

    @Test
    fun sendsTheKeyToTheBaseUrl() = runBlocking {
        MockWebServer().use { server ->
            server.enqueue(
                proto(
                    createFlowResponse {
                        flow = flow { name = "projects/p/flows/f" }
                        flowToken = "ea_ft_placeholder"
                    }.toByteArray(),
                ),
            )
            server.start()

            val emailAuthn = EmailAuthn("ea_sk_placeholder", server.url("/api").toString())
            val response = emailAuthn.flows.createFlow(
                createFlowRequest {
                    intent = FlowIntent.FLOW_INTENT_SIGN_IN
                    email = "ada@example.com"
                },
            )

            assertEquals("ea_ft_placeholder", response.getOrThrow().flowToken)
            val request = server.takeRequest()
            assertEquals("Bearer ea_sk_placeholder", request.headers["Authorization"])
            assertEquals("/api/emailauthn.v1.FlowService/CreateFlow", request.url.encodedPath)
            assertEquals("application/proto", request.headers["Content-Type"])
        }
    }

    @Test
    fun exposesEveryService() = runBlocking {
        MockWebServer().use { server ->
            server.start()
            val emailAuthn = EmailAuthn("ea_sk_placeholder", server.url("/api").toString())
            val calls = listOf<suspend () -> Any>(
                { emailAuthn.flows.createFlow(createFlowRequest { }).getOrThrow() },
                { emailAuthn.users.getUser(GetUserRequest.getDefaultInstance()).getOrThrow() },
                { emailAuthn.userEmails.listUserEmails(ListUserEmailsRequest.getDefaultInstance()).getOrThrow() },
                { emailAuthn.sessions.refreshSession(RefreshSessionRequest.getDefaultInstance()).getOrThrow() },
                { emailAuthn.passwords.setUserPassword(SetUserPasswordRequest.getDefaultInstance()).getOrThrow() },
                { emailAuthn.totp.beginTotpEnrollment(BeginTotpEnrollmentRequest.getDefaultInstance()).getOrThrow() },
                { emailAuthn.passkeys.listPasskeys(ListPasskeysRequest.getDefaultInstance()).getOrThrow() },
                { emailAuthn.socialIdentities.listSocialIdentities(ListSocialIdentitiesRequest.getDefaultInstance()).getOrThrow() },
                { emailAuthn.groups.listGroups(ListGroupsRequest.getDefaultInstance()).getOrThrow() },
                { emailAuthn.projectConfig.getProjectConfig(GetProjectConfigRequest.getDefaultInstance()).getOrThrow() },
            )
            for (call in calls) {
                server.enqueue(proto())
                val _ = call()
            }

            val paths = List(calls.size) { server.takeRequest().url.encodedPath }
            assertEquals(
                listOf(
                    "FlowService/CreateFlow",
                    "UserService/GetUser",
                    "UserEmailService/ListUserEmails",
                    "SessionService/RefreshSession",
                    "PasswordService/SetUserPassword",
                    "TotpService/BeginTotpEnrollment",
                    "PasskeyService/ListPasskeys",
                    "SocialIdentityService/ListSocialIdentities",
                    "GroupService/ListGroups",
                    "ProjectConfigService/GetProjectConfig",
                ).map { "/api/emailauthn.v1.$it" },
                paths,
            )
        }
    }
}
