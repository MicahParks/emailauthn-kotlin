package com.emailauthn

import com.connectrpc.Interceptor
import com.connectrpc.ProtocolClientConfig
import com.connectrpc.ProtocolClientInterface
import com.connectrpc.StreamFunction
import com.connectrpc.UnaryFunction
import com.connectrpc.extensions.GoogleJavaProtobufStrategy
import com.connectrpc.http.clone
import com.connectrpc.impl.ProtocolClient
import com.connectrpc.okhttp.ConnectOkHttpClient
import com.connectrpc.protocols.NetworkProtocol
import com.emailauthn.v1.FlowServiceClient
import com.emailauthn.v1.GroupServiceClient
import com.emailauthn.v1.PasskeyServiceClient
import com.emailauthn.v1.PasswordServiceClient
import com.emailauthn.v1.ProjectConfigServiceClient
import com.emailauthn.v1.SessionServiceClient
import com.emailauthn.v1.SocialIdentityServiceClient
import com.emailauthn.v1.TotpServiceClient
import com.emailauthn.v1.UserEmailServiceClient
import com.emailauthn.v1.UserServiceClient
import okhttp3.OkHttpClient
import java.time.Duration

class EmailAuthn @JvmOverloads constructor(
    apiKey: String,
    baseUrl: String,
    httpClient: OkHttpClient = OkHttpClient(),
    maxRetries: Int = DEFAULT_MAX_RETRIES,
    maxRetryDelay: Duration = DEFAULT_MAX_RETRY_DELAY,
) {
    private val client: ProtocolClientInterface = ProtocolClient(
        httpClient = ConnectOkHttpClient(ConnectOkHttpClient.configureClient(httpClient.newBuilder()).build()),
        config = ProtocolClientConfig(
            host = baseUrl,
            serializationStrategy = GoogleJavaProtobufStrategy(),
            networkProtocol = NetworkProtocol.CONNECT,
            interceptors = listOf { BearerInterceptor(apiKey) },
        ),
    ).let { if (maxRetries > 0) RateLimitRetry(it, maxRetries, maxRetryDelay) else it }

    val flows: FlowServiceClient = FlowServiceClient(client)
    val users: UserServiceClient = UserServiceClient(client)
    val userEmails: UserEmailServiceClient = UserEmailServiceClient(client)
    val sessions: SessionServiceClient = SessionServiceClient(client)
    val passwords: PasswordServiceClient = PasswordServiceClient(client)
    val totp: TotpServiceClient = TotpServiceClient(client)
    val passkeys: PasskeyServiceClient = PasskeyServiceClient(client)
    val socialIdentities: SocialIdentityServiceClient = SocialIdentityServiceClient(client)
    val groups: GroupServiceClient = GroupServiceClient(client)
    val projectConfig: ProjectConfigServiceClient = ProjectConfigServiceClient(client)

    companion object {
        const val DEFAULT_MAX_RETRIES: Int = 2

        @JvmField
        val DEFAULT_MAX_RETRY_DELAY: Duration = Duration.ofSeconds(2)
    }
}

private class BearerInterceptor(apiKey: String) : Interceptor {
    private val authorization = mapOf("Authorization" to listOf("Bearer $apiKey"))

    override fun unaryFunction(): UnaryFunction = UnaryFunction(
        requestFunction = { request -> request.clone(headers = request.headers + authorization) },
    )

    override fun streamFunction(): StreamFunction = StreamFunction(
        requestFunction = { request -> request.clone(headers = request.headers + authorization) },
    )
}
