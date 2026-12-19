package com.emailauthn

import com.connectrpc.Code
import com.connectrpc.ConnectException
import com.connectrpc.Headers
import com.connectrpc.MethodSpec
import com.connectrpc.ProtocolClientInterface
import com.connectrpc.ResponseMessage
import com.emailauthn.v1.ErrorReason
import com.google.rpc.RetryInfo
import kotlinx.coroutines.delay
import java.time.Duration
import kotlin.random.Random

private const val MAX_JITTER_MILLIS = 100L

internal class RateLimitRetry(
    private val client: ProtocolClientInterface,
    private val maxRetries: Int,
    private val maxRetryDelay: Duration,
) : ProtocolClientInterface by client {
    override suspend fun <Input : Any, Output : Any> unary(
        request: Input,
        headers: Headers,
        methodSpec: MethodSpec<Input, Output>,
    ): ResponseMessage<Output> {
        var retries = 0
        while (true) {
            val response = client.unary(request, headers, methodSpec)
            val wait = (response as? ResponseMessage.Failure)?.cause?.rateLimitDelay(maxRetryDelay)
            if (wait == null || retries >= maxRetries) {
                return response
            }
            delay(wait.toMillis() + Random.nextLong(MAX_JITTER_MILLIS))
            retries++
        }
    }
}

internal fun ConnectException.rateLimitDelay(maxDelay: Duration): Duration? {
    if (code != Code.RESOURCE_EXHAUSTED || reasonOf(this) != ErrorReason.ERROR_REASON_RATE_LIMITED) {
        return null
    }
    val retry = unpackedDetails(RetryInfo::class).firstOrNull { it.hasRetryDelay() } ?: return null
    val delay = Duration.ofSeconds(retry.retryDelay.seconds, retry.retryDelay.nanos.toLong()).coerceAtLeast(Duration.ZERO)
    return delay.takeIf { it <= maxDelay }
}
