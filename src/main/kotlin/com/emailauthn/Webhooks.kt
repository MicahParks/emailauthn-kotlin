@file:JvmName("Webhooks")

package com.emailauthn

import com.emailauthn.v1.Event
import com.google.protobuf.InvalidProtocolBufferException
import com.google.protobuf.util.JsonFormat
import java.security.MessageDigest
import java.time.Duration
import java.time.Instant
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

const val WEBHOOK_SIGNATURE_HEADER: String = "EmailAuthn-Signature"
const val WEBHOOK_EVENT_HEADER: String = "EmailAuthn-Event"
const val WEBHOOK_EVENT_ID_HEADER: String = "EmailAuthn-Event-Id"
const val WEBHOOK_DELIVERY_ID_HEADER: String = "EmailAuthn-Delivery-Id"

@JvmField
val DEFAULT_WEBHOOK_TOLERANCE: Duration = Duration.ofMinutes(5)

private val timestampPattern = Regex("0|[1-9][0-9]{0,11}")

class WebhookSignatureException(val reason: String) : Exception("webhook signature is invalid: $reason")

@JvmOverloads
@Throws(WebhookSignatureException::class, InvalidProtocolBufferException::class)
fun verifyWebhook(
    secret: String,
    signatureHeader: String?,
    body: ByteArray,
    tolerance: Duration = DEFAULT_WEBHOOK_TOLERANCE,
): Event = verifyWebhook(secret, signatureHeader, body, tolerance, Instant.now())

internal fun verifyWebhook(secret: String, signatureHeader: String?, body: ByteArray, tolerance: Duration, now: Instant): Event {
    require(secret.isNotEmpty()) { "the webhook secret is empty" }
    var timestamp = ""
    val signatures = mutableListOf<String>()
    for (part in signatureHeader.orEmpty().split(',')) {
        val field = part.trim()
        when (field.substringBefore('=')) {
            "t" -> timestamp = field.substringAfter('=', "")
            "v1" -> signatures += field.substringAfter('=', "")
        }
    }
    if (!timestampPattern.matches(timestamp)) {
        throw WebhookSignatureException("the header has no timestamp")
    }
    if (Duration.between(Instant.ofEpochSecond(timestamp.toLong()), now).abs() > tolerance) {
        throw WebhookSignatureException("the timestamp is outside the tolerance of $tolerance")
    }
    val expected = signWebhook(secret, timestamp, body).toByteArray()
    if (signatures.none { MessageDigest.isEqual(expected, it.toByteArray()) }) {
        throw WebhookSignatureException("the signature does not match the body")
    }
    val event = Event.newBuilder()
    JsonFormat.parser().ignoringUnknownFields().merge(body.toString(Charsets.UTF_8), event)
    return event.build()
}

internal fun signWebhook(secret: String, timestamp: String, body: ByteArray): String {
    val mac = Mac.getInstance("HmacSHA256")
    mac.init(SecretKeySpec(secret.toByteArray(), "HmacSHA256"))
    mac.update("$timestamp.".toByteArray())
    return mac.doFinal(body).joinToString("") { "%02x".format(it) }
}
