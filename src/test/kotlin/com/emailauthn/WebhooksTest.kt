package com.emailauthn

import com.emailauthn.v1.EventType
import com.google.protobuf.InvalidProtocolBufferException
import java.time.Duration
import java.time.Instant
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class WebhooksTest {
    private val project: String = Vectors["project"]
    private val user: String = Vectors["user"]
    private val session: String = Vectors["session"]
    private val secret: String = Vectors["webhook", "secret"]
    private val header: String = Vectors["webhook", "header"]
    private val body = Vectors.get<String>("webhook", "body").toByteArray()
    private val unix = Vectors.get<Number>("webhook", "timestamp").toLong()
    private val sent = Instant.ofEpochSecond(unix)
    private val signature = header.substringAfter("v1=")
    private val otherHeader: String = Vectors["webhook", "headerFromOtherSecret"]
    private val otherSignature = otherHeader.substringAfter("v1=")

    private data class Case(
        val header: String?,
        val secret: String? = null,
        val body: ByteArray? = null,
        val offset: Long = 0,
        val tolerance: Duration = DEFAULT_WEBHOOK_TOLERANCE,
    )

    private fun verify(case: Case) =
        verifyWebhook(case.secret ?: secret, case.header, case.body ?: body, case.tolerance, sent.plusSeconds(case.offset))

    @Test
    fun acceptsWhatTheBackendSigned() {
        val accepted = mapOf(
            "the vector" to Case(header),
            "fields in another order" to Case("v1=$signature, t=$unix"),
            "unknown fields in the header" to Case("$header,v2=later"),
            "a match before another v1" to Case("$header,v1=$otherSignature"),
            "a match after another v1" to Case("$otherHeader,v1=$signature"),
            "late within the default" to Case(header, offset = 300),
            "early within the default" to Case(header, offset = -300),
            "late within a wider tolerance" to Case(header, offset = 1800, tolerance = Duration.ofHours(1)),
        )
        for ((name, case) in accepted) {
            val event = verify(case)
            assertEquals("events/0195c2de-7c4a-7000-8000-00000000d001", event.name, name)
            assertEquals(EventType.EVENT_TYPE_SESSION_CREATED, event.type, name)
            assertEquals(Instant.parse("2026-01-01T00:00:00Z").epochSecond, event.createTime.seconds, name)
            assertEquals("projects/$project", event.project, name)
            assertEquals("ada@example.com", event.email, name)
            assertEquals(userName(project, user), event.endUser, name)
            assertEquals(userName(project, user), event.user.name, name)
            assertEquals("customer-42", event.user.externalId, name)
            assertEquals(sessionName(project, user, session), event.session.name, name)
        }
    }

    @Test
    fun rejectsEverythingElse() {
        val rejected = mapOf(
            "late beyond the default" to Case(header, offset = 301),
            "early beyond the default" to Case(header, offset = -301),
            "late beyond a tighter tolerance" to Case(header, offset = 120, tolerance = Duration.ofMinutes(1)),
            "another secret" to Case(header, secret = "whsec_other"),
            "signed by another secret" to Case(otherHeader),
            "two v1, neither matching" to Case("$otherHeader,v1=${signature.take(32)}"),
            "a changed body" to Case(header, body = body + ' '.code.toByte()),
            "a changed timestamp" to Case("t=${unix + 1},v1=$signature"),
            "a padded timestamp" to Case("t=0$unix,v1=$signature"),
            "the largest timestamp" to Case("t=${Long.MAX_VALUE},v1=$signature"),
            "an uppercase signature" to Case("t=$unix,v1=${signature.uppercase()}"),
            "a truncated signature" to Case("t=$unix,v1=${signature.take(32)}"),
            "no signature" to Case("t=$unix"),
            "no timestamp" to Case("v1=$signature"),
            "an empty header" to Case(""),
            "no header" to Case(null),
        )
        for ((name, case) in rejected) {
            assertFailsWith<WebhookSignatureException>(name) { verify(case) }
        }
    }

    @Test
    fun refusesAnEmptySecret() {
        val failure = assertFailsWith<IllegalArgumentException> { verify(Case(header, secret = "")) }
        assertEquals("the webhook secret is empty", failure.message)
    }

    @Test
    fun signsLikeTheBackend() {
        assertEquals(header, "t=$unix,v1=${signWebhook(secret, "$unix", body)}")
    }

    private fun headerNow(body: ByteArray, age: Duration = Duration.ZERO): String {
        val timestamp = "${Instant.now().minus(age).epochSecond}"
        return "t=$timestamp,v1=${signWebhook(secret, timestamp, body)}"
    }

    @Test
    fun readsAnEventFromANewerServer() {
        val newer = """{"name":"events/1","type":"EVENT_TYPE_FROM_THE_FUTURE","futureField":{"a":1}}""".toByteArray()
        val event = verifyWebhook(secret, headerNow(newer), newer)
        assertEquals("events/1", event.name)
        assertEquals(EventType.EVENT_TYPE_UNSPECIFIED, event.type)
    }

    @Test
    fun tellsASignedBodyThatIsNotAnEventFromABadSignature() {
        val notAnEvent = "not json".toByteArray()
        assertFailsWith<InvalidProtocolBufferException> { verifyWebhook(secret, headerNow(notAnEvent), notAnEvent) }
    }

    @Test
    fun usesTheClock() {
        assertFailsWith<WebhookSignatureException> { verifyWebhook(secret, headerNow(body, Duration.ofHours(1)), body) }
    }
}
