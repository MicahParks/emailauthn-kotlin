package com.emailauthn

import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import org.jose4j.json.JsonUtil
import org.jose4j.jwa.AlgorithmConstraints
import org.jose4j.jwa.AlgorithmConstraints.ConstraintType
import org.jose4j.jwk.EllipticCurveJsonWebKey
import org.jose4j.jwk.JsonWebKey
import org.jose4j.jwk.OctetKeyPairJsonWebKey
import org.jose4j.jwk.PublicJsonWebKey
import org.jose4j.jwk.RsaJsonWebKey
import org.jose4j.jws.JsonWebSignature
import java.io.IOException
import java.net.URI
import java.time.DateTimeException
import java.time.Instant
import java.util.Base64
import java.util.concurrent.TimeUnit

class TokenVerifier internal constructor(
    issuer: String,
    private val httpClient: OkHttpClient,
    private val nanoTime: () -> Long,
) {
    @JvmOverloads
    constructor(issuer: String, httpClient: OkHttpClient = OkHttpClient()) : this(issuer, httpClient, System::nanoTime)

    private val issuer: String = issuer.trimEnd('/')

    val project: String = projectOf(this.issuer)

    private val keySetUrl: HttpUrl = "${this.issuer}/.well-known/jwks.json".toHttpUrlOrNull()
        ?: throw IllegalArgumentException("issuer \"$issuer\" is not an http or https URL")

    private class KeySet(val keys: Map<String, PublicJsonWebKey>, val fetchedAt: Long)

    private val lock = Any()

    @Volatile
    private var keySet: KeySet? = null

    @Volatile
    private var attempts = 0L
    private var attemptedAt: Long? = null
    private var failure: Exception? = null

    @Throws(InvalidTokenException::class)
    fun verify(accessToken: String): AccessTokenClaims {
        val segments = accessToken.split('.')
        if (segments.size != 3 || segments.any { !base64url.matches(it) }) {
            throw InvalidTokenException("not a JWS of three base64url segments")
        }
        val header = jsonObject(segments[0], "header")
        val payload = jsonObject(segments[1], "payload")

        val type = header["typ"]
        if (type !is String || ACCESS_TOKEN_TYPES.none { it.equals(type, ignoreCase = true) }) {
            throw InvalidTokenException(if (type == null) "typ is missing; an access token is at+jwt" else "typ \"$type\" is not at+jwt")
        }
        val algorithm = header["alg"]
        if (algorithm !is String || algorithm !in ALGORITHMS) {
            throw InvalidTokenException(if (algorithm == null) "alg is missing" else "alg \"$algorithm\" is not RS256, ES256, or EdDSA")
        }
        val keyId = (header["kid"] as? String)?.takeIf { it.isNotEmpty() } ?: throw InvalidTokenException("kid is missing")
        val jwk = key(keyId) ?: throw InvalidTokenException("no key in the key set has kid \"$keyId\"")
        checkFits(jwk, algorithm)
        val valid = try {
            JsonWebSignature().run {
                setAlgorithmConstraints(AlgorithmConstraints(ConstraintType.PERMIT, algorithm))
                compactSerialization = accessToken
                key = jwk.publicKey
                verifySignature()
            }
        } catch (e: Exception) {
            throw InvalidTokenException("the signature could not be checked", e)
        }
        if (!valid) {
            throw InvalidTokenException("the signature does not verify")
        }

        val claims = Claims(payload)
        val tokenIssuer = claims.string("iss")
        if (tokenIssuer != issuer) {
            throw InvalidTokenException("iss \"$tokenIssuer\" is not $issuer")
        }
        val audience = claims.audience()
        if (project !in audience) {
            throw InvalidTokenException("aud $audience does not contain $project")
        }
        val now = Instant.now()
        val expiresAt = claims.time("exp") ?: throw InvalidTokenException("exp is missing")
        if (!now.isBefore(expiresAt)) {
            throw InvalidTokenException("expired at $expiresAt")
        }
        val notBefore = claims.time("nbf")
        if (notBefore != null && now.isBefore(notBefore)) {
            throw InvalidTokenException("not valid before $notBefore")
        }
        val subject = claims.string("sub")
        val sessionId = claims.string("sid")
        if (subject.isNullOrEmpty() || sessionId.isNullOrEmpty()) {
            throw InvalidTokenException("sub or sid is missing")
        }
        return AccessTokenClaims(
            issuer = issuer,
            subject = subject,
            audience = audience,
            expiresAt = expiresAt,
            issuedAt = claims.time("iat"),
            tokenId = claims.string("jti").orEmpty(),
            sessionId = sessionId,
            clientId = claims.string("client_id").orEmpty(),
            authTime = claims.time("auth_time"),
            acr = claims.string("acr").orEmpty(),
            amr = claims.strings("amr").orEmpty(),
            scope = claims.string("scope"),
            email = claims.string("email").orEmpty(),
            emailVerified = claims.boolean("email_verified") ?: false,
            groups = claims.strings("groups").orEmpty(),
            externalId = claims.string("external_id"),
            claims = claims.jsonObject("claims").orEmpty(),
        )
    }

    private fun key(keyId: String): PublicJsonWebKey? {
        keySet?.let { cached ->
            if (keyId in cached.keys && !stale(cached, nanoTime())) {
                return cached.keys[keyId]
            }
        }
        val seen = attempts
        synchronized(lock) {
            val cached = keySet
            if (attempts == seen) {
                val now = nanoTime()
                val due = cached == null || keyId !in cached.keys || stale(cached, now)
                val coolingDown = attemptedAt?.let { now - it < COOLDOWN_NANOS } ?: false
                if (due && (cached == null || !coolingDown)) {
                    attemptedAt = now
                    try {
                        keySet = KeySet(fetch(), nanoTime())
                    } catch (e: Exception) {
                        failure = e
                    }
                    attempts++
                }
            }
            val current = keySet ?: throw InvalidTokenException("the key set could not be fetched from $keySetUrl", failure)
            return current.keys[keyId]
        }
    }

    private fun stale(keySet: KeySet, now: Long): Boolean = now - keySet.fetchedAt >= REFRESH_NANOS

    private fun fetch(): Map<String, PublicJsonWebKey> {
        val call = httpClient.newCall(Request.Builder().url(keySetUrl).header("Accept", "application/json").build())
        call.timeout().timeout(FETCH_TIMEOUT_SECONDS, TimeUnit.SECONDS)
        call.execute().use { response ->
            if (response.code != 200) {
                throw IOException("$keySetUrl answered ${response.code}")
            }
            val keys = JsonUtil.parseJson(response.body.string())["keys"] as? List<*>
                ?: throw IOException("$keySetUrl is not a key set")
            val usable = LinkedHashMap<String, PublicJsonWebKey>()
            for (entry in keys) {
                val key = usableKey(entry) ?: continue
                usable.putIfAbsent(key.keyId, key)
            }
            return usable
        }
    }

    private fun usableKey(entry: Any?): PublicJsonWebKey? {
        if (entry !is Map<*, *> || entry["kid"] !is String) {
            return null
        }
        val supported = when (entry["kty"]) {
            "RSA" -> true
            "EC" -> entry["crv"] == "P-256"
            "OKP" -> entry["crv"] == "Ed25519"
            else -> false
        }
        if (!supported || (entry["alg"] != null && entry["alg"] !in ALGORITHMS)) {
            return null
        }
        return try {
            @Suppress("UNCHECKED_CAST")
            JsonWebKey.Factory.newJwk(entry as Map<String, Any>) as? PublicJsonWebKey
        } catch (e: Exception) {
            null
        }
    }

    private fun checkFits(key: PublicJsonWebKey, algorithm: String) {
        val fits = when (algorithm) {
            "RS256" -> key is RsaJsonWebKey
            "ES256" -> key is EllipticCurveJsonWebKey && key.curveName == "P-256"
            else -> key is OctetKeyPairJsonWebKey && key.subtype == OctetKeyPairJsonWebKey.SUBTYPE_ED25519
        }
        if (!fits) {
            throw InvalidTokenException("key \"${key.keyId}\" (${key.keyType}) does not fit $algorithm")
        }
        if (key is RsaJsonWebKey && key.getRsaPublicKey().modulus.bitLength() < MIN_RSA_BITS) {
            throw InvalidTokenException("key \"${key.keyId}\" is shorter than $MIN_RSA_BITS bits")
        }
        if (key.algorithm != null && key.algorithm != algorithm) {
            throw InvalidTokenException("key \"${key.keyId}\" is for ${key.algorithm}, not $algorithm")
        }
        if (key.use != null && key.use != "sig") {
            throw InvalidTokenException("key \"${key.keyId}\" is for use \"${key.use}\", not sig")
        }
    }

    private class Claims(private val payload: Map<String, Any?>) {
        fun string(name: String): String? = when (val value = payload[name]) {
            null -> null
            is String -> value
            else -> throw InvalidTokenException("$name is not a string")
        }

        fun boolean(name: String): Boolean? = when (val value = payload[name]) {
            null -> null
            is Boolean -> value
            else -> throw InvalidTokenException("$name is not a boolean")
        }

        fun time(name: String): Instant? {
            val value = payload[name] ?: return null
            if (value !is Number) {
                throw InvalidTokenException("$name is not a number")
            }
            return try {
                when (value) {
                    is Long, is Int -> Instant.ofEpochSecond(value.toLong())
                    else -> {
                        val seconds = Math.floor(value.toDouble())
                        Instant.ofEpochSecond(seconds.toLong(), ((value.toDouble() - seconds) * NANOS_PER_SECOND).toLong())
                    }
                }
            } catch (e: DateTimeException) {
                throw InvalidTokenException("$name is out of range", e)
            }
        }

        fun strings(name: String): List<String>? = when (val value = payload[name]) {
            null -> null
            is List<*> -> value.map { it as? String ?: throw InvalidTokenException("$name is not an array of strings") }
            else -> throw InvalidTokenException("$name is not an array of strings")
        }

        fun audience(): List<String> = when (val value = payload["aud"]) {
            is String -> listOf(value)
            null -> throw InvalidTokenException("aud is missing")
            else -> strings("aud")!!
        }

        @Suppress("UNCHECKED_CAST")
        fun jsonObject(name: String): Map<String, Any?>? = when (val value = payload[name]) {
            null, is Map<*, *> -> value as Map<String, Any?>?
            else -> throw InvalidTokenException("$name is not an object")
        }
    }

    private companion object {
        val ALGORITHMS = setOf("RS256", "ES256", "EdDSA")
        val ACCESS_TOKEN_TYPES = listOf("at+jwt", "application/at+jwt")
        val base64url = Regex("[A-Za-z0-9_-]*")
        const val MIN_RSA_BITS = 2048
        const val NANOS_PER_SECOND = 1_000_000_000L
        const val FETCH_TIMEOUT_SECONDS = 10L
        val REFRESH_NANOS = TimeUnit.MINUTES.toNanos(10)
        val COOLDOWN_NANOS = TimeUnit.SECONDS.toNanos(30)

        fun projectOf(issuer: String): String {
            val uri = try {
                URI(issuer)
            } catch (e: Exception) {
                throw IllegalArgumentException("issuer \"$issuer\" is not a URL", e)
            }
            require(uri.scheme?.lowercase() in setOf("http", "https") && !uri.host.isNullOrEmpty()) {
                "issuer \"$issuer\" is not an http or https URL"
            }
            require(uri.rawQuery == null && uri.rawFragment == null) { "issuer \"$issuer\" has a query or a fragment" }
            val path = uri.rawPath.orEmpty()
            val project = path.substringAfterLast('/')
            require(project.isNotEmpty() && path.endsWith("/projects/$project")) {
                "issuer \"$issuer\" does not end in /projects/{project}"
            }
            return project
        }

        fun jsonObject(segment: String, what: String): Map<String, Any?> = try {
            JsonUtil.parseJson(String(Base64.getUrlDecoder().decode(segment), Charsets.UTF_8))
        } catch (e: Exception) {
            throw InvalidTokenException("the $what is not a base64url JSON object", e)
        }
    }
}

class InvalidTokenException @JvmOverloads constructor(
    val reason: String,
    cause: Throwable? = null,
) : Exception("access token is invalid: $reason", cause)

class AccessTokenClaims(
    val issuer: String,
    val subject: String,
    val audience: List<String>,
    val expiresAt: Instant,
    val issuedAt: Instant?,
    val tokenId: String,
    val sessionId: String,
    val clientId: String,
    val authTime: Instant?,
    val acr: String,
    val amr: List<String>,
    val scope: String?,
    val email: String,
    val emailVerified: Boolean,
    val groups: List<String>,
    val externalId: String?,
    val claims: Map<String, Any?>,
)
