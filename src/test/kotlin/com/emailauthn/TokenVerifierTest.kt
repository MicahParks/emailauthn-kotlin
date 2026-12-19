package com.emailauthn

import mockwebserver3.Dispatcher
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import mockwebserver3.RecordedRequest
import okhttp3.OkHttpClient
import org.jose4j.json.JsonUtil
import org.jose4j.jwk.EcJwkGenerator
import org.jose4j.jwk.JsonWebKey
import org.jose4j.jwk.PublicJsonWebKey
import org.jose4j.jwk.RsaJwkGenerator
import org.jose4j.jws.JsonWebSignature
import org.jose4j.keys.EllipticCurves
import java.time.Instant
import java.util.Base64
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class TokenVerifierTest {
    private val project: String = Vectors["project"]
    private val issuer: String = Vectors["local", "issuer"]
    private val tokens: Map<String, String> = Vectors["local", "tokens"]
    private val user: String = Vectors["user"]
    private val session: String = Vectors["session"]
    private val groups: List<String> = Vectors["groups"]

    @Volatile
    private var served: MockResponse = keySet(Vectors.json("jwks"))
    private var nanos = 0L
    private val server = MockWebServer().apply {
        dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse = served
        }
        start()
    }
    private val httpClient = OkHttpClient.Builder()
        .addInterceptor { chain ->
            val url = chain.request().url.newBuilder().host(server.hostName).port(server.port).build()
            chain.proceed(chain.request().newBuilder().url(url).build())
        }
        .build()
    private val fetches get() = server.requestCount

    @AfterTest
    fun stopServer() {
        server.close()
    }

    private fun keySet(json: String): MockResponse = MockResponse.Builder()
        .addHeader("Content-Type", "application/json")
        .body(json)
        .build()

    private fun verifier(issuer: String = this.issuer): TokenVerifier = TokenVerifier(issuer, httpClient) { nanos }

    private fun fields(claims: AccessTokenClaims): Map<String, Any?> = mapOf(
        "iss" to claims.issuer,
        "sub" to claims.subject,
        "aud" to claims.audience,
        "exp" to claims.expiresAt,
        "iat" to claims.issuedAt,
        "jti" to claims.tokenId,
        "sid" to claims.sessionId,
        "client_id" to claims.clientId,
        "auth_time" to claims.authTime,
        "acr" to claims.acr,
        "amr" to claims.amr,
        "scope" to claims.scope,
        "email" to claims.email,
        "email_verified" to claims.emailVerified,
        "groups" to claims.groups,
        "external_id" to claims.externalId,
        "claims" to claims.claims,
    )

    private val base: Map<String, Any?> = mapOf(
        "iss" to issuer,
        "sub" to user,
        "aud" to listOf(project),
        "exp" to Instant.ofEpochSecond(4102444800),
        "iat" to Instant.ofEpochSecond(1767225600),
        "jti" to "0195c2de-7c4a-7000-8000-00000000d101",
        "sid" to session,
        "client_id" to project,
        "auth_time" to Instant.ofEpochSecond(1767225600),
        "acr" to "aal1",
        "amr" to listOf("email"),
        "scope" to null,
        "email" to "ada@example.com",
        "email_verified" to true,
        "groups" to emptyList<String>(),
        "external_id" to null,
        "claims" to emptyMap<String, Any?>(),
    )

    @Test
    fun acceptsWhatTheBackendSigned() {
        val client: String = Vectors["client"]
        val accepted = mapOf(
            "rs256" to base,
            "es256" to base,
            "eddsa" to base,
            "applicationAtJwt" to base,
            "customClaims" to base + mapOf(
                "email_verified" to false,
                "claims" to mapOf("role" to "admin", "plan" to mapOf("seats" to 5L)),
                "groups" to groups,
                "external_id" to "customer-42",
                "acr" to "aal2",
                "amr" to listOf("pwd", "otp", "mfa"),
            ),
            "arrayAudience" to base + mapOf(
                "aud" to listOf(project, client),
                "client_id" to client,
                "scope" to "openid email",
            ),
        )
        val verifier = verifier()
        assertEquals(project, verifier.project)
        assertEquals(0, fetches)
        for ((name, want) in accepted) {
            assertEquals(want, fields(verifier.verify(tokens.getValue(name))), name)
        }
        assertEquals(1, fetches)
        assertEquals("/api/projects/$project/.well-known/jwks.json", server.takeRequest().url.encodedPath)
    }

    @Test
    fun refusesEachForItsReason() {
        val refused = mapOf(
            tokens.getValue("expired") to "expired at",
            tokens.getValue("noExpiry") to "exp is missing",
            tokens.getValue("wrongIssuer") to "iss",
            tokens.getValue("wrongAudience") to "aud",
            tokens.getValue("wrongArrayAudience") to "aud",
            tokens.getValue("forgedSignature") to "signature does not verify",
            tokens.getValue("hs256") to "alg \"HS256\"",
            tokens.getValue("unknownKey") to "no key",
            tokens.getValue("rotatedKey") to "no key",
            tokens.getValue("wrongType") to "typ \"JWT\"",
            tokens.getValue("noType") to "typ is missing",
            tokens.getValue("noKeyId") to "kid is missing",
            tokens.getValue("idToken") to "typ \"JWT\"",
            "" to "three",
            "not a token" to "three",
            "a.b" to "three",
            "a.b.c.d" to "three",
            "e30.e30.@" to "three",
            "bm90IGpzb24.e30.c2ln" to "header",
            "W10.e30.c2ln" to "header",
        )
        val verifier = verifier()
        for ((token, reason) in refused) {
            val failure = assertFailsWith<InvalidTokenException>(token) { verifier.verify(token) }
            assertTrue(reason in failure.reason, "$token: ${failure.reason}")
        }
    }

    private val rsa = RsaJwkGenerator.generateJwk(2048).published("rsa", "RS256")
    private val ec = EcJwkGenerator.generateJwk(EllipticCurves.P256).published("ec", "ES256")

    private fun PublicJsonWebKey.published(id: String, algorithm: String?, use: String? = "sig"): PublicJsonWebKey = apply {
        keyId = id
        this.algorithm = algorithm
        this.use = use
    }

    private fun public(key: PublicJsonWebKey): Map<String, Any?> = key.toParams(JsonWebKey.OutputControlLevel.PUBLIC_ONLY)

    private fun sign(
        key: PublicJsonWebKey,
        claims: Map<String, Any?> = mapOf(),
        header: Map<String, String> = mapOf(),
        algorithm: String = "RS256",
    ): String {
        val payload = mapOf(
            "iss" to issuer,
            "sub" to user,
            "aud" to project,
            "exp" to Instant.now().plusSeconds(300).epochSecond,
            "sid" to session,
        ) + claims
        return JsonWebSignature().apply {
            this.payload = JsonUtil.toJson(payload.filterValues { it != null })
            algorithmHeaderValue = algorithm
            keyIdHeaderValue = key.keyId
            setHeader("typ", "at+jwt")
            header.forEach(::setHeader)
            this.key = key.privateKey
            isDoKeyValidation = false
        }.compactSerialization
    }

    @Test
    fun checksWhatTheVectorsDoNot() {
        val shortRsa = RsaJwkGenerator.generateJwk(1024).published("short", "RS256")
        val encryption = RsaJwkGenerator.generateJwk(2048).published("encryption", "RS256", use = "enc")
        val bare = RsaJwkGenerator.generateJwk(2048).published("bare", null, use = null)
        val mislabeled = EcJwkGenerator.generateJwk(EllipticCurves.P256).published("mislabeled", "RS256")
        val keys = listOf(rsa, ec, shortRsa, encryption, bare, mislabeled).map(::public) + listOf(
            mapOf("kty" to "oct", "kid" to "secret", "k" to "c2VjcmV0"),
            mapOf("kty" to "EC", "kid" to "p384", "crv" to "P-384", "x" to "AA", "y" to "AA"),
            public(RsaJwkGenerator.generateJwk(2048).published("pss", "PS256")),
            mapOf("kty" to "RSA", "kid" to "broken", "n" to "!", "e" to "AQAB"),
            "not a key",
        )
        served = keySet(JsonUtil.toJson(mapOf("keys" to keys)))
        val verifier = verifier()

        val accepted = mapOf(
            "RS256" to sign(rsa),
            "ES256" to sign(ec, algorithm = "ES256"),
            "typ in capitals" to sign(rsa, header = mapOf("typ" to "AT+JWT")),
            "a key with no alg or use" to sign(bare),
            "nbf in the past" to sign(rsa, mapOf("nbf" to Instant.now().minusSeconds(60).epochSecond)),
            "fractional exp" to sign(rsa, mapOf("exp" to Instant.now().plusSeconds(300).epochSecond + 0.5)),
            "unknown claims" to sign(rsa, mapOf("future" to listOf(1, 2))),
        )
        for ((name, token) in accepted) {
            assertEquals(user, verifier.verify(token).subject, name)
        }

        val refused = mapOf(
            "alg none" to (reheaded(sign(rsa), "alg" to "none", "kid" to null).substringBeforeLast('.') + "." to "alg \"none\""),
            "no alg" to (reheaded(sign(rsa), "alg" to null) to "alg is missing"),
            "no kid" to (reheaded(sign(rsa), "kid" to null) to "kid is missing"),
            "an empty kid" to (reheaded(sign(rsa), "kid" to "") to "kid is missing"),
            "ES256 naming an RSA key" to (reheaded(sign(rsa), "alg" to "ES256") to "does not fit ES256"),
            "RS256 naming an EC key" to (reheaded(sign(mislabeled, algorithm = "ES256"), "alg" to "RS256") to "does not fit RS256"),
            "an EC key labeled RS256" to (sign(mislabeled, algorithm = "ES256") to "is for RS256"),
            "a 1024-bit key" to (sign(shortRsa) to "shorter than 2048"),
            "an encryption key" to (sign(encryption) to "use \"enc\""),
            "an oct key" to (sign(rsa, header = mapOf("kid" to "secret")) to "no key"),
            "a P-384 key" to (sign(rsa, header = mapOf("kid" to "p384")) to "no key"),
            "a PS256 key" to (sign(rsa, header = mapOf("kid" to "pss")) to "no key"),
            "nbf in the future" to (sign(rsa, mapOf("nbf" to Instant.now().plusSeconds(60).epochSecond)) to "not valid before"),
            "no sub" to (sign(rsa, mapOf("sub" to null)) to "sub or sid"),
            "empty sub" to (sign(rsa, mapOf("sub" to "")) to "sub or sid"),
            "no sid" to (sign(rsa, mapOf("sid" to null)) to "sub or sid"),
            "no iss" to (sign(rsa, mapOf("iss" to null)) to "iss"),
            "issuer with a slash" to (sign(rsa, mapOf("iss" to "$issuer/")) to "iss"),
            "no aud" to (sign(rsa, mapOf("aud" to null)) to "aud is missing"),
            "aud of numbers" to (sign(rsa, mapOf("aud" to listOf(1))) to "aud is not an array of strings"),
            "aud an object" to (sign(rsa, mapOf("aud" to mapOf("project" to project))) to "aud is not an array of strings"),
            "exp a string" to (sign(rsa, mapOf("exp" to "4102444800")) to "exp is not a number"),
            "exp out of range" to (sign(rsa, mapOf("exp" to 1e300)) to "exp is out of range"),
            "email_verified a string" to (sign(rsa, mapOf("email_verified" to "true")) to "email_verified is not a boolean"),
            "groups a string" to (sign(rsa, mapOf("groups" to "admins")) to "groups is not an array of strings"),
            "claims an array" to (sign(rsa, mapOf("claims" to listOf("admin"))) to "claims is not an object"),
        )
        for ((name, case) in refused) {
            val (token, reason) = case
            val failure = assertFailsWith<InvalidTokenException>(name) { verifier.verify(token) }
            assertTrue(reason in failure.reason, "$name: ${failure.reason}")
        }
    }

    private fun reheaded(token: String, vararg changes: Pair<String, String?>): String {
        val (header, rest) = token.split('.', limit = 2)
        val fields = JsonUtil.parseJson(String(Base64.getUrlDecoder().decode(header))) + changes
        val json = JsonUtil.toJson(fields.filterValues { it != null })
        return Base64.getUrlEncoder().withoutPadding().encodeToString(json.toByteArray()) + "." + rest
    }

    @Test
    fun fetchesOnceForConcurrentVerifications() {
        served = keySet(Vectors.json("jwks")).newBuilder().headersDelay(200, TimeUnit.MILLISECONDS).build()
        val verifier = verifier()
        val pool = Executors.newFixedThreadPool(8)
        try {
            val results = pool.invokeAll(List(16) { Callable { verifier.verify(tokens.getValue(listOf("rs256", "es256", "eddsa")[it % 3])) } })
            results.forEach { it.get() }
        } finally {
            pool.shutdownNow()
        }
        assertEquals(1, fetches)
    }

    @Test
    fun refetchesForAnUnknownKey() {
        val verifier = verifier()
        verifier.verify(tokens.getValue("rs256"))
        served = keySet(Vectors.json("rotatedJwks"))
        assertFailsWith<InvalidTokenException> { verifier.verify(tokens.getValue("rotatedKey")) }
        assertEquals(1, fetches)

        nanos += TimeUnit.SECONDS.toNanos(30)
        assertEquals(user, verifier.verify(tokens.getValue("rotatedKey")).subject)
        assertEquals(2, fetches)

        nanos += TimeUnit.SECONDS.toNanos(29)
        assertFailsWith<InvalidTokenException> { verifier.verify(tokens.getValue("unknownKey")) }
        assertEquals(2, fetches)

        nanos += TimeUnit.SECONDS.toNanos(1)
        assertFailsWith<InvalidTokenException> { verifier.verify(tokens.getValue("unknownKey")) }
        assertEquals(3, fetches)
    }

    @Test
    fun refreshesAfterTenMinutes() {
        val verifier = verifier()
        verifier.verify(tokens.getValue("rs256"))
        nanos += TimeUnit.MINUTES.toNanos(10) - 1
        verifier.verify(tokens.getValue("rs256"))
        assertEquals(1, fetches)
        nanos += 1
        verifier.verify(tokens.getValue("rs256"))
        assertEquals(2, fetches)
    }

    @Test
    fun keepsTheCachedSetWhenARefreshFails() {
        val verifier = verifier()
        verifier.verify(tokens.getValue("rs256"))
        served = MockResponse.Builder().code(503).build()

        nanos += TimeUnit.MINUTES.toNanos(11)
        verifier.verify(tokens.getValue("rs256"))
        verifier.verify(tokens.getValue("eddsa"))
        assertEquals(2, fetches)

        nanos += TimeUnit.SECONDS.toNanos(30)
        verifier.verify(tokens.getValue("rs256"))
        assertEquals(3, fetches)

        served = keySet(Vectors.json("jwks"))
        nanos += TimeUnit.SECONDS.toNanos(30)
        verifier.verify(tokens.getValue("rs256"))
        nanos += TimeUnit.SECONDS.toNanos(30)
        verifier.verify(tokens.getValue("rs256"))
        assertEquals(4, fetches)
    }

    @Test
    fun refusesWithoutAKeySet() {
        val unusable = mapOf(
            "an error" to MockResponse.Builder().code(500).build(),
            "no content" to MockResponse.Builder().code(204).build(),
            "not JSON" to keySet("<html></html>"),
            "no keys" to keySet("{}"),
            "keys not an array" to keySet("{\"keys\":{}}"),
        )
        for ((name, response) in unusable) {
            served = response
            val verifier = verifier()
            val before = fetches
            repeat(2) {
                val failure = assertFailsWith<InvalidTokenException>(name) { verifier.verify(tokens.getValue("rs256")) }
                assertTrue("could not be fetched" in failure.reason, "$name: ${failure.reason}")
                assertNotNull(failure.cause, name)
            }
            assertEquals(2, fetches - before, name)
        }
    }

    @Test
    fun takesOnlyAProjectIssuer() {
        val invalid = listOf(
            "",
            "::",
            "auth.example.com/api/projects/$project",
            "ftp://auth.example.com/api/projects/$project",
            "https:///api/projects/$project",
            "https://auth.example.com/api",
            "https://auth.example.com/api/projects",
            "https://auth.example.com/api/projects/",
            "https://auth.example.com/api/projects//",
            "https://auth.example.com/api/projectsx/$project",
            "https://auth.example.com/api/projects/$project?debug=1",
            "https://auth.example.com/api/projects/$project#keys",
        )
        for (issuer in invalid) {
            assertFailsWith<IllegalArgumentException>(issuer) { TokenVerifier(issuer) }
        }
        assertEquals("p1", TokenVerifier("https://auth.example.com/projects/p1").project)

        val verifier = verifier("$issuer/")
        assertEquals(project, verifier.project)
        assertEquals(issuer, verifier.verify(tokens.getValue("rs256")).issuer)
        assertEquals(1, fetches)
    }
}
