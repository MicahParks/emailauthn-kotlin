package com.emailauthn

import com.emailauthn.readme.Authenticator
import com.sun.net.httpserver.HttpServer
import java.net.InetSocketAddress
import java.net.URI
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class ReadmeSnippetsTest {
    private val project: String = Vectors["project"]
    private val user: String = Vectors["user"]
    private val session: String = Vectors["session"]

    @Test
    fun authenticatesWhatTheBackendSigned() {
        val issuer: String = Vectors["local", "issuer"]
        val tokens: Map<String, String> = Vectors["local", "tokens"]
        val address = URI(issuer)
        val keys = Vectors.json("jwks").toByteArray()
        val backend = HttpServer.create(InetSocketAddress("127.0.0.1", address.port), 0).apply {
            createContext("${address.path}/.well-known/jwks.json") { exchange ->
                exchange.responseHeaders.add("Content-Type", "application/json")
                exchange.sendResponseHeaders(200, keys.size.toLong())
                exchange.responseBody.use { it.write(keys) }
            }
            start()
        }
        try {
            val authenticator = Authenticator(issuer)
            for (name in listOf("rs256", "es256", "eddsa", "customClaims", "arrayAudience", "applicationAtJwt")) {
                val signedIn = authenticator.authenticate(tokens.getValue(name))
                assertEquals(userName(project, user), signedIn.user, name)
                assertEquals(sessionName(project, user, session), signedIn.session, name)
                assertEquals("ada@example.com", signedIn.claims.email, name)
            }
            val refused = mapOf(
                "expired" to "expired",
                "noExpiry" to "exp is missing",
                "wrongIssuer" to "iss",
                "wrongAudience" to "aud",
                "wrongArrayAudience" to "aud",
                "forgedSignature" to "signature",
                "hs256" to "alg",
                "wrongType" to "typ",
                "noType" to "typ",
                "idToken" to "typ",
                "rotatedKey" to "kid",
                "unknownKey" to "kid",
            )
            for ((name, reason) in refused) {
                val failure = assertFailsWith<InvalidTokenException>(name) { authenticator.authenticate(tokens.getValue(name)) }
                assertTrue(reason in failure.reason, "$name: ${failure.reason}")
            }
        } finally {
            backend.stop(0)
        }
    }
}
