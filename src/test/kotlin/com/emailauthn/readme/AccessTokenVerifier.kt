package com.emailauthn.readme

import com.emailauthn.AccessTokenClaims
import com.emailauthn.TokenVerifier
import com.emailauthn.sessionName
import com.emailauthn.userName

data class SignedIn(val user: String, val session: String, val claims: AccessTokenClaims)

class Authenticator(issuer: String = System.getenv("EMAILAUTHN_ISSUER")) {
    private val verifier = TokenVerifier(issuer)

    fun authenticate(accessToken: String): SignedIn {
        val claims = verifier.verify(accessToken)
        return SignedIn(
            user = userName(verifier.project, claims.subject),
            session = sessionName(verifier.project, claims.subject, claims.sessionId),
            claims = claims,
        )
    }
}
