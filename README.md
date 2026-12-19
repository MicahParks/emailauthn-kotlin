# emailauthn-kotlin

The Kotlin SDK for [EmailAuthn](https://emailauthn.com): email codes and links, passwords, passkeys, social sign-in, authenticator apps, users, sessions, and groups.

## Install

```kotlin
dependencies {
    implementation("com.emailauthn:emailauthn:0.1.0")
}
```

The package is on Maven Central. It is compiled for JVM 11, so it loads on server JVMs and in Android builds, but it has been tested on the JVM only, never on Android.

## Client

```kotlin
import com.connectrpc.getOrThrow
import com.emailauthn.EmailAuthn

val emailAuthn = EmailAuthn(
    System.getenv("EMAILAUTHN_API_KEY"),
    System.getenv("EMAILAUTHN_BASE_URL"),
)
```

The base URL is your instance's public URL plus `/api`, such as `https://auth.example.com/api`. The client holds one generated [Connect](https://connectrpc.com) client per service: `emailAuthn.flows`, `emailAuthn.users`, `emailAuthn.userEmails`, `emailAuthn.sessions`, `emailAuthn.passwords`, `emailAuthn.totp`, `emailAuthn.passkeys`, `emailAuthn.socialIdentities`, `emailAuthn.groups`, and `emailAuthn.projectConfig`. The key (a secret `ea_sk_…` or a publishable `ea_pk_…`) is sent as `Authorization: Bearer <key>`; a user's access token in its place calls the self-service methods as that user. A third constructor argument takes your own `OkHttpClient`.

A call refused with `RATE_LIMITED` whose `google.rpc.RetryInfo` asks for at most `maxRetryDelay` (default 2 seconds) is retried after that delay plus up to 100 ms of jitter, at most `maxRetries` times (default 2; `0` turns retries off). The wait is a coroutine `delay`, so cancelling the call ends it. An hourly limit asks for the time to the next clock hour, so it fails at once unless the hour is under 2 seconds away.

```kotlin
val patient = EmailAuthn(apiKey, baseUrl, maxRetries = 4, maxRetryDelay = java.time.Duration.ofSeconds(5))
```

Every method is a `suspend` function that takes a request message and returns a `ResponseMessage`: a `Success` with `message`, or a `Failure` with the `ConnectException` as `cause`. `getOrThrow()` unwraps it. Messages are `protobuf-java` classes, built with the generated Kotlin DSL (`createFlowRequest { }`) or the Java builders (`CreateFlowRequest.newBuilder()`).

## Sign in

Every sign-in is a flow. Create one for the address. When email is the only first factor the project enables, EmailAuthn emails a code and a link at once; otherwise `sendEmail = sendEmailInput { }` in the request sends them. Keep the flow's name and its flow token: every later call for the flow needs one of them.

```kotlin
import com.emailauthn.v1.FlowIntent
import com.emailauthn.v1.createFlowRequest

val created = emailAuthn.flows.createFlow(
    createFlowRequest {
        intent = FlowIntent.FLOW_INTENT_SIGN_IN
        email = "ada@example.com"
        endUserIpAddress = "203.0.113.7"
        endUserAgent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)"
    },
).getOrThrow()
val flowName = created.flow.name
val flowToken = created.flowToken
```

Submit the code the user typed. When the flow is done, the result holds the user and the session's tokens.

```kotlin
import com.emailauthn.v1.advanceFlowRequest
import com.emailauthn.v1.flowInput

val advanced = emailAuthn.flows.advanceFlow(
    advanceFlowRequest {
        name = flowName
        this.flowToken = flowToken
        input = flowInput { emailCode = "687020" }
    },
).getOrThrow()
if (advanced.hasResult()) {
    val result = advanced.result
    println(result.user.name)
    val accessToken = result.accessToken
    val refreshToken = result.refreshToken
}
```

Until then, `advanced.flow.step` says what to ask for next: a code, a password, a passkey, a second factor, an enrollment. Passwords, passkeys, social sign-in, and authenticator apps are inputs to the same flow (`flowInput { }`); the project's sign-in policy decides which it offers. `emailAuthn.flows.getFlow(getFlowRequest { name = flowName })` reads the flow's state and step again.

The email's link is one of the project's redirect URIs with a `token` query parameter. The handler at that URI exchanges it for the flow this browser started:

```kotlin
import com.emailauthn.v1.verifyEmailLinkRequest

val verified = emailAuthn.flows.verifyEmailLink(
    verifyEmailLinkRequest {
        linkToken = token
        flow = flowName
    },
).getOrThrow()
if (verified.hasResult()) {
    val accessToken = verified.result.accessToken
    val refreshToken = verified.result.refreshToken
}
```

With a secret key, `flow` names the flow your backend started for this browser; an app calling with a publishable key sends the `flowToken` it holds instead. A link opened in another browser returns `approval` instead: the person there approves or denies. Once approved, the flow's `approvedElsewhere` is true: in the browser that started the flow, ask the person to continue as the flow's `email`, then take the result, once, with `advanceFlow` and `collect = collectInput { confirmed = true }`; without the confirmation the call fails with `CONFIRMATION_REQUIRED`. A code and a link from one email share one challenge: using either spends both.

## Sessions

The access token is a short-lived JWT. The refresh token is single use: each refresh returns its replacement, and presenting a spent one revokes the session.

```kotlin
import com.emailauthn.v1.refreshSessionRequest
import com.emailauthn.v1.revokeSessionRequest

val refreshed = emailAuthn.sessions.refreshSession(
    refreshSessionRequest { refreshToken = result.refreshToken },
).getOrThrow()

emailAuthn.sessions.revokeSession(
    revokeSessionRequest { refreshToken = refreshed.refreshToken },
).getOrThrow()
```

A secret key may also revoke by name (`revokeSessionRequest { name = "projects/…/users/…/sessions/…" }`) and call `revokeUserSessions`, `authenticateSession`, `getSession`, and `listSessions`.

## Publishable keys

A publishable key (`ea_pk_…`) may call only the four `flows` methods, `sessions.refreshSession`, `sessions.revokeSession` by refresh token, and `projectConfig.getProjectConfig`. Every other method fails with `SECRET_KEY_REQUIRED`, as do `EMAIL_DELIVERY_RETURNED`, `skipSession`, `requestId`, and naming a `user` or `session` in `createFlow`; `endUserIpAddress` and `endUserAgent` are read only from a secret key. A request that carries an `Origin` header must come from one of the project's allowed origins, or it fails with `ORIGIN_NOT_ALLOWED`; a native app sends no `Origin` and is not restricted.

## Errors

Every error is a `ConnectException` with a Connect `Code`. `reasonOf` returns its reason, an `ErrorReason`. Branch on the reason, not the message:

```kotlin
import com.connectrpc.ResponseMessage
import com.emailauthn.reasonOf
import com.emailauthn.v1.ErrorReason

when (val response = emailAuthn.flows.advanceFlow(request)) {
    is ResponseMessage.Success -> response.message.result.user

    is ResponseMessage.Failure -> when (reasonOf(response.cause)) {
        ErrorReason.ERROR_REASON_CODE_INCORRECT -> askAgain()

        ErrorReason.ERROR_REASON_CHALLENGE_EXPIRED,
        ErrorReason.ERROR_REASON_CHALLENGE_FAILED,
        -> sendANewCode()

        ErrorReason.ERROR_REASON_FLOW_EXPIRED,
        ErrorReason.ERROR_REASON_FLOW_FAILED,
        -> startOver()

        else -> throw response.cause
    }
}
```

`reasonOf` (`Errors.reasonOf` from Java) returns `ERROR_REASON_UNSPECIFIED` for `null`, for an error that is not from EmailAuthn, and for a reason newer than this version of the SDK. The reason comes from the error's `google.rpc.ErrorInfo` detail, whose domain is `ERROR_DOMAIN`; `ErrorInfo` is in `proto-google-common-protos`, which this library exposes.

## Access tokens

Verify an access token locally against the project's published keys with `TokenVerifier`. Its issuer, `{base URL}/projects/{project}`, is the "Token issuer" on the project's API keys page. Create one verifier per issuer and share it; `verifier.project` is the project ID, from which the names the API takes are built:

```kotlin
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

val authenticator = Authenticator("https://auth.example.com/api/projects/<project>")
val signedIn = authenticator.authenticate(accessToken)
```

`TokenVerifier(issuer)` throws `IllegalArgumentException` unless the issuer is an http or https URL ending in `/projects/{project}` (a trailing slash is ignored); it makes no request. `verify` accepts RS256, ES256, and EdDSA and nothing else, and checks the signature against the key the token's `kid` names, `typ` `at+jwt` (so an ID token is refused), `iss`, that `aud` is the project ID or, for an OpenID Connect session, an array that contains it, `exp` (and `nbf` when present), and that `sub` and `sid` are set. Any failure throws `com.emailauthn.InvalidTokenException`, whose `reason` says which check failed. EdDSA tokens need Java 15 or later, the first with Ed25519 in the JDK: on Java 11 to 14 the verifier skips Ed25519 keys and refuses their tokens.

The verifier fetches `{issuer}/.well-known/jwks.json` on the first verification, refetches it once it is 10 minutes old, and refetches at once when a token names a key it does not have, at most once every 30 seconds. One fetch runs at a time and other verifications wait for it, so `verify` blocks only then; a fetch times out after 10 seconds. A failed refetch keeps the keys it has; with none, the token is refused. A second constructor argument takes your own `OkHttpClient`. Signatures and keys are handled by [jose4j](https://bitbucket.org/b_c/jose4j), which logs through SLF4J.

`verify` returns `AccessTokenClaims`:

| Property | Claim | Type |
| --- | --- | --- |
| `issuer` | `iss` | `String` |
| `subject` | `sub` | `String`, the user ID |
| `audience` | `aud` | `List<String>` |
| `expiresAt` | `exp` | `Instant` |
| `issuedAt` | `iat` | `Instant?` |
| `tokenId` | `jti` | `String` |
| `sessionId` | `sid` | `String`, the session ID |
| `clientId` | `client_id` | `String`: the project, or the OpenID Connect client |
| `authTime` | `auth_time` | `Instant?` |
| `acr` | `acr` | `String`: `aal1`, or `aal2` after a second factor |
| `amr` | `amr` | `List<String>` |
| `scope` | `scope` | `String?`, set for OpenID Connect sessions |
| `email` | `email` | `String` |
| `emailVerified` | `email_verified` | `Boolean` |
| `groups` | `groups` | `List<String>`, group IDs |
| `externalId` | `external_id` | `String?` |
| `claims` | `claims` | `Map<String, Any?>`, the user's custom claims as JSON values (`String`, `Long`, `Double`, `Boolean`, `List`, `Map`, `null`) |

A claim the token lacks reads as an empty string or list, `false`, or `null` as the table shows; claims this version does not know are ignored. Local verification does not see a revoked session until its access token expires. `emailAuthn.sessions.authenticateSession` asks the server (secret key) and does.

## Names

`sub` and `sid` are bare IDs; the API takes `projects/{project}/users/{user}` and `projects/{project}/users/{user}/sessions/{session}`. `userName(project, user)` and `sessionName(project, user, session)` in `com.emailauthn` build them (`Names.userName` from Java); `parseUserName(name)` returns `project to user` and `parseSessionName(name)` returns `Triple(project, user, session)`, each throwing `IllegalArgumentException` for a name the server would refuse.

## Webhooks

Verify the signature over the raw request body before trusting it:

```kotlin
import com.emailauthn.WebhookSignatureException
import com.emailauthn.v1.EventType
import com.emailauthn.verifyWebhook

fun handleWebhook(signatureHeader: String?, body: ByteArray): Int = try {
    val event = verifyWebhook(System.getenv("EMAILAUTHN_WEBHOOK_SECRET"), signatureHeader, body)
    if (event.type == EventType.EVENT_TYPE_USER_CREATED) {
        println("${event.endUser} ${event.email}")
    }
    204
} catch (e: WebhookSignatureException) {
    400
}
```

The first argument is the endpoint's signing secret (`whsec_…`), the second the value of the `EmailAuthn-Signature` header (`WEBHOOK_SIGNATURE_HEADER`), and the third the body's bytes as received. `verifyWebhook` (`Webhooks.verifyWebhook` from Java) checks the header (`t=…,v1=…`, HMAC-SHA256 of `{t}.{body}` with the secret) in constant time and refuses a timestamp further than `tolerance` from now (`DEFAULT_WEBHOOK_TOLERANCE`, five minutes). Of several `v1` values, one match is enough. A failed check, a missing header included, throws `WebhookSignatureException`, whose `reason` says which; an empty secret throws `IllegalArgumentException`; a body that is signed but is not an `Event` throws `InvalidProtocolBufferException`.

`event.name` (`events/{event}`), like the `EmailAuthn-Event-Id` header (`WEBHOOK_EVENT_ID_HEADER`), is the same on every retry of one event: use it to deduplicate. `event.type` is an `EventType`; the dotted form (`session.created`) is in the `EmailAuthn-Event` header. `event.endUser` names the user the event concerns; `event.user` is that user as it was when the event was written, and `event.session` the session, for session events. Unknown fields are ignored and an event type newer than this SDK reads as `EVENT_TYPE_UNSPECIFIED`.

## Development

This repository is generated: do not edit it here. `src/gen` is the output of `protoc-gen-java` and `protoc-gen-kotlin` 37.0 and `protoc-gen-connect-kotlin` 0.10.0 on the Edition 2024 files in `proto/emailauthn/v1` of the [EmailAuthn repository](https://github.com/MicahParks/emailauthn); everything else is copied from its `clients/kotlin/`. Change those and run `clients/generate.sh kotlin`.

`./gradlew build` compiles and runs the unit tests. `src/test/kotlin/com/emailauthn/readme/` holds the access-token code above, and `ReadmeSnippetsTest` runs it against tokens the server signed, serving their key set on `127.0.0.1:18473`. `WebhooksTest` checks `verifyWebhook` against a webhook the server signed. With `EMAILAUTHN_API_KEY` set to the secret key of a project kept for testing and `EMAILAUTHN_BASE_URL` to its instance's API base URL (and optionally `EMAILAUTHN_ISSUER` and `EMAILAUTHN_PUBLISHABLE_KEY`), `RoundTripTest` signs in against that server.

## License

Apache-2.0, copyright Hypoxia, LLC. See [LICENSE](LICENSE).
