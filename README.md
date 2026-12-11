# com.anyoauth:anyoauth-client

Google and GitHub login for your app. [Quickstart](https://anyoauth.com/docs/) · [Frontend integrations](https://anyoauth.com/docs/frontend-integrations/) · [Custom integration](https://anyoauth.com/docs/custom-integration/)

## Install

JDK 17/Kotlin 2.2.20: run `gradle publishToMavenLocal` and use `mavenLocal()` with `implementation("com.anyoauth:anyoauth-client:0.1.0")`, or build with `node build.mjs`.

The new helpers are in the updated source; initial published `0.1.0` packages predate them. Registry publication and GitHub source distribution are separate steps.

## Use your backend

Open your backend's login route to sign in. Its confidential SDK verifies the result and establishes the application session. Client secrets stay on the backend. Browser-only OAuth is deferred. Native callbacks must use HTTPS or HTTP loopback; app-resume behavior is application-owned.

For existing code integrations, local helpers remain available:

```kotlin
import com.anyoauth.*

fun env(key: String, fallback: String): String = System.getenv(key) ?: fallback
fun main() {
val client = AnyOAuth(env("ANYOAUTH_CLIENT_ID", "YOUR_CLIENT_ID"), env("ANYOAUTH_API_ORIGIN", "https://api.anyoauth.com"))

val transaction = client.createLoginAttempt()
// Persist the transaction in the initiating session.
val authorizationUrl = client.createLoginURL(provider = "google", redirectUri = env("ANYOAUTH_REDIRECT_URI", "https://your-app.example/auth/callback"), state = transaction.state, codeChallenge = transaction.codeChallenge)
}
```

Persist the generated attempt before navigation and validate the callback against its saved state and expiry. Your backend redeems the code with the original verifier and client secret. [Callback protection](https://anyoauth.com/docs/redirects/).

## Reference and compatibility

[sdk.json](sdk.json) defines public methods, inputs, outputs and supported managed integrations. [schema.json](schema.json) contains HTTP and SDK models. Field names stay camelCase; methods use the language's normal casing. Existing SDK methods and HTTP payloads remain compatible.

- `createLoginAttempt`
- `createLoginURL`
- `validateLoginCallback`

## Verify

Run `node verify.mjs` with the native toolchain installed. Tests use local fixtures, not production credentials.

License: MIT.

## Source and releases

Repository: https://github.com/AnyOAuth/anyoauth-kotlin

Initial source prerelease: https://github.com/AnyOAuth/anyoauth-kotlin/releases/tag/v0.2.0. See the installation section for availability of the new API. Source is generated in the AnyOAuth monorepo; propose changes there so every language stays aligned. Registry publication and GitHub distribution are separate release steps.
