# SwiftGlabOAuth

A minimal OAuth 2.0 + PKCE authentication library for GitLab on iOS/macOS apps.

## Features

- OAuth 2.0 with PKCE (Proof Key for Code Exchange) support
- Support for GitLab.com and self-hosted GitLab instances
- Async/await API
- Thread-safe actor-based design
- Cross-platform support (iOS, macOS, tvOS, watchOS, Linux)
- Token refresh and revocation
- Fetch authenticated user information

## Requirements

- iOS 15.0+ / macOS 12.0+ / tvOS 15.0+ / watchOS 8.0+
- Swift 5.9+

## Installation

### Swift Package Manager

Add the following to your `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/kookyleo/swift-glab-oauth.git", from: "0.1.0")
]
```

Or add it through Xcode:
1. File > Add Package Dependencies
2. Enter the repository URL

## Usage

### Configuration

```swift
import SwiftGlabOAuth

// For GitLab.com
let config = GitLabOAuthConfig(
    clientID: "your-client-id",
    clientSecret: "your-client-secret", // Optional for public clients
    redirectURI: "your-app-scheme://callback",
    scopes: ["read_user", "openid", "profile", "email"]
)

// For self-hosted GitLab
let selfHostedConfig = GitLabOAuthConfig(
    clientID: "your-client-id",
    redirectURI: "your-app-scheme://callback",
    scopes: ["read_user", "api"],
    baseURL: "https://gitlab.example.com"
)

let client = GitLabOAuthClient(config: config)
```

### Generate Authorization URL

```swift
// Generate authorization URL with PKCE
if let (url, pkce) = await client.generateAuthorizationURL() {
    // Open url in browser/ASWebAuthenticationSession
    // Save pkce.codeVerifier for later use
}
```

### Exchange Code for Tokens

```swift
// After user authorizes, exchange the code for tokens
do {
    let tokens = try await client.exchangeCodeForTokens(code: authorizationCode)
    print("Access Token: \(tokens.accessToken)")
    print("Token Type: \(tokens.tokenType)")
    print("Scope: \(tokens.scope ?? "N/A")")
    print("Expires At: \(tokens.expiresAt?.description ?? "N/A")")
} catch {
    print("Error: \(error)")
}
```

### Fetch User Information

```swift
do {
    let user = try await client.fetchUser(accessToken: tokens.accessToken)
    print("Username: \(user.username)")
    print("Name: \(user.name ?? "N/A")")
    print("Email: \(user.email ?? "N/A")")
    print("Is Admin: \(user.isAdmin ?? false)")
} catch {
    print("Error: \(error)")
}
```

### Refresh Access Token

```swift
do {
    let newTokens = try await client.refreshAccessToken(refreshToken: savedRefreshToken)
    // Update stored tokens
} catch {
    print("Error refreshing token: \(error)")
}
```

### Revoke Token

```swift
do {
    try await client.revokeToken(tokens.accessToken)
    print("Token revoked successfully")
} catch {
    print("Error revoking token: \(error)")
}
```

### Check Token Expiration

```swift
// Check if token is expired or will expire within 60 seconds
if tokens.isExpired(threshold: 60) {
    // Refresh the token
    let newTokens = try await client.refreshAccessToken(refreshToken: tokens.refreshToken!)
}
```

### iOS/macOS Integration Example

```swift
import AuthenticationServices
import SwiftGlabOAuth

class AuthManager: NSObject, ASWebAuthenticationPresentationContextProviding {
    let config = GitLabOAuthConfig(
        clientID: "your-client-id",
        redirectURI: "your-app-scheme://callback"
    )
    lazy var oauthClient = GitLabOAuthClient(config: config)
    var savedCodeVerifier: String?

    func startLogin() async {
        guard let (url, pkce) = await oauthClient.generateAuthorizationURL() else {
            return
        }

        savedCodeVerifier = pkce.codeVerifier

        let session = ASWebAuthenticationSession(
            url: url,
            callbackURLScheme: "your-app-scheme"
        ) { [weak self] callbackURL, error in
            guard let self = self,
                  let callbackURL = callbackURL,
                  let code = URLComponents(url: callbackURL, resolvingAgainstBaseURL: false)?
                    .queryItems?.first(where: { $0.name == "code" })?.value else {
                return
            }

            Task {
                do {
                    let tokens = try await self.oauthClient.exchangeCodeForTokens(
                        code: code,
                        codeVerifier: self.savedCodeVerifier
                    )
                    // Fetch user info
                    let user = try await self.oauthClient.fetchUser(accessToken: tokens.accessToken)
                    // Handle user
                } catch {
                    // Handle error
                }
            }
        }

        session.presentationContextProvider = self
        session.start()
    }

    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        return ASPresentationAnchor()
    }
}
```

## GitLab OAuth Setup

### Creating an OAuth Application

1. Go to GitLab > Settings > Applications (or Admin > Applications for instance-wide)
2. Fill in the application details:
   - Name: Your app name
   - Redirect URI: `your-app-scheme://callback`
   - Confidential: Uncheck for public clients (mobile/desktop apps)
   - Scopes: Select required scopes (e.g., `read_user`, `api`, `openid`)
3. Save and copy the Application ID (client_id)

### Available Scopes

| Scope | Description |
|-------|-------------|
| `api` | Full API access |
| `read_api` | Read-only API access |
| `read_user` | Read user information |
| `read_repository` | Read repository contents |
| `write_repository` | Write to repository |
| `openid` | OpenID Connect authentication |
| `profile` | User profile information |
| `email` | User email address |

## API Reference

### GitLabOAuthConfig

Configuration for GitLab OAuth:
- `clientID` - Your GitLab OAuth App client ID
- `clientSecret` - Your client secret (optional for public clients)
- `redirectURI` - Callback URL registered with GitLab
- `scopes` - Array of OAuth scopes (default: `["read_user", "openid", "profile", "email"]`)
- `baseURL` - GitLab instance URL (default: `"https://gitlab.com"`)

Computed properties:
- `authorizationURL` - OAuth authorization endpoint
- `tokenURL` - Token exchange endpoint
- `revokeURL` - Token revocation endpoint
- `userInfoURL` - User info API endpoint

### GitLabOAuthClient

An actor-based OAuth client for thread-safe token management.

- `generateAuthorizationURL()` - Generate OAuth authorization URL with PKCE
- `exchangeCodeForTokens(code:codeVerifier:)` - Exchange authorization code for tokens
- `refreshAccessToken(refreshToken:)` - Refresh access token
- `revokeToken(_:)` - Revoke an access or refresh token
- `fetchUser(accessToken:)` - Fetch authenticated user information
- `validateState(_:)` - Validate state parameter for CSRF protection
- `clearPKCE()` - Clear stored PKCE parameters
- `getConfig()` - Get current configuration

### GitLabTokenResponse

Token response containing:
- `accessToken` - OAuth access token
- `refreshToken` - OAuth refresh token (optional)
- `tokenType` - Token type (e.g., "bearer")
- `scope` - Granted scopes
- `expiresIn` - Token lifetime in seconds (optional)
- `createdAt` - Token creation timestamp (optional)
- `expiresAt` - Token expiration date (computed)
- `isExpired(threshold:)` - Check if token is expired

### GitLabUser

User information containing:
- `id` - GitLab user ID
- `username` - Username
- `name` - Display name
- `email` - Email address
- `avatarURL` - Profile picture URL
- `webURL` - GitLab profile URL
- `bio` - User bio
- `location` - User location
- `publicEmail` - Public email
- `state` - Account state (e.g., "active")
- `isAdmin` - Admin status
- `canCreateGroup` - Can create groups
- `canCreateProject` - Can create projects
- `twoFactorEnabled` - 2FA status
- `external` - External user flag
- `privateProfile` - Private profile flag
- `commitEmail` - Commit email

### PKCEParameters

PKCE parameters for OAuth flow:
- `codeVerifier` - Random code verifier (43-128 characters)
- `codeChallenge` - SHA256 hash of code verifier (base64url encoded)
- `state` - Random state for CSRF protection

### GitLabOAuthError

Error types:
- `.invalidURL` - Invalid OAuth URL
- `.networkError(Error)` - Network request failed
- `.invalidResponse` - Invalid server response
- `.tokenExchangeFailed(String)` - Token exchange failed
- `.missingCodeVerifier` - PKCE code verifier missing
- `.userFetchFailed(String)` - User fetch failed
- `.invalidState` - Invalid state (possible CSRF)
- `.tokenRevocationFailed(String)` - Token revocation failed
- `.unsupportedGrantType` - Unsupported grant type

## License

Apache License 2.0
