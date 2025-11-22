import XCTest
@testable import SwiftGlabOAuth

final class SwiftGlabOAuthTests: XCTestCase {

    func testConfigInitialization() {
        let config = GitLabOAuthConfig(
            clientID: "test-client-id",
            clientSecret: "test-secret",
            redirectURI: "myapp://callback",
            scopes: ["read_user", "api"],
            baseURL: "https://gitlab.example.com"
        )

        XCTAssertEqual(config.clientID, "test-client-id")
        XCTAssertEqual(config.clientSecret, "test-secret")
        XCTAssertEqual(config.redirectURI, "myapp://callback")
        XCTAssertEqual(config.scopes, ["read_user", "api"])
        XCTAssertEqual(config.baseURL, "https://gitlab.example.com")
        XCTAssertEqual(config.scopeString, "read_user api")
        XCTAssertEqual(config.authorizationURL, "https://gitlab.example.com/oauth/authorize")
        XCTAssertEqual(config.tokenURL, "https://gitlab.example.com/oauth/token")
        XCTAssertEqual(config.revokeURL, "https://gitlab.example.com/oauth/revoke")
        XCTAssertEqual(config.userInfoURL, "https://gitlab.example.com/api/v4/user")
    }

    func testConfigDefaultValues() {
        let config = GitLabOAuthConfig(
            clientID: "test-client-id",
            redirectURI: "myapp://callback"
        )

        XCTAssertEqual(config.baseURL, "https://gitlab.com")
        XCTAssertEqual(config.scopes, ["read_user", "openid", "profile", "email"])
        XCTAssertNil(config.clientSecret)
    }

    func testConfigTrimsTrailingSlash() {
        let config = GitLabOAuthConfig(
            clientID: "test",
            redirectURI: "myapp://callback",
            baseURL: "https://gitlab.example.com/"
        )

        XCTAssertEqual(config.baseURL, "https://gitlab.example.com")
    }

    func testPKCEParametersGeneration() {
        let pkce1 = PKCEParameters()
        let pkce2 = PKCEParameters()

        XCTAssertNotEqual(pkce1.state, pkce2.state)
        XCTAssertNotEqual(pkce1.codeVerifier, pkce2.codeVerifier)
        XCTAssertNotEqual(pkce1.codeChallenge, pkce2.codeChallenge)

        XCTAssertFalse(pkce1.codeVerifier.isEmpty)
        XCTAssertFalse(pkce1.codeChallenge.isEmpty)
        XCTAssertFalse(pkce1.state.isEmpty)

        XCTAssertTrue(pkce1.codeVerifier.count >= 43)
        XCTAssertEqual(pkce1.state.count, 64)
    }

    func testAuthorizationURLGeneration() async {
        let config = GitLabOAuthConfig(
            clientID: "test-client-id",
            redirectURI: "myapp://callback",
            scopes: ["read_user"]
        )

        let client = GitLabOAuthClient(config: config)
        let result = await client.generateAuthorizationURL()

        XCTAssertNotNil(result)

        guard let (url, pkce) = result else {
            XCTFail("Failed to generate authorization URL")
            return
        }

        let components = URLComponents(url: url, resolvingAgainstBaseURL: false)
        XCTAssertNotNil(components)

        let queryItems = components?.queryItems ?? []
        let queryDict = Dictionary(uniqueKeysWithValues: queryItems.compactMap { item -> (String, String)? in
            guard let value = item.value else { return nil }
            return (item.name, value)
        })

        XCTAssertEqual(queryDict["client_id"], "test-client-id")
        XCTAssertEqual(queryDict["redirect_uri"], "myapp://callback")
        XCTAssertEqual(queryDict["response_type"], "code")
        XCTAssertEqual(queryDict["scope"], "read_user")
        XCTAssertEqual(queryDict["state"], pkce.state)
        XCTAssertEqual(queryDict["code_challenge"], pkce.codeChallenge)
        XCTAssertEqual(queryDict["code_challenge_method"], "S256")
    }

    func testStateValidation() async {
        let config = GitLabOAuthConfig(
            clientID: "test-client-id",
            redirectURI: "myapp://callback"
        )

        let client = GitLabOAuthClient(config: config)
        let result = await client.generateAuthorizationURL()

        guard let (_, pkce) = result else {
            XCTFail("Failed to generate authorization URL")
            return
        }

        let validState = await client.validateState(pkce.state)
        XCTAssertTrue(validState)

        let invalidState = await client.validateState("invalid-state")
        XCTAssertFalse(invalidState)
    }

    func testClearPKCE() async {
        let config = GitLabOAuthConfig(
            clientID: "test-client-id",
            redirectURI: "myapp://callback"
        )

        let client = GitLabOAuthClient(config: config)
        let result = await client.generateAuthorizationURL()

        guard let (_, pkce) = result else {
            XCTFail("Failed to generate authorization URL")
            return
        }

        var validState = await client.validateState(pkce.state)
        XCTAssertTrue(validState)

        await client.clearPKCE()

        validState = await client.validateState(pkce.state)
        XCTAssertFalse(validState)
    }

    func testTokenResponseDecoding() throws {
        let json = """
        {
            "access_token": "test-access-token",
            "token_type": "bearer",
            "expires_in": 7200,
            "refresh_token": "test-refresh-token",
            "scope": "read_user api",
            "created_at": 1700000000
        }
        """

        let data = json.data(using: .utf8)!
        let tokenResponse = try JSONDecoder().decode(GitLabTokenResponse.self, from: data)

        XCTAssertEqual(tokenResponse.accessToken, "test-access-token")
        XCTAssertEqual(tokenResponse.tokenType, "bearer")
        XCTAssertEqual(tokenResponse.expiresIn, 7200)
        XCTAssertEqual(tokenResponse.refreshToken, "test-refresh-token")
        XCTAssertEqual(tokenResponse.scope, "read_user api")
        XCTAssertEqual(tokenResponse.createdAt, 1700000000)
        XCTAssertNotNil(tokenResponse.expiresAt)
    }

    func testTokenResponseMinimalDecoding() throws {
        let json = """
        {
            "access_token": "test-access-token",
            "token_type": "bearer"
        }
        """

        let data = json.data(using: .utf8)!
        let tokenResponse = try JSONDecoder().decode(GitLabTokenResponse.self, from: data)

        XCTAssertEqual(tokenResponse.accessToken, "test-access-token")
        XCTAssertEqual(tokenResponse.tokenType, "bearer")
        XCTAssertNil(tokenResponse.refreshToken)
        XCTAssertNil(tokenResponse.expiresIn)
        XCTAssertNil(tokenResponse.scope)
        XCTAssertNil(tokenResponse.expiresAt)
    }

    func testTokenResponseIsExpired() throws {
        let json = """
        {
            "access_token": "test-access-token",
            "token_type": "bearer",
            "expires_in": 1,
            "created_at": 1000000000
        }
        """

        let data = json.data(using: .utf8)!
        let tokenResponse = try JSONDecoder().decode(GitLabTokenResponse.self, from: data)

        XCTAssertTrue(tokenResponse.isExpired())
    }

    func testGitLabUserDecoding() throws {
        let json = """
        {
            "id": 12345,
            "username": "testuser",
            "name": "Test User",
            "email": "test@example.com",
            "avatar_url": "https://gitlab.com/avatar.png",
            "web_url": "https://gitlab.com/testuser",
            "bio": "Test bio",
            "location": "Test Location",
            "public_email": "public@example.com",
            "state": "active",
            "is_admin": false,
            "can_create_group": true,
            "can_create_project": true,
            "two_factor_enabled": true,
            "external": false,
            "private_profile": false,
            "commit_email": "commit@example.com"
        }
        """

        let data = json.data(using: .utf8)!
        let user = try JSONDecoder().decode(GitLabUser.self, from: data)

        XCTAssertEqual(user.id, 12345)
        XCTAssertEqual(user.username, "testuser")
        XCTAssertEqual(user.name, "Test User")
        XCTAssertEqual(user.email, "test@example.com")
        XCTAssertEqual(user.avatarURL, "https://gitlab.com/avatar.png")
        XCTAssertEqual(user.webURL, "https://gitlab.com/testuser")
        XCTAssertEqual(user.bio, "Test bio")
        XCTAssertEqual(user.location, "Test Location")
        XCTAssertEqual(user.publicEmail, "public@example.com")
        XCTAssertEqual(user.state, "active")
        XCTAssertEqual(user.isAdmin, false)
        XCTAssertEqual(user.canCreateGroup, true)
        XCTAssertEqual(user.canCreateProject, true)
        XCTAssertEqual(user.twoFactorEnabled, true)
        XCTAssertEqual(user.external, false)
        XCTAssertEqual(user.privateProfile, false)
        XCTAssertEqual(user.commitEmail, "commit@example.com")
    }

    func testGitLabUserMinimalDecoding() throws {
        let json = """
        {
            "id": 12345,
            "username": "testuser"
        }
        """

        let data = json.data(using: .utf8)!
        let user = try JSONDecoder().decode(GitLabUser.self, from: data)

        XCTAssertEqual(user.id, 12345)
        XCTAssertEqual(user.username, "testuser")
        XCTAssertNil(user.name)
        XCTAssertNil(user.email)
    }

    func testOAuthErrorDescriptions() {
        let errors: [GitLabOAuthError] = [
            .invalidURL,
            .networkError(NSError(domain: "test", code: 1, userInfo: [NSLocalizedDescriptionKey: "Test error"])),
            .invalidResponse,
            .tokenExchangeFailed("Exchange failed"),
            .missingCodeVerifier,
            .userFetchFailed("Fetch failed"),
            .invalidState,
            .tokenRevocationFailed("Revocation failed"),
            .unsupportedGrantType
        ]

        for error in errors {
            XCTAssertNotNil(error.errorDescription)
            XCTAssertFalse(error.errorDescription!.isEmpty)
        }
    }

    func testBase64URLEncoding() {
        let testData = Data([0xFF, 0xFE, 0xFD])
        let encoded = testData.base64URLEncodedString()

        XCTAssertFalse(encoded.contains("+"))
        XCTAssertFalse(encoded.contains("/"))
        XCTAssertFalse(encoded.contains("="))
    }
}
