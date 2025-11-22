import Foundation
import Crypto
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
#if canImport(Security)
import Security
#endif

// MARK: - OAuth Configuration

public struct GitLabOAuthConfig: Sendable {
    public let clientID: String
    public let clientSecret: String?
    public let redirectURI: String
    public let scopes: [String]
    public let baseURL: String

    public var authorizationURL: String {
        "\(baseURL)/oauth/authorize"
    }

    public var tokenURL: String {
        "\(baseURL)/oauth/token"
    }

    public var revokeURL: String {
        "\(baseURL)/oauth/revoke"
    }

    public var userInfoURL: String {
        "\(baseURL)/api/v4/user"
    }

    public init(
        clientID: String,
        clientSecret: String? = nil,
        redirectURI: String,
        scopes: [String] = ["read_user", "openid", "profile", "email"],
        baseURL: String = "https://gitlab.com"
    ) {
        self.clientID = clientID
        self.clientSecret = clientSecret
        self.redirectURI = redirectURI
        self.scopes = scopes
        self.baseURL = baseURL.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
    }

    public var scopeString: String {
        scopes.joined(separator: " ")
    }
}

// MARK: - Token Response

public struct GitLabTokenResponse: Codable, Sendable {
    public let accessToken: String
    public let refreshToken: String?
    public let tokenType: String
    public let scope: String?
    public let expiresIn: Int?
    public let createdAt: Int?
    public let expiresAt: Date?

    enum CodingKeys: String, CodingKey {
        case accessToken = "access_token"
        case refreshToken = "refresh_token"
        case tokenType = "token_type"
        case scope
        case expiresIn = "expires_in"
        case createdAt = "created_at"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        accessToken = try container.decode(String.self, forKey: .accessToken)
        refreshToken = try container.decodeIfPresent(String.self, forKey: .refreshToken)
        tokenType = try container.decode(String.self, forKey: .tokenType)
        scope = try container.decodeIfPresent(String.self, forKey: .scope)
        expiresIn = try container.decodeIfPresent(Int.self, forKey: .expiresIn)
        createdAt = try container.decodeIfPresent(Int.self, forKey: .createdAt)

        if let expiresIn = expiresIn {
            if let createdAt = createdAt {
                expiresAt = Date(timeIntervalSince1970: TimeInterval(createdAt + expiresIn))
            } else {
                expiresAt = Date().addingTimeInterval(TimeInterval(expiresIn))
            }
        } else {
            expiresAt = nil
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(accessToken, forKey: .accessToken)
        try container.encodeIfPresent(refreshToken, forKey: .refreshToken)
        try container.encode(tokenType, forKey: .tokenType)
        try container.encodeIfPresent(scope, forKey: .scope)
        try container.encodeIfPresent(expiresIn, forKey: .expiresIn)
        try container.encodeIfPresent(createdAt, forKey: .createdAt)
    }

    /// Check if the token is expired or will expire soon
    public func isExpired(threshold: TimeInterval = 60) -> Bool {
        guard let expiresAt = expiresAt else {
            return false
        }
        return Date().addingTimeInterval(threshold) >= expiresAt
    }
}

// MARK: - GitLab User

public struct GitLabUser: Codable, Sendable {
    public let id: Int
    public let username: String
    public let name: String?
    public let email: String?
    public let avatarURL: String?
    public let webURL: String?
    public let bio: String?
    public let location: String?
    public let publicEmail: String?
    public let state: String?
    public let isAdmin: Bool?
    public let canCreateGroup: Bool?
    public let canCreateProject: Bool?
    public let twoFactorEnabled: Bool?
    public let external: Bool?
    public let privateProfile: Bool?
    public let commitEmail: String?

    enum CodingKeys: String, CodingKey {
        case id, username, name, email, bio, location, state, external
        case avatarURL = "avatar_url"
        case webURL = "web_url"
        case publicEmail = "public_email"
        case isAdmin = "is_admin"
        case canCreateGroup = "can_create_group"
        case canCreateProject = "can_create_project"
        case twoFactorEnabled = "two_factor_enabled"
        case privateProfile = "private_profile"
        case commitEmail = "commit_email"
    }
}

// MARK: - PKCE Helper

public struct PKCEParameters: Sendable {
    public let codeVerifier: String
    public let codeChallenge: String
    public let state: String

    public init() {
        self.state = Self.generateState()
        self.codeVerifier = Self.generateCodeVerifier()
        self.codeChallenge = Self.generateCodeChallenge(from: codeVerifier)
    }

    private static func generateState() -> String {
        var bytes = [UInt8](repeating: 0, count: 32)
        fillRandomBytes(&bytes)
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    private static func generateCodeVerifier() -> String {
        var bytes = [UInt8](repeating: 0, count: 32)
        fillRandomBytes(&bytes)
        return Data(bytes).base64URLEncodedString()
    }

    private static func fillRandomBytes(_ bytes: inout [UInt8]) {
        #if canImport(Security)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        #else
        for i in bytes.indices {
            bytes[i] = UInt8.random(in: 0...255)
        }
        #endif
    }

    private static func generateCodeChallenge(from verifier: String) -> String {
        let data = Data(verifier.utf8)
        let hash = SHA256.hash(data: data)
        return Data(hash).base64URLEncodedString()
    }
}

// MARK: - OAuth Error

public enum GitLabOAuthError: Error, LocalizedError {
    case invalidURL
    case networkError(Error)
    case invalidResponse
    case tokenExchangeFailed(String)
    case missingCodeVerifier
    case userFetchFailed(String)
    case invalidState
    case tokenRevocationFailed(String)
    case unsupportedGrantType

    public var errorDescription: String? {
        switch self {
        case .invalidURL:
            return "Invalid OAuth URL"
        case .networkError(let error):
            return "Network error: \(error.localizedDescription)"
        case .invalidResponse:
            return "Invalid response from server"
        case .tokenExchangeFailed(let message):
            return "Token exchange failed: \(message)"
        case .missingCodeVerifier:
            return "Missing code verifier for token exchange"
        case .userFetchFailed(let message):
            return "Failed to fetch user info: \(message)"
        case .invalidState:
            return "Invalid state parameter - possible CSRF attack"
        case .tokenRevocationFailed(let message):
            return "Token revocation failed: \(message)"
        case .unsupportedGrantType:
            return "Unsupported grant type"
        }
    }
}

// MARK: - OAuth Client

public actor GitLabOAuthClient {
    private var currentPKCE: PKCEParameters?
    private let config: GitLabOAuthConfig
    private let urlSession: URLSession

    public init(config: GitLabOAuthConfig, urlSession: URLSession = .shared) {
        self.config = config
        self.urlSession = urlSession
    }

    /// Generate the authorization URL for OAuth login
    /// - Returns: Tuple containing the authorization URL and PKCE parameters
    public func generateAuthorizationURL() -> (url: URL, pkce: PKCEParameters)? {
        let pkce = PKCEParameters()
        currentPKCE = pkce

        var components = URLComponents(string: config.authorizationURL)
        components?.queryItems = [
            URLQueryItem(name: "client_id", value: config.clientID),
            URLQueryItem(name: "redirect_uri", value: config.redirectURI),
            URLQueryItem(name: "response_type", value: "code"),
            URLQueryItem(name: "scope", value: config.scopeString),
            URLQueryItem(name: "state", value: pkce.state),
            URLQueryItem(name: "code_challenge", value: pkce.codeChallenge),
            URLQueryItem(name: "code_challenge_method", value: "S256")
        ]

        guard let url = components?.url else {
            return nil
        }

        return (url, pkce)
    }

    /// Exchange authorization code for tokens
    /// - Parameters:
    ///   - code: The authorization code received from the callback
    ///   - codeVerifier: The PKCE code verifier (optional if using stored PKCE)
    /// - Returns: Token response containing access and refresh tokens
    public func exchangeCodeForTokens(
        code: String,
        codeVerifier: String? = nil
    ) async throws -> GitLabTokenResponse {
        let verifier: String
        if let codeVerifier = codeVerifier {
            verifier = codeVerifier
        } else if let storedPKCE = currentPKCE {
            verifier = storedPKCE.codeVerifier
        } else {
            throw GitLabOAuthError.missingCodeVerifier
        }

        guard let url = URL(string: config.tokenURL) else {
            throw GitLabOAuthError.invalidURL
        }

        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")

        var bodyParams = [
            "client_id": config.clientID,
            "code": code,
            "grant_type": "authorization_code",
            "redirect_uri": config.redirectURI,
            "code_verifier": verifier
        ]

        if let clientSecret = config.clientSecret {
            bodyParams["client_secret"] = clientSecret
        }

        request.httpBody = bodyParams
            .map { "\($0.key)=\($0.value.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? $0.value)" }
            .joined(separator: "&")
            .data(using: .utf8)

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await urlSession.data(for: request)
        } catch {
            throw GitLabOAuthError.networkError(error)
        }

        guard let httpResponse = response as? HTTPURLResponse else {
            throw GitLabOAuthError.invalidResponse
        }

        if httpResponse.statusCode != 200 {
            let errorMessage = String(data: data, encoding: .utf8) ?? "Unknown error"
            throw GitLabOAuthError.tokenExchangeFailed(errorMessage)
        }

        do {
            let tokenResponse = try JSONDecoder().decode(GitLabTokenResponse.self, from: data)
            currentPKCE = nil
            return tokenResponse
        } catch {
            throw GitLabOAuthError.invalidResponse
        }
    }

    /// Refresh access token using refresh token
    /// - Parameter refreshToken: The refresh token
    /// - Returns: New token response
    public func refreshAccessToken(refreshToken: String) async throws -> GitLabTokenResponse {
        guard let url = URL(string: config.tokenURL) else {
            throw GitLabOAuthError.invalidURL
        }

        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")

        var bodyParams = [
            "grant_type": "refresh_token",
            "client_id": config.clientID,
            "refresh_token": refreshToken
        ]

        if let clientSecret = config.clientSecret {
            bodyParams["client_secret"] = clientSecret
        }

        request.httpBody = bodyParams
            .map { "\($0.key)=\($0.value.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? $0.value)" }
            .joined(separator: "&")
            .data(using: .utf8)

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await urlSession.data(for: request)
        } catch {
            throw GitLabOAuthError.networkError(error)
        }

        guard let httpResponse = response as? HTTPURLResponse else {
            throw GitLabOAuthError.invalidResponse
        }

        if httpResponse.statusCode != 200 {
            let errorMessage = String(data: data, encoding: .utf8) ?? "Unknown error"
            throw GitLabOAuthError.tokenExchangeFailed(errorMessage)
        }

        do {
            return try JSONDecoder().decode(GitLabTokenResponse.self, from: data)
        } catch {
            throw GitLabOAuthError.invalidResponse
        }
    }

    /// Revoke an access or refresh token
    /// - Parameter token: The token to revoke
    public func revokeToken(_ token: String) async throws {
        guard let url = URL(string: config.revokeURL) else {
            throw GitLabOAuthError.invalidURL
        }

        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")

        var bodyParams = [
            "client_id": config.clientID,
            "token": token
        ]

        if let clientSecret = config.clientSecret {
            bodyParams["client_secret"] = clientSecret
        }

        request.httpBody = bodyParams
            .map { "\($0.key)=\($0.value.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? $0.value)" }
            .joined(separator: "&")
            .data(using: .utf8)

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await urlSession.data(for: request)
        } catch {
            throw GitLabOAuthError.networkError(error)
        }

        guard let httpResponse = response as? HTTPURLResponse else {
            throw GitLabOAuthError.invalidResponse
        }

        if httpResponse.statusCode != 200 {
            let errorMessage = String(data: data, encoding: .utf8) ?? "Unknown error"
            throw GitLabOAuthError.tokenRevocationFailed(errorMessage)
        }
    }

    /// Fetch authenticated user information
    /// - Parameter accessToken: The access token
    /// - Returns: GitLab user information
    public func fetchUser(accessToken: String) async throws -> GitLabUser {
        guard let url = URL(string: config.userInfoURL) else {
            throw GitLabOAuthError.invalidURL
        }

        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Accept")

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await urlSession.data(for: request)
        } catch {
            throw GitLabOAuthError.networkError(error)
        }

        guard let httpResponse = response as? HTTPURLResponse else {
            throw GitLabOAuthError.invalidResponse
        }

        if httpResponse.statusCode != 200 {
            let errorMessage = String(data: data, encoding: .utf8) ?? "Unknown error"
            throw GitLabOAuthError.userFetchFailed(errorMessage)
        }

        do {
            return try JSONDecoder().decode(GitLabUser.self, from: data)
        } catch {
            throw GitLabOAuthError.invalidResponse
        }
    }

    /// Validate state parameter
    /// - Parameter state: The state parameter from callback
    /// - Returns: True if state is valid
    public func validateState(_ state: String) -> Bool {
        return currentPKCE?.state == state
    }

    /// Clear stored PKCE parameters
    public func clearPKCE() {
        currentPKCE = nil
    }

    /// Get current configuration
    public func getConfig() -> GitLabOAuthConfig {
        return config
    }
}

// MARK: - Data Extension

extension Data {
    func base64URLEncodedString() -> String {
        base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
