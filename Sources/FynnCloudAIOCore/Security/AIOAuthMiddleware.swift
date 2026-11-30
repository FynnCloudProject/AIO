import Crypto
import Foundation
import Vapor

/// Signs and verifies requests over the `fynncloud-aio` Unix socket, and issues/verifies
/// single-use step-up tokens for destructive intents (`restore`, `backups:config`, `updates:apply`, `recovery-kit`).
public enum AIOSignatureScheme {
    public static let timestampHeader = "X-AIO-Timestamp"
    public static let signatureHeader = "X-AIO-Signature"
    public static let nonceHeader = "X-AIO-Nonce"
    public static let stepUpHeader = "X-AIO-StepUp-Token"
    public static let maxClockSkewSeconds: Int64 = 120
    public static let maxStepUpTTLSeconds: Int64 = 900

    public static func canonicalString(
        timestamp: Int64,
        nonce: String?,
        method: String,
        path: String,
        bodyHash: String
    ) -> String {
        if let nonce, !nonce.isEmpty {
            return "\(timestamp)\n\(nonce)\n\(method.uppercased())\n\(path)\n\(bodyHash)"
        }
        return "\(timestamp)\n\(method.uppercased())\n\(path)\n\(bodyHash)"
    }

    public static func signRequest(
        secret: String,
        timestamp: Int64,
        method: String,
        path: String,
        body: Data,
        nonce: String? = nil
    ) -> String {
        let bodyHash = SHA256.hash(data: body).map { String(format: "%02x", $0) }.joined()
        let canonical = canonicalString(
            timestamp: timestamp,
            nonce: nonce,
            method: method,
            path: path,
            bodyHash: bodyHash
        )
        let key = SymmetricKey(data: Data(secret.utf8))
        let mac = HMAC<SHA256>.authenticationCode(for: Data(canonical.utf8), using: key)
        return Data(mac).base64EncodedString()
    }

    public static func verifyRequest(
        secret: String,
        timestampHeader: String?,
        signatureHeader: String?,
        method: String,
        path: String,
        body: Data,
        nonceHeader: String? = nil,
        now: Date = Date()
    ) -> Bool {
        guard
            let tsRaw = timestampHeader?.trimmingCharacters(in: .whitespacesAndNewlines),
            let timestamp = Int64(tsRaw),
            let sigBase64 = signatureHeader?.trimmingCharacters(in: .whitespacesAndNewlines),
            let sigData = Data(base64Encoded: sigBase64)
        else {
            return false
        }

        if let nonce = nonceHeader, !nonce.isEmpty {
            guard (8...128).contains(nonce.count),
                  !StackInputValidator.containsControlCharacters(nonce)
            else {
                return false
            }
        }

        // Overflow-safe skew check: avoid `abs(nowSeconds - timestamp)` trapping on extreme timestamps like `Int64.min`.
        let nowSeconds = Int64(now.timeIntervalSince1970)
        let minTimestamp = nowSeconds - maxClockSkewSeconds
        let maxTimestamp = nowSeconds + maxClockSkewSeconds
        guard timestamp >= minTimestamp && timestamp <= maxTimestamp else {
            return false
        }

        let bodyHash = SHA256.hash(data: body).map { String(format: "%02x", $0) }.joined()
        let canonical = canonicalString(
            timestamp: timestamp,
            nonce: nonceHeader?.trimmingCharacters(in: .whitespacesAndNewlines),
            method: method,
            path: path,
            bodyHash: bodyHash
        )
        let key = SymmetricKey(data: Data(secret.utf8))
        return HMAC<SHA256>.isValidAuthenticationCode(sigData, authenticating: Data(canonical.utf8), using: key)
    }

    // MARK: - Step-Up Intent Tokens

    public struct StepUpPayload: Codable, Sendable, Equatable {
        public let action: String
        public let adminId: String
        public let nonce: String
        public let exp: Int64

        public init(action: String, adminId: String, nonce: String = UUID().uuidString, exp: Int64) {
            self.action = action
            self.adminId = adminId
            self.nonce = nonce
            self.exp = exp
        }
    }

    private static func derivedStepUpKey(from rootSecret: String) -> SymmetricKey {
        let inputKey = SymmetricKey(data: Data(rootSecret.utf8))
        return HKDF<SHA256>.deriveKey(
            inputKeyMaterial: inputKey,
            info: Data("fynncloud-aio-step-up-v1".utf8),
            outputByteCount: 32
        )
    }

    public static func issueStepUpToken(
        secret: String,
        action: String,
        adminId: String,
        ttlSeconds: Int64 = 300,
        now: Date = Date()
    ) throws -> String {
        let clampedTTL = min(max(1, ttlSeconds), maxStepUpTTLSeconds)
        let payload = StepUpPayload(
            action: action,
            adminId: adminId,
            exp: Int64(now.timeIntervalSince1970) + clampedTTL
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let payloadBytes = try encoder.encode(payload)
        let payloadB64 = base64URLEncode(payloadBytes)

        let key = derivedStepUpKey(from: secret)
        let mac = HMAC<SHA256>.authenticationCode(for: Data(payloadB64.utf8), using: key)
        let sigB64 = base64URLEncode(Data(mac))
        return "\(payloadB64).\(sigB64)"
    }

    public static func verifyStepUpTokenStateless(
        token: String,
        secret: String,
        expectedAction: String,
        now: Date = Date()
    ) throws -> StepUpPayload {
        let parts = token.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 2 else {
            throw Abort(.forbidden, reason: "Malformed step-up verification token.")
        }
        let payloadB64 = String(parts[0])
        let sigB64 = String(parts[1])

        guard let sigData = base64URLDecode(sigB64),
              let payloadData = base64URLDecode(payloadB64)
        else {
            throw Abort(.forbidden, reason: "Invalid step-up token encoding.")
        }

        let key = derivedStepUpKey(from: secret)
        guard HMAC<SHA256>.isValidAuthenticationCode(sigData, authenticating: Data(payloadB64.utf8), using: key) else {
            throw Abort(.forbidden, reason: "Invalid step-up verification signature.")
        }

        let payload = try JSONDecoder().decode(StepUpPayload.self, from: payloadData)
        let nowSec = Int64(now.timeIntervalSince1970)
        guard payload.exp >= nowSec else {
            throw Abort(.forbidden, reason: "Step-up verification expired. Please re-verify your identity.")
        }
        // Reject excessively long-lived forged step-up tokens.
        guard payload.exp <= nowSec + maxStepUpTTLSeconds + maxClockSkewSeconds else {
            throw Abort(.forbidden, reason: "Step-up verification TTL exceeds maximum permitted lifetime.")
        }
        guard (8...128).contains(payload.nonce.count),
              !StackInputValidator.containsControlCharacters(payload.nonce)
        else {
            throw Abort(.forbidden, reason: "Invalid step-up token nonce.")
        }
        guard !payload.adminId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw Abort(.forbidden, reason: "Step-up token is missing admin identity.")
        }
        // Strictly require exact action match (no wildcard `*` bypass).
        guard payload.action == expectedAction else {
            throw Abort(
                .forbidden,
                reason: "Step-up token is scoped to '\(payload.action)', cannot authorize '\(expectedAction)'."
            )
        }
        return payload
    }

    private static func base64URLEncode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private static func base64URLDecode(_ str: String) -> Data? {
        var b64 = str
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = b64.count % 4
        if rem > 0 {
            b64 += String(repeating: "=", count: 4 - rem)
        }
        return Data(base64Encoded: b64)
    }
}

/// Tracks consumed step-up nonces (persisted to disk when configured) so destructive intent tokens
/// remain strictly single-use even across supervisor restarts.
public actor StepUpNonceGuard {
    private var consumedNonces: [String: Int64] = [:]
    private let persistencePath: String?

    public init(persistencePath: String? = nil) {
        self.persistencePath = persistencePath
        if let persistencePath,
           let data = FileManager.default.contents(atPath: persistencePath),
           let loaded = try? JSONDecoder().decode([String: Int64].self, from: data)
        {
            let nowSec = Int64(Date().timeIntervalSince1970)
            self.consumedNonces = loaded.filter { $0.value >= nowSec }
        }
    }

    public func verifyAndConsume(
        token: String?,
        secret: String,
        expectedAction: String,
        now: Date = Date()
    ) throws -> AIOSignatureScheme.StepUpPayload {
        guard let token = token?.trimmingCharacters(in: .whitespacesAndNewlines), !token.isEmpty else {
            throw Abort(.forbidden, reason: "Step-up reauthentication required for '\(expectedAction)'.")
        }

        let payload = try AIOSignatureScheme.verifyStepUpTokenStateless(
            token: token,
            secret: secret,
            expectedAction: expectedAction,
            now: now
        )

        let nowSec = Int64(now.timeIntervalSince1970)
        consumedNonces = consumedNonces.filter { $0.value >= nowSec }

        if consumedNonces[payload.nonce] != nil {
            throw Abort(.forbidden, reason: "Step-up verification token has already been used.")
        }
        consumedNonces[payload.nonce] = payload.exp
        persistIfConfigured()
        return payload
    }

    private func persistIfConfigured() {
        guard let persistencePath else { return }
        if let data = try? JSONEncoder().encode(consumedNonces) {
            try? SecureFileIO.writePrivateFile(data: data, to: persistencePath, mode: 0o600)
        }
    }
}

/// Short-lived replay guard tracking seen `X-AIO-Nonce` values on `/v1/*` socket requests.
public actor RequestReplayGuard {
    private var seenNonces: [String: Int64] = [:]
    private let maxTrackedEntries = 10_000

    public init() {}

    public func recordAndCheck(nonce: String, now: Date = Date()) -> Bool {
        let nowSec = Int64(now.timeIntervalSince1970)
        let expiry = nowSec + AIOSignatureScheme.maxClockSkewSeconds * 2
        if seenNonces.count > maxTrackedEntries / 2 {
            seenNonces = seenNonces.filter { $0.value >= nowSec }
        }
        if let existingExp = seenNonces[nonce], existingExp >= nowSec {
            return false
        }
        if seenNonces.count >= maxTrackedEntries {
            seenNonces = seenNonces.filter { $0.value >= nowSec }
        }
        seenNonces[nonce] = expiry
        return true
    }
}

/// Append-only `0600` supervisor audit logger for privileged intent execution.
public actor AIOAuditLogger {
    private struct AuditEntry: Codable {
        let timestamp: String
        let action: String
        let adminId: String?
        let detail: String
    }

    private let logPath: String

    public init(dataDirectory: String) {
        self.logPath = (dataDirectory as NSString).appendingPathComponent("audit.log")
    }

    public func record(action: String, adminId: String? = nil, detail: String = "") {
        let entry = AuditEntry(
            timestamp: ISO8601DateFormatter().string(from: Date()),
            action: action,
            adminId: adminId,
            detail: detail
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        if let data = try? encoder.encode(entry), let line = String(data: data, encoding: .utf8) {
            try? SecureFileIO.appendPrivateLine(line, to: logPath, mode: 0o600)
        }
    }
}

/// Vapor middleware authenticating all `/v1/*` intent calls with `aio_hmac_secret`.
public struct AIOAuthMiddleware: AsyncMiddleware {
    private let secrets: SecretsManager
    private let replayGuard: RequestReplayGuard

    public init(secrets: SecretsManager, replayGuard: RequestReplayGuard = RequestReplayGuard()) {
        self.secrets = secrets
        self.replayGuard = replayGuard
    }

    public func respond(to request: Request, chainingTo next: any AsyncResponder) async throws -> Response {
        let secret = try await secrets.read(.aioHmacSecret)
        let buffer = try await request.body.collect(max: 2 * 1024 * 1024).get()
        let bodyData = buffer.map { Data(buffer: $0) } ?? Data()

        // Authenticate BOTH path AND query string (e.g. `DELETE /v1/apps/:id?purge=true`) to prevent query tampering
        // and stay strictly aligned with `AIOManagerClient` on `fynncloud-server`.
        let signedTarget: String
        if let query = request.url.query, !query.isEmpty {
            signedTarget = "\(request.url.path)?\(query)"
        } else {
            signedTarget = request.url.path
        }

        let nonce = request.headers.first(name: AIOSignatureScheme.nonceHeader)?
            .trimmingCharacters(in: .whitespacesAndNewlines)

        let isValid = AIOSignatureScheme.verifyRequest(
            secret: secret,
            timestampHeader: request.headers.first(name: AIOSignatureScheme.timestampHeader),
            signatureHeader: request.headers.first(name: AIOSignatureScheme.signatureHeader),
            method: request.method.rawValue,
            path: signedTarget,
            body: bodyData,
            nonceHeader: nonce
        )

        guard isValid else {
            throw Abort(.unauthorized, reason: "Invalid or missing AIO socket HMAC signature.")
        }

        if let nonce, !nonce.isEmpty {
            let fresh = await replayGuard.recordAndCheck(nonce: nonce)
            guard fresh else {
                throw Abort(.unauthorized, reason: "Replayed AIO request nonce.")
            }
        }

        return try await next.respond(to: request)
    }
}
