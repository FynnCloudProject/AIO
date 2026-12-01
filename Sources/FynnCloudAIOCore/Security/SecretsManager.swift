import Crypto
import Foundation
import Vapor

#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Manages `0600` secret files on disk and the single-use setup claim token.
public actor SecretsManager {
    public enum SecretName: String, CaseIterable, Sendable {
        case dbPassword = "db_password"
        case redisPassword = "redis_password"
        case jwtSecret = "jwt_secret"
        case encryptionKey = "encryption_key"
        case euroofficeJwtSecret = "eurooffice_jwt_secret"
        case livekitApiKey = "livekit_api_key"
        case livekitApiSecret = "livekit_api_secret"
        case aioHmacSecret = "aio_hmac_secret"
        case resticPassword = "restic_password"
        case backupS3AccessKeyId = "backup_s3_access_key_id"
        case backupS3SecretAccessKey = "backup_s3_secret_access_key"
        case backupSftpPrivateKey = "backup_sftp_private_key"
        case backupSftpKnownHosts = "backup_sftp_known_hosts"
    }

    private struct StoredSetupToken: Codable, Sendable {
        var tokenSHA256Hex: String
        var createdAt: Date
        var expiresAt: Date
        var claimedAt: Date?
    }

    public let secretsDirectory: String
    private let setupTokenPath: String
    private let serverExtraEnvPath: String

    public init(dataDirectory: String) {
        self.secretsDirectory = (dataDirectory as NSString).appendingPathComponent("secrets")
        self.setupTokenPath = (self.secretsDirectory as NSString).appendingPathComponent("setup_token.json")
        self.serverExtraEnvPath = (self.secretsDirectory as NSString).appendingPathComponent("server_extra_env.json")
    }

    /// Ensures `/data/secrets` exists (`0700`) and all core secrets are generated with mode `0600`.
    public func ensureInitialized() throws {
        let fm = FileManager.default
        try SecureFileIO.ensurePrivateDirectory(at: secretsDirectory, mode: 0o700)

        let requiredSecrets: [(SecretName, Int, Bool)] = [
            (.dbPassword, 24, true),        // hex (alphanumeric, URI-safe)
            (.redisPassword, 24, true),     // hex
            (.jwtSecret, 32, false),        // base64
            (.encryptionKey, 32, false),    // base64 (256-bit)
            (.euroofficeJwtSecret, 32, true),
            (.livekitApiSecret, 32, true),  // 64-char hex secret (>= 32 chars required by LiveKit)
            (.aioHmacSecret, 32, true),
            (.resticPassword, 32, true),
        ]

        for (name, byteCount, hexEncoding) in requiredSecrets {
            let filePath = path(for: name)
            if !fm.fileExists(atPath: filePath) {
                let value = hexEncoding ? randomHex(bytes: byteCount) : randomBase64(bytes: byteCount)
                try writeSecretFile(path: filePath, value: value)
            } else {
                setPermissions(path: filePath, mode: 0o600)
            }
        }

        let livekitKeyPath = path(for: .livekitApiKey)
        if !fm.fileExists(atPath: livekitKeyPath) {
            try writeSecretFile(path: livekitKeyPath, value: "API" + randomHex(bytes: 8))
        } else {
            setPermissions(path: livekitKeyPath, mode: 0o600)
        }
    }

    public func path(for name: SecretName) -> String {
        (secretsDirectory as NSString).appendingPathComponent(name.rawValue)
    }

    public func read(_ name: SecretName) throws -> String {
        let filePath = path(for: name)
        guard FileManager.default.fileExists(atPath: filePath) else {
            try ensureInitialized()
            let retry = try String(contentsOfFile: filePath, encoding: .utf8)
            return retry.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return try String(contentsOfFile: filePath, encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    public func readOptional(_ name: SecretName) -> String? {
        let filePath = path(for: name)
        guard let raw = try? String(contentsOfFile: filePath, encoding: .utf8) else { return nil }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    public func write(_ name: SecretName, value: String) throws {
        try ensureInitialized()
        try writeSecretFile(path: path(for: name), value: value.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    // MARK: - One-Time Setup Claim Token

    /// Issues a fresh single-use setup token valid for `ttlSeconds` (default 30 minutes).
    /// Only the SHA-256 digest is persisted on disk.
    public func issueSetupToken(ttlSeconds: TimeInterval = 1800) throws -> String {
        try ensureInitialized()
        // If already claimed, refuse to issue a new setup token unless explicitly reset on disk.
        if let existing = loadSetupTokenRecord(), existing.claimedAt != nil {
            throw Abort(.conflict, reason: "Initial setup has already been claimed.")
        }

        let rawToken = randomURLSafeToken(bytes: 24)
        let digestHex = sha256Hex(rawToken)
        let now = Date()
        let record = StoredSetupToken(
            tokenSHA256Hex: digestHex,
            createdAt: now,
            expiresAt: now.addingTimeInterval(ttlSeconds),
            claimedAt: nil
        )
        try saveSetupTokenRecord(record)
        return rawToken
    }

    public func isSetupClaimed() -> Bool {
        guard let record = loadSetupTokenRecord() else {
            return false
        }
        return record.claimedAt != nil
    }

    public func isSetupTokenRequired() -> Bool {
        guard let record = loadSetupTokenRecord() else {
            return false
        }
        return record.claimedAt == nil
    }

    /// Validates a setup token without consuming it yet (used for pre-claim restore-from-backup during setup).
    public func verifyUnclaimedSetupToken(_ candidate: String) throws {
        guard let record = loadSetupTokenRecord() else {
            throw Abort(.forbidden, reason: "No active setup token exists. Run `fynncloud-aio setup` to generate one.")
        }
        if record.claimedAt != nil {
            throw Abort(.forbidden, reason: "Setup token has already been claimed.")
        }
        if Date() > record.expiresAt {
            throw Abort(.unauthorized, reason: "Setup token has expired. Run `fynncloud-aio setup` to issue a new link.")
        }
        let candidateHex = sha256Hex(candidate.trimmingCharacters(in: .whitespacesAndNewlines))
        guard constantTimeEqual(candidateHex, record.tokenSHA256Hex) else {
            throw Abort(.unauthorized, reason: "Invalid setup token.")
        }
    }

    /// Atomically verifies and permanently consumes the one-time setup token.
    public func claimSetupToken(_ candidate: String) throws {
        try verifyUnclaimedSetupToken(candidate)
        guard var record = loadSetupTokenRecord() else {
            throw Abort(.forbidden, reason: "No active setup token exists.")
        }
        record.claimedAt = Date()
        try saveSetupTokenRecord(record)
    }

    /// Marks initial setup as already claimed (used when migrating an existing populated instance).
    public func markSetupClaimed() throws {
        try ensureInitialized()
        let now = Date()
        let record = StoredSetupToken(
            tokenSHA256Hex: sha256Hex("migrated-\(randomHex(bytes: 16))"),
            createdAt: now,
            expiresAt: now,
            claimedAt: now
        )
        try saveSetupTokenRecord(record)
    }

    // MARK: - Preserved Extra Server Environment (e.g. S3, SSO, AI, SMTP from Compose migration)

    public func readServerExtraEnv() -> [String: String] {
        guard let data = FileManager.default.contents(atPath: serverExtraEnvPath),
              let decoded = try? JSONDecoder().decode([String: String].self, from: data)
        else {
            return [:]
        }
        return decoded
    }

    public func writeServerExtraEnv(_ env: [String: String]) throws {
        try ensureInitialized()
        if env.isEmpty {
            try? FileManager.default.removeItem(atPath: serverExtraEnvPath)
            return
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(env)
        try SecureFileIO.writePrivateFile(data: data, to: serverExtraEnvPath, mode: 0o600)
    }

    // MARK: - Recovery Kit & Diagnostics

    public func exportRecoveryKit(stack: StackSpec) throws -> AIORecoveryKit {
        try ensureInitialized()
        return AIORecoveryKit(
            generatedAt: Date(),
            domain: stack.domain,
            encryptionKey: try read(.encryptionKey),
            backupPassword: try read(.resticPassword),
            databasePassword: try read(.dbPassword),
            backupRepository: stack.backup.repository
        )
    }

    /// Checks that all secret files on disk have mode `0600` (no group/other read or write bits).
    public func auditPermissions() -> (allSecure: Bool, insecureFiles: [String]) {
        let fm = FileManager.default
        guard let entries = try? fm.contentsOfDirectory(atPath: secretsDirectory) else {
            return (true, [])
        }
        var insecure: [String] = []
        for entry in entries {
            let full = (secretsDirectory as NSString).appendingPathComponent(entry)
            if let attrs = try? fm.attributesOfItem(atPath: full),
               let perms = attrs[.posixPermissions] as? Int {
                if (perms & 0o077) != 0 {
                    insecure.append("\(entry) (0\(String(perms, radix: 8)))")
                }
            }
        }
        return (insecure.isEmpty, insecure)
    }

    // MARK: - Private Helpers

    private func loadSetupTokenRecord() -> StoredSetupToken? {
        guard let data = FileManager.default.contents(atPath: setupTokenPath) else { return nil }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try? decoder.decode(StoredSetupToken.self, from: data)
    }

    private func saveSetupTokenRecord(_ record: StoredSetupToken) throws {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let data = try encoder.encode(record)
        try SecureFileIO.writePrivateFile(data: data, to: setupTokenPath, mode: 0o600)
    }

    private func writeSecretFile(path: String, value: String) throws {
        let data = Data((value + "\n").utf8)
        try SecureFileIO.writePrivateFile(data: data, to: path, mode: 0o600)
    }

    private func setPermissions(path: String, mode: mode_t) {
        _ = chmod(path, mode)
    }

    private func randomHex(bytes count: Int) -> String {
        [UInt8].random(count: count).map { String(format: "%02x", $0) }.joined()
    }

    private func randomBase64(bytes count: Int) -> String {
        Data([UInt8].random(count: count)).base64EncodedString()
    }

    private func randomURLSafeToken(bytes count: Int) -> String {
        Data([UInt8].random(count: count))
            .base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private func sha256Hex(_ input: String) -> String {
        SHA256.hash(data: Data(input.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    private func constantTimeEqual(_ a: String, _ b: String) -> Bool {
        let aBytes = Array(a.utf8)
        let bBytes = Array(b.utf8)
        guard aBytes.count == bBytes.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<aBytes.count {
            diff |= aBytes[i] ^ bBytes[i]
        }
        return diff == 0
    }
}

