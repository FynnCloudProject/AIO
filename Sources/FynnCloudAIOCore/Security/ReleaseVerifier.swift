import Crypto
import Foundation
import Vapor

/// Verifies P-256 ECDSA signatures on FynnCloud release manifests and enforces `@sha256:` image digest pinning,
/// channel binding, manifest expiration, and trusted repository prefixes.
public enum ReleaseVerifier {
    /// Embedded trusted FynnCloud Release Signing Public Keys (P-256 SPKI PEM, named_curve).
    /// Generate with `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve`
    /// (multiple keys allow zero-downtime key rotation), or supply via `AIO_RELEASE_PUBLIC_KEY_PEM`.
    public static let defaultPublicKeyPEMs: [String] = [
        """
        -----BEGIN PUBLIC KEY-----
        MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE4Mh2L5dNEGNvj2ug/qpAMizpqjeh
        NgM9/arkNClAKuPCFQkwKWbusRu0dTAel+ik2M/3CS5GfQOS0OGqQkxRpA==
        -----END PUBLIC KEY-----
        """,
    ]

    /// Trusted repository prefix for first-party FynnCloud images.
    public static let firstPartyComponents: Set<String> = ["server", "web", "aio"]
    public static let trustedFirstPartyPrefix = "ghcr.io/fynncloudproject/"

    public enum VerificationError: Error, CustomStringConvertible, Equatable {
        case invalidPublicKey
        case invalidSignatureEncoding
        case signatureMismatch
        case channelMismatch(expected: ReleaseChannel, actual: ReleaseChannel)
        case manifestExpired(expiresAt: String)
        case invalidExpirationTimestamp(String)
        case missingRequiredComponent(String)
        case unpinnedImageDigest(component: String, image: String)
        case unsafeImageReference(component: String, image: String)
        case disallowedRepository(component: String, image: String)

        public var description: String {
            switch self {
            case .invalidPublicKey:
                return "No valid release verification public key is configured. Embed a P-256 public key or set AIO_RELEASE_PUBLIC_KEY_PEM."
            case .invalidSignatureEncoding:
                return "Release manifest signature is not valid Base64/ECDSA."
            case .signatureMismatch:
                return "Release manifest cryptographic signature verification failed."
            case .channelMismatch(let expected, let actual):
                return "Release manifest channel '\(actual.rawValue)' does not match expected channel '\(expected.rawValue)'."
            case .manifestExpired(let ts):
                return "Release manifest expired at '\(ts)'."
            case .invalidExpirationTimestamp(let ts):
                return "Release manifest contains an invalid expiresAt timestamp '\(ts)'."
            case .missingRequiredComponent(let comp):
                return "Release manifest is missing required core image '\(comp)'."
            case .unpinnedImageDigest(let comp, let img):
                return "Release image '\(img)' for '\(comp)' must be pinned by a valid 64-hex @sha256 digest."
            case .unsafeImageReference(let comp, let img):
                return "Release image '\(img)' for '\(comp)' contains unsafe characters."
            case .disallowedRepository(let comp, let img):
                return "First-party release image '\(img)' for '\(comp)' is not from '\(ReleaseVerifier.trustedFirstPartyPrefix)'."
            }
        }
    }

    public static let requiredCoreComponents = ["proxy", "db", "redis", "server", "web"]

    /// Parses one or more concatenated `-----BEGIN PUBLIC KEY-----` PEM blocks.
    public static func extractPEMBlocks(from raw: String) -> [String] {
        let marker = "-----BEGIN PUBLIC KEY-----"
        let endMarker = "-----END PUBLIC KEY-----"
        var blocks: [String] = []
        var searchRange = raw.startIndex..<raw.endIndex
        while let start = raw.range(of: marker, range: searchRange),
              let end = raw.range(of: endMarker, range: start.upperBound..<raw.endIndex)
        {
            let block = String(raw[start.lowerBound..<end.upperBound]).trimmingCharacters(in: .whitespacesAndNewlines)
            if !block.isEmpty {
                blocks.append(block)
            }
            searchRange = end.upperBound..<raw.endIndex
        }
        return blocks
    }

    public static func resolveTrustedPublicKeys(explicitPEMs: [String]? = nil) throws -> [P256.Signing.PublicKey] {
        let rawBlocks: [String]
        if let explicitPEMs {
            rawBlocks = explicitPEMs.flatMap { extractPEMBlocks(from: $0) }
        } else if let envPEM = Environment.get("AIO_RELEASE_PUBLIC_KEY_PEM"),
                  !envPEM.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        {
            rawBlocks = extractPEMBlocks(from: envPEM)
        } else {
            rawBlocks = defaultPublicKeyPEMs.flatMap { extractPEMBlocks(from: $0) }
        }

        let keys = rawBlocks.compactMap { try? P256.Signing.PublicKey(pemRepresentation: $0) }
        guard !keys.isEmpty else {
            throw VerificationError.invalidPublicKey
        }
        return keys
    }

    public static func verify(
        envelope: AIOSignedReleaseEnvelope,
        publicKeyPEM: String? = nil,
        trustedPublicKeyPEMs: [String]? = nil,
        expectedChannel: ReleaseChannel? = nil,
        allowCustomFirstPartyRepos: Bool = false,
        now: Date = Date()
    ) throws -> AIOReleaseManifest {
        let explicitPEMs: [String]?
        if let trustedPublicKeyPEMs {
            explicitPEMs = trustedPublicKeyPEMs
        } else if let publicKeyPEM {
            explicitPEMs = [publicKeyPEM]
        } else {
            explicitPEMs = nil
        }

        let publicKeys = try resolveTrustedPublicKeys(explicitPEMs: explicitPEMs)

        guard let sigData = Data(base64Encoded: envelope.signatureBase64) else {
            throw VerificationError.invalidSignatureEncoding
        }

        let signature: P256.Signing.ECDSASignature
        if let derSig = try? P256.Signing.ECDSASignature(derRepresentation: sigData) {
            signature = derSig
        } else if let rawSig = try? P256.Signing.ECDSASignature(rawRepresentation: sigData) {
            signature = rawSig
        } else {
            throw VerificationError.invalidSignatureEncoding
        }

        let payload = try envelope.manifest.canonicalSigningBytes()
        guard publicKeys.contains(where: { $0.isValidSignature(signature, for: payload) }) else {
            throw VerificationError.signatureMismatch
        }

        if let expectedChannel, envelope.manifest.channel != expectedChannel {
            throw VerificationError.channelMismatch(expected: expectedChannel, actual: envelope.manifest.channel)
        }

        if let expiresAtRaw = envelope.manifest.expiresAt?.trimmingCharacters(in: .whitespacesAndNewlines),
           !expiresAtRaw.isEmpty
        {
            let iso = ISO8601DateFormatter()
            iso.formatOptions = [.withInternetDateTime]
            let isoFrac = ISO8601DateFormatter()
            isoFrac.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            guard let expiresDate = iso.date(from: expiresAtRaw) ?? isoFrac.date(from: expiresAtRaw) else {
                throw VerificationError.invalidExpirationTimestamp(expiresAtRaw)
            }
            guard expiresDate >= now else {
                throw VerificationError.manifestExpired(expiresAt: expiresAtRaw)
            }
        }

        for reqComp in requiredCoreComponents {
            guard let img = envelope.manifest.images[reqComp], !img.isEmpty else {
                throw VerificationError.missingRequiredComponent(reqComp)
            }
        }

        let allowCustom = allowCustomFirstPartyRepos
            || (Environment.get("AIO_ALLOW_CUSTOM_RELEASE_REPOS") ?? "false").lowercased() == "true"

        for (comp, image) in envelope.manifest.images {
            guard ContainerPolicyEngine.isSafeImageReference(image) else {
                throw VerificationError.unsafeImageReference(component: comp, image: image)
            }
            guard ContainerPolicyEngine.hasValidSHA256Digest(image) else {
                throw VerificationError.unpinnedImageDigest(component: comp, image: image)
            }
            if !allowCustom && firstPartyComponents.contains(comp) {
                guard image.lowercased().hasPrefix(trustedFirstPartyPrefix) else {
                    throw VerificationError.disallowedRepository(component: comp, image: image)
                }
            }
        }

        return envelope.manifest
    }

    /// Helper for tests & CI tooling to sign a release manifest with a P-256 private key.
    public static func sign(
        manifest: AIOReleaseManifest,
        privateKey: P256.Signing.PrivateKey,
        keyId: String? = nil
    ) throws -> AIOSignedReleaseEnvelope {
        let payload = try manifest.canonicalSigningBytes()
        let sig = try privateKey.signature(for: payload)
        return AIOSignedReleaseEnvelope(
            manifest: manifest,
            signatureBase64: sig.derRepresentation.base64EncodedString(),
            keyId: keyId
        )
    }
}

