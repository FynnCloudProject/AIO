import Crypto
import Foundation
import Testing
@testable import FynnCloudAIOCore

@Suite("Release Verification")
struct ReleaseVerificationTests {
    private static let sampleDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

    private static var validImages: [String: String] {
        [
            "aio": "ghcr.io/fynncloudproject/aio:2026.12.01@\(sampleDigest)",
            "proxy": "caddy:2.11.9-alpine@\(sampleDigest)",
            "db": "pgvector/pgvector:0.7.4-pg16@\(sampleDigest)",
            "redis": "redis:7.4.1-alpine@\(sampleDigest)",
            "server": "ghcr.io/fynncloudproject/server:2026.12.01@\(sampleDigest)",
            "web": "ghcr.io/fynncloudproject/web:2026.12.01@\(sampleDigest)",
        ]
    }

    @Test("Verifies valid signatures and rejects tampered or unpinned manifests")
    func signatureAndDigestValidation() throws {
        let privKey = P256.Signing.PrivateKey()
        let pubPEM = privKey.publicKey.pemRepresentation

        let manifest = AIOReleaseManifest(
            version: "2026.12.01",
            channel: .stable,
            publishedAt: "2026-12-01T12:00:00Z",
            releaseNotes: "Security release",
            images: Self.validImages
        )
        let signed = try ReleaseVerifier.sign(manifest: manifest, privateKey: privKey)
        #expect(try ReleaseVerifier.verify(envelope: signed, publicKeyPEM: pubPEM) == manifest)

        var tamperedImages = manifest.images
        tamperedImages["server"] = "ghcr.io/attacker/evil:1.2.0@\(Self.sampleDigest)"
        let tamperedEnvelope = AIOSignedReleaseEnvelope(
            manifest: .init(
                version: manifest.version,
                channel: manifest.channel,
                publishedAt: manifest.publishedAt,
                releaseNotes: manifest.releaseNotes,
                images: tamperedImages
            ),
            signatureBase64: signed.signatureBase64
        )
        #expect(throws: ReleaseVerifier.VerificationError.signatureMismatch) {
            _ = try ReleaseVerifier.verify(envelope: tamperedEnvelope, publicKeyPEM: pubPEM)
        }

        var unpinnedImages = Self.validImages
        unpinnedImages["proxy"] = "caddy:2.11.9-alpine"
        let signedUnpinned = try ReleaseVerifier.sign(
            manifest: .init(
                version: "2026.12.01",
                channel: .stable,
                publishedAt: "2026-12-01T12:00:00Z",
                releaseNotes: "Missing digest",
                images: unpinnedImages
            ),
            privateKey: privKey
        )
        #expect(throws: ReleaseVerifier.VerificationError.self) {
            _ = try ReleaseVerifier.verify(envelope: signedUnpinned, publicKeyPEM: pubPEM)
        }
    }

    @Test("Enforces key rotation, strict 64-hex digests, expiry, channel binding, repo prefix, and CalVer ordering")
    func hardeningPolicies() throws {
        let key1 = P256.Signing.PrivateKey()
        let key2 = P256.Signing.PrivateKey()

        let manifest = AIOReleaseManifest(
            version: "2026.12.01",
            channel: .stable,
            publishedAt: "2026-12-01T12:00:00Z",
            expiresAt: "2099-01-01T00:00:00Z",
            releaseNotes: "CalVer release",
            images: Self.validImages
        )
        let signed = try ReleaseVerifier.sign(manifest: manifest, privateKey: key2, keyId: "key-2")
        let verified = try ReleaseVerifier.verify(
            envelope: signed,
            trustedPublicKeyPEMs: [key1.publicKey.pemRepresentation, key2.publicKey.pemRepresentation],
            expectedChannel: .stable
        )
        #expect(verified.version == "2026.12.01")

        #expect(throws: ReleaseVerifier.VerificationError.channelMismatch(expected: .beta, actual: .stable)) {
            _ = try ReleaseVerifier.verify(envelope: signed, publicKeyPEM: key2.publicKey.pemRepresentation, expectedChannel: .beta)
        }

        let expired = try ReleaseVerifier.sign(
            manifest: .init(
                version: "2026.12.01",
                channel: .stable,
                publishedAt: "2020-01-01T00:00:00Z",
                expiresAt: "2020-02-01T00:00:00Z",
                releaseNotes: "Expired",
                images: Self.validImages
            ),
            privateKey: key1
        )
        #expect(throws: ReleaseVerifier.VerificationError.manifestExpired(expiresAt: "2020-02-01T00:00:00Z")) {
            _ = try ReleaseVerifier.verify(envelope: expired, publicKeyPEM: key1.publicKey.pemRepresentation)
        }

        var shortDigestImages = Self.validImages
        shortDigestImages["proxy"] = "caddy:2.11.9-alpine@sha256:1234"
        let signedShort = try ReleaseVerifier.sign(
            manifest: .init(
                version: "2026.12.01",
                channel: .stable,
                publishedAt: "2026-12-01T12:00:00Z",
                releaseNotes: "Short digest",
                images: shortDigestImages
            ),
            privateKey: key1
        )
        #expect(throws: ReleaseVerifier.VerificationError.self) {
            _ = try ReleaseVerifier.verify(envelope: signedShort, publicKeyPEM: key1.publicKey.pemRepresentation)
        }

        var badRepoImages = Self.validImages
        badRepoImages["server"] = "ghcr.io/attacker/server:2026.12.01@\(Self.sampleDigest)"
        let signedBadRepo = try ReleaseVerifier.sign(
            manifest: .init(
                version: "2026.12.01",
                channel: .stable,
                publishedAt: "2026-12-01T12:00:00Z",
                releaseNotes: "Disallowed repo",
                images: badRepoImages
            ),
            privateKey: key1
        )
        #expect(throws: ReleaseVerifier.VerificationError.self) {
            _ = try ReleaseVerifier.verify(envelope: signedBadRepo, publicKeyPEM: key1.publicKey.pemRepresentation)
        }

        #expect(UpdateManager.compareVersions("2026.12.01", "1.0.0") == 1)
        #expect(UpdateManager.compareVersions("2026.12.01.1", "2026.12.01") == 1)
        #expect(UpdateManager.compareVersions("2026.12.02", "2026.12.01.9") == 1)
        #expect(UpdateManager.compareVersions("1.2.0-beta.2", "1.2.0-beta.1") == 1)
        #expect(UpdateManager.compareVersions("1.2.0", "1.2.0-beta.2") == 1)
    }
}
