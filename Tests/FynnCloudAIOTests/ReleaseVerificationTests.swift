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

    @Test("Embedded defaultPublicKeyPEMs are valid named-curve P-256 keys")
    func embeddedDefaultKeysAreValid() throws {
        for pem in ReleaseVerifier.defaultPublicKeyPEMs {
            _ = try P256.Signing.PublicKey(pemRepresentation: pem)
        }
    }

    @Test("Manifests signed by scripts/build-release-manifest.sh (jq + openssl) verify in ReleaseVerifier")
    func shellScriptSignedManifestVerifies() throws {
        // Locate scripts/build-release-manifest.sh relative to this test file.
        let repoRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let scriptPath = repoRoot.appendingPathComponent("scripts/build-release-manifest.sh").path

        // Skip script invocation cleanly if jq is absent (e.g. minimal swift:6.0 container),
        // while still verifying OpenSSL ECDSA DER compatibility directly below.
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("fynncloud-openssl-sign-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let keyPath = tmpDir.appendingPathComponent("key.pem").path
        let pubPath = tmpDir.appendingPathComponent("pub.pem").path

        func run(_ executable: String, _ args: [String], env: [String: String]? = nil) throws -> Int32 {
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: executable)
            proc.arguments = args
            if let env {
                var merged = ProcessInfo.processInfo.environment
                for (k, v) in env { merged[k] = v }
                proc.environment = merged
            }
            proc.standardOutput = FileHandle.nullDevice
            proc.standardError = FileHandle.nullDevice
            try proc.run()
            proc.waitUntilExit()
            return proc.terminationStatus
        }

        #expect(try run("/usr/bin/env", ["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-pkeyopt", "ec_param_enc:named_curve", "-out", keyPath]) == 0)
        #expect(try run("/usr/bin/env", ["openssl", "pkey", "-in", keyPath, "-pubout", "-out", pubPath]) == 0)
        let pubPEM = try String(contentsOfFile: pubPath, encoding: .utf8)

        // Direct OpenSSL DER signature check against Swift canonicalSigningBytes()
        let manifest = AIOReleaseManifest(
            version: "2026.12.01",
            channel: .stable,
            publishedAt: "2026-12-01T12:00:00Z",
            expiresAt: "2099-01-01T00:00:00Z",
            releaseNotes: "Release with /slashes/ and \"quotes\"",
            images: Self.validImages
        )
        let payloadPath = tmpDir.appendingPathComponent("payload.json").path
        let sigPath = tmpDir.appendingPathComponent("sig.der").path
        try manifest.canonicalSigningBytes().write(to: URL(fileURLWithPath: payloadPath))
        #expect(try run("/usr/bin/env", ["openssl", "dgst", "-sha256", "-sign", keyPath, "-out", sigPath, payloadPath]) == 0)
        let sigData = try Data(contentsOf: URL(fileURLWithPath: sigPath))
        let directEnvelope = AIOSignedReleaseEnvelope(
            manifest: manifest,
            signatureBase64: sigData.base64EncodedString(),
            keyId: "openssl-direct"
        )
        #expect(try ReleaseVerifier.verify(envelope: directEnvelope, publicKeyPEM: pubPEM, expectedChannel: .stable) == manifest)

        // Full scripts/build-release-manifest.sh end-to-end check when jq is available
        if (try? run("/usr/bin/env", ["which", "jq"])) == 0 {
            let channelsPath = tmpDir.appendingPathComponent("channels.json").path
            let outPath = tmpDir.appendingPathComponent("stable.json").path
            let channelsObj: [String: Any] = [
                "stable": [
                    "version": "2026.12.01",
                    "releaseNotes": "Release with /slashes/ and \"quotes\"",
                    "images": Self.validImages,
                ]
            ]
            let channelsData = try JSONSerialization.data(withJSONObject: channelsObj)
            try channelsData.write(to: URL(fileURLWithPath: channelsPath))

            let exitCode = try run(
                "/usr/bin/env",
                ["bash", scriptPath, "stable", outPath],
                env: [
                    "CHANNELS_FILE": channelsPath,
                    "KEY_FILE": keyPath,
                    "KEY_ID": "fynncloud-2026",
                ]
            )
            #expect(exitCode == 0)

            let signedData = try Data(contentsOf: URL(fileURLWithPath: outPath))
            let envelope = try JSONDecoder().decode(AIOSignedReleaseEnvelope.self, from: signedData)
            #expect(envelope.keyId == "fynncloud-2026")
            let verified = try ReleaseVerifier.verify(
                envelope: envelope,
                publicKeyPEM: pubPEM,
                expectedChannel: .stable
            )
            #expect(verified.version == "2026.12.01")
            #expect(verified.releaseNotes == "Release with /slashes/ and \"quotes\"")
        }
    }
}
