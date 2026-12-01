import Foundation
import Testing
import VaporTesting
@testable import FynnCloudAIOCore

@Suite("Intent API & Auth Security")
struct IntentAPISecurityTests {
    private func signedHeaders(
        secret: String,
        method: String,
        path: String,
        body: Data = Data(),
        nonce: String = UUID().uuidString,
        stepUpToken: String? = nil
    ) -> HTTPHeaders {
        let ts = Int64(Date().timeIntervalSince1970)
        let sig = AIOSignatureScheme.signRequest(
            secret: secret,
            timestamp: ts,
            method: method,
            path: path,
            body: body,
            nonce: nonce
        )
        var headers = HTTPHeaders()
        headers.add(name: AIOSignatureScheme.timestampHeader, value: "\(ts)")
        headers.add(name: AIOSignatureScheme.nonceHeader, value: nonce)
        headers.add(name: AIOSignatureScheme.signatureHeader, value: sig)
        if let stepUpToken {
            headers.add(name: AIOSignatureScheme.stepUpHeader, value: stepUpToken)
        }
        if !body.isEmpty {
            headers.contentType = .json
        }
        return headers
    }

    @Test("SecretsManager enforces 0600 permissions, single-use setup token, and persisted step-up nonces")
    func secretsAndStepUpPersistence() async throws {
        let tempDir = (NSTemporaryDirectory() as NSString).appendingPathComponent("fynncloud-aio-sec-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(atPath: tempDir) }

        let secrets = SecretsManager(dataDirectory: tempDir)
        try await secrets.ensureInitialized()
        #expect((await secrets.auditPermissions()).allSecure)

        let token = try await secrets.issueSetupToken(ttlSeconds: 600)
        #expect(await secrets.isSetupTokenRequired() == true)
        try await secrets.claimSetupToken(token)
        #expect(await secrets.isSetupClaimed() == true)
        await #expect(throws: Abort.self) {
            try await secrets.claimSetupToken(token)
        }

        let hmac = try await secrets.read(.aioHmacSecret)
        let overflowResult = AIOSignatureScheme.verifyRequest(
            secret: hmac,
            timestampHeader: "\(Int64.min)",
            signatureHeader: "AAAA",
            method: "GET",
            path: "/v1/status",
            body: Data()
        )
        #expect(overflowResult == false)

        let wildcardToken = try AIOSignatureScheme.issueStepUpToken(secret: hmac, action: "*", adminId: "admin-1")
        #expect(throws: Abort.self) {
            _ = try AIOSignatureScheme.verifyStepUpTokenStateless(
                token: wildcardToken,
                secret: hmac,
                expectedAction: "restore"
            )
        }

        let noncePath = (tempDir as NSString).appendingPathComponent("consumed_nonces.json")
        let stepUp = try AIOSignatureScheme.issueStepUpToken(secret: hmac, action: "restore", adminId: "admin-1")
        let guard1 = StepUpNonceGuard(persistencePath: noncePath)
        let payload = try await guard1.verifyAndConsume(token: stepUp, secret: hmac, expectedAction: "restore")
        #expect(payload.adminId == "admin-1")

        let guard2 = StepUpNonceGuard(persistencePath: noncePath)
        await #expect(throws: Abort.self) {
            _ = try await guard2.verifyAndConsume(token: stepUp, secret: hmac, expectedAction: "restore")
        }
    }

    @Test("Intent API enforces HMAC, query-string signing, nonce replay, input validation, and fail-closed updates")
    func intentAPIEndToEnd() async throws {
        let tempDir = (NSTemporaryDirectory() as NSString).appendingPathComponent("fynncloud-aio-api-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(atPath: tempDir) }

        setenv("AIO_RELEASE_FEED_URL", "http://127.0.0.1:9", 1)
        defer { unsetenv("AIO_RELEASE_FEED_URL") }

        let config = AIOConfiguration(
            dataDirectory: tempDir,
            socketPath: nil,
            dockerSocketPathOrURL: "http://127.0.0.1:9"
        )

        try await withApp(configure: { app in
            try await configureAIOApplication(app, config: config)
        }) { app in
            let secrets = SecretsManager(dataDirectory: tempDir)
            let hmac = try await secrets.read(.aioHmacSecret)

            try await app.testing().test(.GET, "_ping") { res async in
                #expect(res.status == .ok)
            }
            try await app.testing().test(.GET, "v1/status") { res async in
                #expect(res.status == .unauthorized)
            }

            // Valid request succeeds once; replaying the same nonce fails with 401
            let replayHeaders = signedHeaders(secret: hmac, method: "GET", path: "/v1/status", nonce: "replay-check-1")
            try await app.testing().test(.GET, "v1/status", headers: replayHeaders) { res async throws in
                #expect(res.status == .ok)
                let status = try res.content.decode(AIOStatusResponse.self)
                #expect(status.managed == true)
                #expect(status.components.count == 7)
                #expect(status.components.contains(where: { $0.id == "livekit" }))
                #expect(status.supervisor?.containerName == "fynncloud-aio")
            }
            try await app.testing().test(.GET, "v1/status", headers: replayHeaders) { res async in
                #expect(res.status == .unauthorized)
            }

            // Query-string tampering rejected
            let pathOnlyHeaders = signedHeaders(secret: hmac, method: "DELETE", path: "/v1/apps/talk")
            try await app.testing().test(.DELETE, "v1/apps/talk?purge=true", headers: pathOnlyHeaders) { res async in
                #expect(res.status == .unauthorized)
            }

            // Missing step-up rejected with 403; with step-up, supervisor update fails closed (422) without signed manifest
            let supBody = try JSONEncoder().encode(AIOSupervisorUpdateRequest(channel: .stable))
            try await app.testing().test(
                .POST,
                "v1/supervisor/update",
                headers: signedHeaders(secret: hmac, method: "POST", path: "/v1/supervisor/update", body: supBody),
                body: .init(data: supBody)
            ) { res async in
                #expect(res.status == .forbidden)
            }

            let supStepUp = try AIOSignatureScheme.issueStepUpToken(secret: hmac, action: "updates:apply", adminId: "admin-1")
            try await app.testing().test(
                .POST,
                "v1/supervisor/update",
                headers: signedHeaders(secret: hmac, method: "POST", path: "/v1/supervisor/update", body: supBody, stepUpToken: supStepUp),
                body: .init(data: supBody)
            ) { res async in
                #expect(res.status == .unprocessableEntity)
            }

            // Stack update with tampered/invalid signed envelope is rejected with 422 before touching containers
            let fakeManifest = AIOReleaseManifest(
                version: "2026.12.01",
                channel: .stable,
                publishedAt: "2026-12-01T00:00:00Z",
                releaseNotes: "Tampered",
                images: [
                    "proxy": "caddy:2.11.9-alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    "db": "pgvector/pgvector:0.8.0-pg16@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    "redis": "redis:7.4.1-alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    "server": "ghcr.io/fynncloudproject/server:1.0.0@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    "web": "ghcr.io/fynncloudproject/web:1.0.0@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                ]
            )
            let badApplyBody = try JSONEncoder().encode(
                AIOUpdateApplyRequest(
                    channel: .stable,
                    signedEnvelope: AIOSignedReleaseEnvelope(manifest: fakeManifest, signatureBase64: "AAAA")
                )
            )
            let applyStepUp = try AIOSignatureScheme.issueStepUpToken(secret: hmac, action: "updates:apply", adminId: "admin-1")
            try await app.testing().test(
                .POST,
                "v1/updates/apply",
                headers: signedHeaders(secret: hmac, method: "POST", path: "/v1/updates/apply", body: badApplyBody, stepUpToken: applyStepUp),
                body: .init(data: badApplyBody)
            ) { res async in
                #expect(res.status == .unprocessableEntity)
            }

            // Concurrent update request is rejected with 409 Conflict when updateInProgress is true
            let store = StackStore(dataDirectory: tempDir)
            try await store.updateRuntimeState { $0.updateInProgress = true }
            let conflictStepUp = try AIOSignatureScheme.issueStepUpToken(secret: hmac, action: "updates:apply", adminId: "admin-1")
            try await app.testing().test(
                .POST,
                "v1/updates/apply",
                headers: signedHeaders(secret: hmac, method: "POST", path: "/v1/updates/apply", body: badApplyBody, stepUpToken: conflictStepUp),
                body: .init(data: badApplyBody)
            ) { res async in
                #expect(res.status == .conflict)
            }
            try await store.updateRuntimeState { $0.updateInProgress = false }

            // Domain injection and snapshotId flag injection rejected with 422
            let injectBody = try JSONEncoder().encode(
                AIOComponentToggleRequest(enabled: true, domain: "evil.com\ndomain: hijacked.com\n#")
            )
            try await app.testing().test(
                .POST,
                "v1/components/eurooffice",
                headers: signedHeaders(secret: hmac, method: "POST", path: "/v1/components/eurooffice", body: injectBody),
                body: .init(data: injectBody)
            ) { res async in
                #expect(res.status == .unprocessableEntity)
            }

            let badRestoreBody = try JSONEncoder().encode(AIORestoreRequest(snapshotId: "--password-command=id"))
            try await app.testing().test(
                .POST,
                "v1/restore",
                headers: signedHeaders(secret: hmac, method: "POST", path: "/v1/restore", body: badRestoreBody),
                body: .init(data: badRestoreBody)
            ) { res async in
                #expect(res.status == .unprocessableEntity)
            }

            // LiveKit toggle + settings sync lifecycle
            let enableBody = try JSONEncoder().encode(AIOComponentToggleRequest(enabled: true))
            try await app.testing().test(
                .POST,
                "v1/components/livekit",
                headers: signedHeaders(secret: hmac, method: "POST", path: "/v1/components/livekit", body: enableBody),
                body: .init(data: enableBody)
            ) { res async throws in
                #expect(res.status == .ok)
                let toggled = try res.content.decode(AIOComponentToggleResponse.self)
                #expect(toggled.livekitPublicURL == "wss://localhost/livekit")
                #expect(toggled.livekitInternalURL == "http://fynncloud-livekit:7880")
                #expect(toggled.livekitApiKey?.hasPrefix("API") == true)
                #expect((toggled.livekitApiSecret?.count ?? 0) >= 32)
            }

            try await app.testing().test(
                .GET,
                "v1/components/sync",
                headers: signedHeaders(secret: hmac, method: "GET", path: "/v1/components/sync")
            ) { res async throws in
                #expect(res.status == .ok)
                let synced = try res.content.decode(AIOComponentSettingsSyncResponse.self)
                #expect(synced.livekitEnabled == true)
                #expect(synced.livekitPublicURL == "wss://localhost/livekit")
                #expect(synced.livekitApiKey?.hasPrefix("API") == true)
            }

            let disableBody = try JSONEncoder().encode(AIOComponentToggleRequest(enabled: false))
            try await app.testing().test(
                .POST,
                "v1/components/livekit",
                headers: signedHeaders(secret: hmac, method: "POST", path: "/v1/components/livekit", body: disableBody),
                body: .init(data: disableBody)
            ) { res async throws in
                #expect(res.status == .ok)
                let toggled = try res.content.decode(AIOComponentToggleResponse.self)
                #expect(toggled.livekitPublicURL == "")
                #expect(toggled.livekitInternalURL == "")
                #expect(toggled.livekitApiKey == "")
                #expect(toggled.livekitApiSecret == "")
            }
        }
    }
}
