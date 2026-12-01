import AsyncHTTPClient
import Foundation
import Logging
import NIOCore
import Vapor

/// Manages signed release checks and atomic upgrades with pre-update snapshots, health gating, and automatic rollback.
public actor UpdateManager {
    private let store: StackStore
    private let docker: DockerEngineClient
    private let reconciler: StackReconciler
    private let backupManager: BackupManager
    private let httpClient: HTTPClient
    private let logger: Logger
    private var isApplyingUpdate = false

    public init(
        store: StackStore,
        docker: DockerEngineClient,
        reconciler: StackReconciler,
        backupManager: BackupManager,
        httpClient: HTTPClient,
        logger: Logger
    ) {
        self.store = store
        self.docker = docker
        self.reconciler = reconciler
        self.backupManager = backupManager
        self.httpClient = httpClient
        self.logger = logger
    }

    public static var releaseFeedBaseURL: String {
        Environment.get("AIO_RELEASE_FEED_URL") ?? "https://releases.fynncloud.ch/aio/v1"
    }

    public static func defaultSupervisorImage(for channel: ReleaseChannel) -> String {
        "ghcr.io/fynncloudproject/aio:\(channel.rawValue)"
    }

    /// Fetches and cryptographically verifies the signed release manifest for `channel`.
    /// Throws `ReleaseVerifier.VerificationError` on signature, channel, expiry, digest, or repo policy violations.
    public func fetchVerifiedRelease(channel: ReleaseChannel) async throws -> AIOReleaseManifest {
        let feedURL = "\(Self.releaseFeedBaseURL)/\(channel.rawValue).json"
        let res = try await httpClient.execute(HTTPClientRequest(url: feedURL), timeout: .seconds(10))
        let buf = try await res.body.collect(upTo: 512 * 1024)
        guard res.status == .ok else {
            throw Abort(.badGateway, reason: "Release feed returned HTTP \(res.status.code) for \(feedURL).")
        }
        let envelope = try JSONDecoder().decode(AIOSignedReleaseEnvelope.self, from: Data(buffer: buf))
        return try ReleaseVerifier.verify(envelope: envelope, expectedChannel: channel)
    }

    public func checkForUpdates(channelOverride: ReleaseChannel? = nil) async throws -> AIOUpdateCheckResponse {
        var stack = try await store.loadOrDefault()
        if let ch = channelOverride, ch != stack.channel {
            stack.channel = ch
            try await store.save(stack, reason: "channel-change")
        }

        let supervisorDetails = await reconciler.inspectSupervisorDetails(stack: stack)
        let currentSupDigest = supervisorDetails.status.currentDigest
        let repoDigests = supervisorDetails.repoDigests
        let targetSupImage = Self.defaultSupervisorImage(for: stack.channel)

        var verifiedRelease: AIOReleaseManifest? = nil
        var isCoreNewer = false
        var sigVerified = false

        do {
            let verified = try await fetchVerifiedRelease(channel: stack.channel)
            verifiedRelease = verified
            isCoreNewer = Self.compareVersions(verified.version, stack.version) > 0
            sigVerified = true
        } catch {
            logger.debug("Release feed check unavailable or failed verification: \(error)")
        }

        var latestSupDigest: String? = nil
        if let manifestAioRef = verifiedRelease?.images["aio"],
           let atIdx = manifestAioRef.lastIndex(of: "@") {
            latestSupDigest = String(manifestAioRef[manifestAioRef.index(after: atIdx)...])
        } else if supervisorDetails.status.state != "unknown" {
            latestSupDigest = await fetchRemoteImageDigest(imageReference: targetSupImage)
        }

        let supUpdateAvailable: Bool = {
            guard let latestSupDigest, !latestSupDigest.isEmpty else { return false }
            if !repoDigests.isEmpty {
                return !repoDigests.contains(where: { $0.hasSuffix("@\(latestSupDigest)") })
            }
            if verifiedRelease?.images["aio"] != nil, let currentSupDigest {
                return currentSupDigest != latestSupDigest
            }
            return false
        }()

        return AIOUpdateCheckResponse(
            currentVersion: stack.version,
            channel: stack.channel,
            updateAvailable: isCoreNewer,
            latestRelease: verifiedRelease,
            signatureVerified: sigVerified,
            supervisorImage: supervisorDetails.status.image,
            supervisorCurrentDigest: currentSupDigest,
            supervisorLatestDigest: latestSupDigest,
            supervisorUpdateAvailable: supUpdateAvailable
        )
    }

    /// Pulls the latest `fynncloud-aio` supervisor image and swaps the running `fynncloud-aio` daemon container
    /// via a detached one-shot `--rm` helper container (no third-party Watchtower container needed).
    public func updateSupervisor(request: AIOSupervisorUpdateRequest) async throws -> AIOSupervisorUpdateResponse {
        var stack = try await store.loadOrDefault()
        if let ch = request.channel, ch != stack.channel {
            stack.channel = ch
            try await store.save(stack, reason: "channel-change")
        }

        let beforeDetails = await reconciler.inspectSupervisorDetails(stack: stack)
        let previousDigest = beforeDetails.status.currentDigest

        let allowUnsignedSupervisor = (Environment.get("AIO_ALLOW_UNSIGNED_SUPERVISOR_UPDATE") ?? "false").lowercased() == "true"

        // Fail closed: require a cryptographically verified `@sha256`-pinned `aio` image from the signed release feed
        // before replacing the privileged `/var/run/docker.sock` supervisor container, unless explicitly overridden.
        let targetImage: String
        do {
            let verified = try await fetchVerifiedRelease(channel: stack.channel)
            guard Self.compareVersions(verified.version, stack.version) >= 0 else {
                throw Abort(
                    .unprocessableEntity,
                    reason: "Refusing supervisor downgrade from '\(stack.version)' to older release '\(verified.version)'."
                )
            }
            guard let pinnedAio = verified.images["aio"], !pinnedAio.isEmpty else {
                throw Abort(.unprocessableEntity, reason: "Signed release manifest does not include a digest-pinned 'aio' image.")
            }
            targetImage = pinnedAio
        } catch {
            if allowUnsignedSupervisor {
                logger.warning("AIO_ALLOW_UNSIGNED_SUPERVISOR_UPDATE=true: falling back to mutable supervisor tag after feed/verification error: \(error)")
                targetImage = Self.defaultSupervisorImage(for: stack.channel)
            } else {
                throw Abort(
                    .unprocessableEntity,
                    reason: "Refusing unverified supervisor update (signed @sha256 manifest required): \(error)"
                )
            }
        }

        try await docker.ensureImage(reference: targetImage, forcePull: true)
        let pulledInfo = await docker.inspectImage(reference: targetImage)
        let targetDigest: String? = {
            for rd in pulledInfo?.repoDigests ?? [] {
                if let atIdx = rd.lastIndex(of: "@") {
                    return String(rd[rd.index(after: atIdx)...])
                }
            }
            return pulledInfo?.id
        }()

        let outcome = try await reconciler.ensureSupervisorContainerRunning(
            defaultImage: targetImage,
            replaceIfImageChanged: true,
            handoffDelaySeconds: 2
        )

        switch outcome {
        case .handoffScheduled, .replacedAndStarted:
            return AIOSupervisorUpdateResponse(
                restarting: true,
                previousDigest: previousDigest,
                targetImage: targetImage,
                targetDigest: targetDigest,
                message: "Pulled latest AIO Supervisor image. Restarting fynncloud-aio and reconciling stack..."
            )
        default:
            _ = try? await reconciler.reconcile(forcePull: false)
            return AIOSupervisorUpdateResponse(
                restarting: false,
                previousDigest: previousDigest,
                targetImage: targetImage,
                targetDigest: targetDigest,
                message: "AIO Supervisor is already running the latest image."
            )
        }
    }

    /// Queries OCI / Docker Registry v2 (`ghcr.io` or `registry-1.docker.io`) for the current `Docker-Content-Digest` of an image tag.
    public func fetchRemoteImageDigest(imageReference: String) async -> String? {
        guard ContainerPolicyEngine.isSafeImageReference(imageReference) else { return nil }
        let withoutDigest = imageReference.split(separator: "@", maxSplits: 1).first.map(String.init) ?? imageReference
        let slashParts = withoutDigest.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
        guard !slashParts.isEmpty else { return nil }

        let registryHost: String
        let repoAndTagParts: [String]
        let first = slashParts[0]
        if slashParts.count > 1 && (first.contains(".") || first.contains(":")) {
            registryHost = first.lowercased()
            repoAndTagParts = Array(slashParts.dropFirst())
        } else {
            registryHost = "registry-1.docker.io"
            repoAndTagParts = slashParts.count == 1 ? ["library", first] : slashParts
        }

        // Only query trusted public OCI registries to prevent SSRF via arbitrary registry hostnames.
        guard registryHost == "ghcr.io" || registryHost == "registry-1.docker.io" || registryHost == "docker.io" else {
            return nil
        }

        let joinedRepoAndTag = repoAndTagParts.joined(separator: "/")
        let repository: String
        let tag: String
        if let colonIdx = joinedRepoAndTag.lastIndex(of: ":"),
           !joinedRepoAndTag[colonIdx...].contains("/") {
            repository = String(joinedRepoAndTag[..<colonIdx])
            tag = String(joinedRepoAndTag[joinedRepoAndTag.index(after: colonIdx)...])
        } else {
            repository = joinedRepoAndTag
            tag = "latest"
        }

        var bearerToken: String? = nil
        let tokenURLOpt: String? = {
            if registryHost == "ghcr.io" {
                return "https://ghcr.io/token?service=ghcr.io&scope=repository:\(repository):pull"
            } else if registryHost == "registry-1.docker.io" || registryHost == "docker.io" {
                return "https://auth.docker.io/token?service=registry.docker.io&scope=repository:\(repository):pull"
            }
            return nil
        }()

        if let tokenURL = tokenURLOpt {
            var tokenReq = HTTPClientRequest(url: tokenURL)
            tokenReq.method = .GET
            if let res = try? await httpClient.execute(tokenReq, timeout: .seconds(5)),
               res.status == .ok,
               let buf = try? await res.body.collect(upTo: 64 * 1024),
               let json = try? JSONSerialization.jsonObject(with: Data(buffer: buf)) as? [String: Any] {
                bearerToken = (json["token"] as? String) ?? (json["access_token"] as? String)
            }
        }

        var manifestReq = HTTPClientRequest(url: "https://\(registryHost)/v2/\(repository)/manifests/\(tag)")
        manifestReq.method = .HEAD
        manifestReq.headers.replaceOrAdd(
            name: "Accept",
            value: "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"
        )
        if let bearerToken {
            manifestReq.headers.replaceOrAdd(name: "Authorization", value: "Bearer \(bearerToken)")
        }

        guard let res = try? await httpClient.execute(manifestReq, timeout: .seconds(5)) else {
            return nil
        }
        _ = try? await res.body.collect(upTo: 4096)
        guard res.status == .ok else { return nil }
        return res.headers.first(name: "docker-content-digest")?.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// Applies a verified release: synchronously verifies signature/digests and pre-pulls target images online,
    /// then executes pre-update snapshot, container cutover, health gating, and automatic rollback asynchronously
    /// so `fynncloud-server` can return a clean HTTP response before being recreated.
    public func applyUpdate(request: AIOUpdateApplyRequest) async throws -> AIOUpdateApplyResponse {
        guard !isApplyingUpdate else {
            throw Abort(.conflict, reason: "A stack update is already in progress.")
        }
        isApplyingUpdate = true
        var handedOffToBackground = false
        defer {
            if !handedOffToBackground {
                isApplyingUpdate = false
            }
        }

        if (await store.loadRuntimeState()).updateInProgress {
            throw Abort(.conflict, reason: "A stack update is already in progress.")
        }

        let previousStack = try await store.loadOrDefault()
        let targetEnvelope: AIOSignedReleaseEnvelope

        let targetChannel = request.channel ?? previousStack.channel
        if let explicit = request.signedEnvelope {
            targetEnvelope = explicit
        } else {
            let feedURL = "\(Self.releaseFeedBaseURL)/\(targetChannel.rawValue).json"
            let req = HTTPClientRequest(url: feedURL)
            let res = try await httpClient.execute(req, timeout: .seconds(15))
            let buf = try await res.body.collect(upTo: 512 * 1024)
            guard res.status == .ok else {
                throw Abort(.badGateway, reason: "Failed to fetch release manifest from \(feedURL) (HTTP \(res.status.code)).")
            }
            targetEnvelope = try JSONDecoder().decode(AIOSignedReleaseEnvelope.self, from: Data(buffer: buf))
        }

        // 1. Cryptographic signature, channel binding, expiry, digest, & anti-downgrade verification BEFORE touching anything
        let verifiedManifest: AIOReleaseManifest
        do {
            verifiedManifest = try ReleaseVerifier.verify(
                envelope: targetEnvelope,
                expectedChannel: targetChannel
            )
        } catch {
            throw Abort(.unprocessableEntity, reason: "Refusing unsigned or tampered release: \(error)")
        }

        let allowDowngrade = (Environment.get("AIO_ALLOW_DOWNGRADE") ?? "false").lowercased() == "true"
        if !allowDowngrade && Self.compareVersions(verifiedManifest.version, previousStack.version) < 0 {
            throw Abort(
                .unprocessableEntity,
                reason: "Refusing downgrade from '\(previousStack.version)' to older release '\(verifiedManifest.version)'."
            )
        }

        var upgradedStack = previousStack
        upgradedStack.version = verifiedManifest.version
        upgradedStack.channel = verifiedManifest.channel
        for (k, v) in verifiedManifest.images {
            upgradedStack.pinnedImages[k] = v
        }
        upgradedStack.maintenanceMode = false

        // 2. Pre-pull all target images while the stack stays 100% online.
        // Any pull failure (e.g. missing arch manifest or registry outage) aborts cleanly with zero downtime.
        try await store.updateRuntimeState { state in
            state.updateInProgress = true
            state.lastUpdateError = nil
        }

        var requiredComponentKeys = ["proxy", "db", "redis", "server", "web"]
        if previousStack.components.eurooffice.enabled {
            requiredComponentKeys.append("eurooffice")
        }
        if previousStack.components.livekit.enabled {
            requiredComponentKeys.append("livekit")
        }
        if previousStack.backup.enabled {
            requiredComponentKeys.append("restic")
        }

        var seenImages = Set<String>()
        var imagesToPrePull: [String] = []
        for key in requiredComponentKeys {
            if let ref = upgradedStack.pinnedImages[key] ?? StackSpec.defaultImages[key],
               !ref.isEmpty,
               seenImages.insert(ref).inserted {
                imagesToPrePull.append(ref)
            }
        }
        if let aioImage = verifiedManifest.images["aio"], !aioImage.isEmpty, seenImages.insert(aioImage).inserted {
            imagesToPrePull.append(aioImage)
        }

        do {
            try await withThrowingTaskGroup(of: Void.self) { group in
                for ref in imagesToPrePull {
                    let shouldForcePull = !ref.contains("@sha256:")
                    group.addTask {
                        try await self.docker.ensureImage(reference: ref, forcePull: shouldForcePull)
                    }
                }
                try await group.waitForAll()
            }
        } catch {
            let cleanError = DiagnosticsService.redactSecretsInText("\(error)")
            try? await store.updateRuntimeState { state in
                state.updateInProgress = false
                state.lastUpdateError = "Failed to pull images for \(verifiedManifest.version) (stack unchanged): \(cleanError)"
            }
            throw error
        }

        // 3. Hand off container swap, health gate, and rollback to a background task so this HTTP response
        // finishes cleanly before `fynncloud-server` or `fynncloud-proxy` is recreated.
        handedOffToBackground = true
        Task {
            await self.runApplyCutover(
                previousStack: previousStack,
                upgradedStack: upgradedStack,
                verifiedManifest: verifiedManifest
            )
        }

        return AIOUpdateApplyResponse(
            previousVersion: previousStack.version,
            currentVersion: previousStack.version,
            rolledBack: false,
            snapshotId: nil,
            inProgress: true,
            message: "Verified and pre-pulled \(verifiedManifest.version). Applying update in the background..."
        )
    }

    private func runApplyCutover(
        previousStack: StackSpec,
        upgradedStack: StackSpec,
        verifiedManifest: AIOReleaseManifest
    ) async {
        defer { isApplyingUpdate = false }

        // Give the HTTP 200 response a moment to flush through fynncloud-server & Caddy before touching containers.
        try? await Task.sleep(nanoseconds: 500_000_000)

        var preUpdateSnapshotId: String? = nil

        // Capture pre-update snapshot in maintenance mode when backups are enabled.
        if previousStack.backup.enabled {
            var maintStack = previousStack
            maintStack.maintenanceMode = true
            _ = try? await store.save(maintStack, reason: "pre-update-\(verifiedManifest.version)")
            _ = try? await reconciler.reconcile(forcePull: false)

            do {
                let snap = try await backupManager.runBackup(tag: "pre-update-\(previousStack.version)")
                preUpdateSnapshotId = snap.snapshotId
            } catch {
                // Abort rather than upgrading without a rollback snapshot when backups are enabled.
                let cleanError = DiagnosticsService.redactSecretsInText("\(error)")
                logger.error("Aborted update to \(verifiedManifest.version): pre-update backup failed: \(cleanError)")
                _ = try? await store.save(previousStack, reason: "pre-update-backup-failed")
                _ = try? await reconciler.reconcile(forcePull: false)
                try? await store.updateRuntimeState { state in
                    state.updateInProgress = false
                    state.lastUpdateError = "Aborted update: pre-update backup failed: \(cleanError)"
                }
                return
            }
        }

        // Apply new version & digest-pinned images, reconcile pre-pulled containers, and run health gate.
        do {
            try await store.save(upgradedStack, reason: "upgrade-to-\(verifiedManifest.version)")
            _ = try await reconciler.reconcile(forcePull: false)
            try await reconciler.waitForCoreHealthy(timeoutSeconds: 90)

            // Mark complete BEFORE scheduling any supervisor self-swap so state stays clean across restart.
            try await store.updateRuntimeState { state in
                state.updateInProgress = false
                state.lastUpdateAt = Date()
                state.lastUpdateError = nil
            }

            if let aioImage = verifiedManifest.images["aio"], !aioImage.isEmpty {
                _ = try? await reconciler.ensureSupervisorContainerRunning(
                    defaultImage: aioImage,
                    replaceIfImageChanged: true,
                    handoffDelaySeconds: 2
                )
            }
        } catch {
            let failureReason = DiagnosticsService.redactSecretsInText("\(error)")
            logger.error("Upgrade to \(verifiedManifest.version) failed health gate (\(failureReason)); initiating automatic rollback to \(previousStack.version)")

            _ = try? await store.save(previousStack, reason: "rollback-to-\(previousStack.version)")
            if let snapId = preUpdateSnapshotId {
                _ = try? await backupManager.restore(request: AIORestoreRequest(snapshotId: snapId))
            } else {
                _ = try? await reconciler.reconcile(forcePull: false)
            }

            try? await store.updateRuntimeState { state in
                state.updateInProgress = false
                state.lastUpdateError = "Update to \(verifiedManifest.version) failed and was automatically rolled back: \(failureReason)"
            }
        }
    }

    /// Compares dot-separated CalVer (`2026.12.01`, `2026.12.01.1`) or SemVer (`1.2.0-beta.1`, `1.2.0`) versions.
    /// Stable releases sort higher than prereleases of the same numeric tuple (`1.2.0` > `1.2.0-beta.2` > `1.2.0-beta.1`).
    public static func compareVersions(_ lhs: String, _ rhs: String) -> Int {
        func parse(_ raw: String) -> (nums: [Int], pre: [String]) {
            let trimmed = raw.trimmingCharacters(in: CharacterSet(charactersIn: "vV "))
            let withoutBuild = trimmed.split(separator: "+", maxSplits: 1).first.map(String.init) ?? trimmed
            let splitPre = withoutBuild.split(separator: "-", maxSplits: 1)
            let nums = splitPre[0].split(separator: ".").map { Int($0) ?? 0 }
            let pre = splitPre.count > 1 ? splitPre[1].split(separator: ".").map(String.init) : []
            return (nums.isEmpty ? [0] : nums, pre)
        }

        let l = parse(lhs)
        let r = parse(rhs)
        let count = max(l.nums.count, r.nums.count)
        for i in 0..<count {
            let lv = i < l.nums.count ? l.nums[i] : 0
            let rv = i < r.nums.count ? r.nums[i] : 0
            if lv != rv { return lv > rv ? 1 : -1 }
        }

        if l.pre.isEmpty && r.pre.isEmpty { return 0 }
        if l.pre.isEmpty { return 1 }  // release > prerelease
        if r.pre.isEmpty { return -1 }

        let preCount = max(l.pre.count, r.pre.count)
        for i in 0..<preCount {
            if i >= l.pre.count { return -1 }
            if i >= r.pre.count { return 1 }
            let lp = l.pre[i]
            let rp = r.pre[i]
            if let li = Int(lp), let ri = Int(rp) {
                if li != ri { return li > ri ? 1 : -1 }
            } else if lp != rp {
                return lp > rp ? 1 : -1
            }
        }
        return 0
    }
}
