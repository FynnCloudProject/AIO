#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
import Foundation
import Logging
import Vapor

public enum AIOSupervisorLaunchOutcome: Sendable, Equatable {
    case alreadyRunning
    case startedExisting
    case createdAndStarted(image: String, hadPersistentDataMount: Bool)
    case replacedAndStarted(image: String)
    case handoffScheduled(image: String)
    case currentContainerIsPID1Supervisor
}

/// Reconciles actual Docker containers, networks, and volumes against `/data/stack.yaml`.
public actor StackReconciler {
    private let store: StackStore
    private let secrets: SecretsManager
    private let docker: DockerEngineClient
    private let logger: Logger
    private var isCurrentlyReconciling = false
    private var activeComponentStates: [String: String] = [:]

    public var isReconciling: Bool { isCurrentlyReconciling }

    public init(
        store: StackStore,
        secrets: SecretsManager,
        docker: DockerEngineClient,
        logger: Logger
    ) {
        self.store = store
        self.secrets = secrets
        self.docker = docker
        self.logger = logger
    }

    public func readSecretsSnapshot() async throws -> ContainerPolicyEngine.CoreSecretsSnapshot {
        try await secrets.ensureInitialized()
        return ContainerPolicyEngine.CoreSecretsSnapshot(
            dbPassword: try await secrets.read(.dbPassword),
            redisPassword: try await secrets.read(.redisPassword),
            jwtSecret: try await secrets.read(.jwtSecret),
            encryptionKey: try await secrets.read(.encryptionKey),
            euroofficeJwtSecret: try await secrets.read(.euroofficeJwtSecret),
            livekitApiKey: try await secrets.read(.livekitApiKey),
            livekitApiSecret: try await secrets.read(.livekitApiSecret),
            aioHmacSecret: try await secrets.read(.aioHmacSecret)
        )
    }

    /// Reconciles the 3 networks (`frontend`, `backend` internal, `apps`), volumes, Caddyfile, secret mounts, and containers.
    public func reconcile(
        forcePull: Bool = false,
        onProgress: (@Sendable (String) -> Void)? = nil
    ) async throws -> [AIOComponentStatus] {
        // Serialize overlapping reconcile calls across actor suspension points so concurrent triggers
        // (e.g. setup-claim deferred reconcile + 15s health monitor) never race on container recreation.
        while isCurrentlyReconciling {
            try await Task.sleep(nanoseconds: 250_000_000)
        }
        isCurrentlyReconciling = true
        defer {
            isCurrentlyReconciling = false
            activeComponentStates.removeAll()
        }

        let stack = try await store.loadOrDefault()
        let secretsSnap = try await readSecretsSnapshot()
        let extraServerEnv = await secrets.readServerExtraEnv()
        let (caddyfile, caddyHash) = CaddyfileGenerator.generate(for: stack)

        do {
            // 1. Build desired container plans and pull missing core images concurrently.
            // Optional components (e.g. LiveKit, EuroOffice) are pulled individually when reconciled so
            // lightweight services start immediately without blocking behind multi-GB images.
            let plans = ContainerPolicyEngine.buildCoreStackPlans(
                stack: stack,
                secrets: secretsSnap,
                caddyfileHash: caddyHash,
                useSecretFilesVolume: true,
                extraServerEnv: extraServerEnv
            )
            let carrierImage = stack.pinnedImages["proxy"] ?? StackSpec.defaultImages["proxy"] ?? "caddy:2.11.9-alpine"

            for plan in plans where plan.enabled && !plan.core {
                let existing = try? await docker.inspectContainer(name: plan.containerName)
                if forcePull || existing?.running != true {
                    let existsLocally = await docker.imageExists(reference: plan.image)
                    activeComponentStates[plan.id] = (forcePull || !existsLocally) ? "pulling" : "starting"
                }
            }

            var seenCoreImages = Set<String>()
            var uniqueCoreImages: [String] = []
            for ref in [carrierImage] + plans.filter({ $0.enabled && $0.core }).map(\.image) {
                if seenCoreImages.insert(ref).inserted {
                    uniqueCoreImages.append(ref)
                }
            }

            var coreImagesToPull: [String] = []
            if forcePull {
                coreImagesToPull = uniqueCoreImages
            } else {
                for ref in uniqueCoreImages {
                    let exists = await docker.imageExists(reference: ref)
                    if !exists {
                        coreImagesToPull.append(ref)
                    }
                }
            }
            if !coreImagesToPull.isEmpty {
                for plan in plans where plan.enabled && plan.core && coreImagesToPull.contains(plan.image) {
                    activeComponentStates[plan.id] = "pulling"
                }
                onProgress?("Pulling \(coreImagesToPull.count) core image(s)...")
                try await withThrowingTaskGroup(of: Void.self) { group in
                    for ref in coreImagesToPull {
                        group.addTask {
                            try await self.docker.ensureImage(reference: ref, forcePull: forcePull)
                        }
                    }
                    try await group.waitForAll()
                }
            }

            // 2. Ensure the segmented core networks exist (`frontend`, `backend` internal, `apps` shared internal)
            try await docker.ensureNetwork(name: ContainerPolicyEngine.frontendNetwork, isInternal: false)
            try await docker.ensureNetwork(name: ContainerPolicyEngine.backendNetwork, isInternal: true)
            try await docker.ensureNetwork(name: ContainerPolicyEngine.appsNetwork, isInternal: appsNetworkIsInternal)

            // 3. Ensure core named volumes exist (skip absolute host bind-mount overrides)
            let coreVolumes = [
                ContainerPolicyEngine.aioSocketVolume,
                ContainerPolicyEngine.serverSecretsVolume,
                ContainerPolicyEngine.dbSecretsVolume,
                ContainerPolicyEngine.redisEtcVolume,
                ContainerPolicyEngine.caddyEtcVolume,
                ContainerPolicyEngine.caddyConfigVolume,
                ContainerPolicyEngine.caddyDataVolume,
                stack.resolvedPostgresVolume,
                stack.resolvedRedisVolume,
                stack.resolvedServerStorageVolume,
            ]
            for vol in coreVolumes where !vol.hasPrefix("/") {
                try await docker.ensureVolume(name: vol)
            }
            if stack.components.eurooffice.enabled {
                for vol in [
                    stack.resolvedEuroOfficeDataVolume,
                    stack.resolvedEuroOfficeLogVolume,
                    stack.resolvedEuroOfficeLibVolume,
                ] where !vol.hasPrefix("/") {
                    try await docker.ensureVolume(name: vol)
                }
            }
            if stack.components.livekit.enabled {
                try await docker.ensureVolume(name: ContainerPolicyEngine.livekitEtcVolume)
            }

            // 4. Seed Caddyfile, Redis config, LiveKit config, DB password, & server secrets into dedicated read-only volumes
            onProgress?("Seeding configuration & secrets...")
            try await docker.populateVolume(
                volumeName: ContainerPolicyEngine.caddyEtcVolume,
                files: [.init(name: "Caddyfile", data: Data(caddyfile.utf8), mode: 0o444)],
                carrierImage: carrierImage
            )
            try await docker.populateVolume(
                volumeName: ContainerPolicyEngine.dbSecretsVolume,
                files: [.init(name: "db_password", data: Data((secretsSnap.dbPassword + "\n").utf8), mode: 0o400, uid: 0, gid: 0)],
                carrierImage: carrierImage
            )
            let (redisConf, _) = ContainerPolicyEngine.generateRedisConfig(password: secretsSnap.redisPassword)
            try await docker.populateVolume(
                volumeName: ContainerPolicyEngine.redisEtcVolume,
                files: [
                    .init(name: "redis.conf", data: Data(redisConf.utf8), mode: 0o444),
                    .init(name: "redis_password", data: Data((secretsSnap.redisPassword + "\n").utf8), mode: 0o444),
                ],
                carrierImage: carrierImage
            )
            if stack.components.livekit.enabled {
                let (livekitYaml, _) = ContainerPolicyEngine.generateLiveKitConfig(
                    stack: stack,
                    apiKey: secretsSnap.livekitApiKey,
                    apiSecret: secretsSnap.livekitApiSecret
                )
                try await docker.populateVolume(
                    volumeName: ContainerPolicyEngine.livekitEtcVolume,
                    files: [.init(name: "livekit.yaml", data: Data(livekitYaml.utf8), mode: 0o444)],
                    carrierImage: carrierImage
                )
            }
            let encodedDBPass = ContainerPolicyEngine.encodeURLCredential(secretsSnap.dbPassword)
            let encodedRedisPass = ContainerPolicyEngine.encodeURLCredential(secretsSnap.redisPassword)
            let dbURL = "postgresql://fynncloud:\(encodedDBPass)@fynncloud-db:5432/fynncloud"
            let redisURL = "redis://:\(encodedRedisPass)@fynncloud-redis:6379"
            var serverSecretFiles: [DockerEngineClient.TarFileEntry] = [
                .init(name: "database_url", data: Data((dbURL + "\n").utf8), mode: 0o444),
                .init(name: "redis_url", data: Data((redisURL + "\n").utf8), mode: 0o444),
                .init(name: "jwt_secret", data: Data((secretsSnap.jwtSecret + "\n").utf8), mode: 0o444),
                .init(name: "encryption_key", data: Data((secretsSnap.encryptionKey + "\n").utf8), mode: 0o444),
                .init(name: "eurooffice_jwt_secret", data: Data((secretsSnap.euroofficeJwtSecret + "\n").utf8), mode: 0o444),
                .init(name: "aio_hmac_secret", data: Data((secretsSnap.aioHmacSecret + "\n").utf8), mode: 0o444),
            ]
            for key in extraServerEnv.keys.sorted() {
                guard ContainerPolicyEngine.isAllowedExtraServerEnvKey(key),
                      ContainerPolicyEngine.isSensitiveExtraServerEnvKey(key),
                      let value = extraServerEnv[key], !value.isEmpty
                else {
                    continue
                }
                let fileName = ContainerPolicyEngine.extraServerEnvSecretFileName(for: key)
                serverSecretFiles.append(.init(name: fileName, data: Data((value + "\n").utf8), mode: 0o444))
            }
            try await docker.populateVolume(
                volumeName: ContainerPolicyEngine.serverSecretsVolume,
                files: serverSecretFiles,
                carrierImage: carrierImage
            )

            // 5. Reconcile containers in dependency order
            for plan in plans {
                if !plan.enabled {
                    if try await docker.inspectContainer(name: plan.containerName) != nil {
                        logger.info("Stopping and removing disabled component '\(plan.id)'")
                        try await docker.removeContainerIfPresent(name: plan.containerName)
                    }
                    continue
                }

                if !plan.core {
                    let imageMissing = !(await docker.imageExists(reference: plan.image))
                    if forcePull || imageMissing {
                        activeComponentStates[plan.id] = "pulling"
                        logger.info("Pulling image for optional component '\(plan.id)' (\(plan.image))")
                        onProgress?("Pulling \(plan.containerName)...")
                        try await docker.ensureImage(reference: plan.image, forcePull: forcePull)
                    }
                }

                let existing = try await docker.inspectContainer(name: plan.containerName)
                let currentHash = existing?.labels["ch.fynncloud.aio.spec-hash"]
                let desiredImage = await docker.inspectImage(reference: plan.image)
                let imageChanged: Bool = {
                    guard let existing, let desiredImage, !existing.imageId.isEmpty, !desiredImage.id.isEmpty else {
                        return false
                    }
                    return existing.imageId != desiredImage.id
                }()

                var startedNow = false
                if existing == nil || currentHash != plan.specHash || imageChanged {
                    activeComponentStates[plan.id] = "starting"
                    logger.info("Reconciling container '\(plan.containerName)' (component: \(plan.id))")
                    onProgress?("Starting \(plan.containerName)...")
                    try await docker.removeContainerIfPresent(name: plan.containerName)
                    try await docker.createContainer(name: plan.containerName, payloadData: plan.createPayloadData)
                    for extraNet in plan.additionalNetworks {
                        try await docker.connectContainer(
                            containerName: plan.containerName,
                            toNetwork: extraNet,
                            aliases: Self.networkAliases(for: plan.id, network: extraNet)
                        )
                    }
                    try await docker.startContainer(name: plan.containerName)
                    startedNow = true
                } else if let existing, !existing.running {
                    activeComponentStates[plan.id] = "starting"
                    onProgress?("Starting \(plan.containerName)...")
                    for extraNet in plan.additionalNetworks where !existing.networks.contains(extraNet) {
                        try await docker.connectContainer(
                            containerName: plan.containerName,
                            toNetwork: extraNet,
                            aliases: Self.networkAliases(for: plan.id, network: extraNet)
                        )
                    }
                    try await docker.startContainer(name: plan.containerName)
                    startedNow = true
                } else if let existing {
                    for extraNet in plan.additionalNetworks where !existing.networks.contains(extraNet) {
                        try await docker.connectContainer(
                            containerName: plan.containerName,
                            toNetwork: extraNet,
                            aliases: Self.networkAliases(for: plan.id, network: extraNet)
                        )
                    }
                }

                // Wait for database and cache containers to pass their healthchecks before starting dependents
                // (e.g. `fynncloud-server` running auto-migrations against a fresh PostgreSQL initdb).
                if startedNow && (plan.id == "db" || plan.id == "redis") {
                    onProgress?("Waiting for \(plan.containerName) to become ready...")
                    await waitForContainerHealthy(name: plan.containerName, timeoutSeconds: 30)
                }
                activeComponentStates.removeValue(forKey: plan.id)
            }

            // 6. Migrate any existing app containers off legacy per-app networks onto the shared apps network.
            await migrateLegacyAppNetworksToSharedNetwork()

            try await store.updateRuntimeState { state in
                state.lastReconciledAt = Date()
                state.lastReconcileError = nil
            }
        } catch {
            try? await store.updateRuntimeState { state in
                state.lastReconcileError = "\(error)"
            }
            throw error
        }

        return try await inspectComponentStatuses(stack: stack)
    }

    public func inspectComponentStatuses(stack: StackSpec) async throws -> [AIOComponentStatus] {
        let secretsSnap = try await readSecretsSnapshot()
        let extraServerEnv = await secrets.readServerExtraEnv()
        let (_, caddyHash) = CaddyfileGenerator.generate(for: stack)
        let plans = ContainerPolicyEngine.buildCoreStackPlans(
            stack: stack,
            secrets: secretsSnap,
            caddyfileHash: caddyHash,
            useSecretFilesVolume: true,
            extraServerEnv: extraServerEnv
        )

        let dockerReachable = await docker.ping()
        var results: [AIOComponentStatus] = []

        for plan in plans {
            let publicURL: String? = {
                switch plan.id {
                case "web", "proxy":
                    return stack.publicFrontendURL
                case "eurooffice" where plan.enabled:
                    return stack.resolvedEuroOfficeURL
                case "livekit" where plan.enabled:
                    return stack.resolvedLiveKitURL
                default:
                    return nil
                }
            }()

            if !plan.enabled {
                results.append(
                    AIOComponentStatus(
                        id: plan.id,
                        name: plan.name,
                        description: plan.description,
                        core: plan.core,
                        enabled: false,
                        containerName: plan.containerName,
                        image: plan.image,
                        state: "disabled",
                        estimatedMemoryMB: plan.estimatedMemoryMB,
                        publicURL: publicURL
                    )
                )
                continue
            }

            guard dockerReachable, let inspected = try? await docker.inspectContainer(name: plan.containerName) else {
                let fallbackState = dockerReachable ? (activeComponentStates[plan.id] ?? "missing") : "unknown"
                results.append(
                    AIOComponentStatus(
                        id: plan.id,
                        name: plan.name,
                        description: plan.description,
                        core: plan.core,
                        enabled: true,
                        containerName: plan.containerName,
                        image: plan.image,
                        state: fallbackState,
                        estimatedMemoryMB: plan.estimatedMemoryMB,
                        publicURL: publicURL
                    )
                )
                continue
            }

            let state: String
            if let activeState = activeComponentStates[plan.id] {
                state = activeState
            } else if !inspected.running {
                state = "stopped"
            } else if inspected.healthStatus == "unhealthy" {
                state = "unhealthy"
            } else if inspected.healthStatus == "starting" {
                state = "starting"
            } else {
                state = "running"
            }

            results.append(
                AIOComponentStatus(
                    id: plan.id,
                    name: plan.name,
                    description: plan.description,
                    core: plan.core,
                    enabled: true,
                    containerName: plan.containerName,
                    image: plan.image,
                    state: state,
                    estimatedMemoryMB: plan.estimatedMemoryMB,
                    publicURL: publicURL
                )
            )
        }

        return results
    }

    private func waitForContainerHealthy(name: String, timeoutSeconds: Int = 30) async {
        let deadline = Date().addingTimeInterval(TimeInterval(timeoutSeconds))
        while Date() < deadline {
            if let info = try? await docker.inspectContainer(name: name), info.running {
                if info.healthStatus == nil || info.healthStatus == "healthy" {
                    return
                }
            }
            try? await Task.sleep(nanoseconds: 500_000_000)
        }
    }

    /// Waits up to `timeoutSeconds` for all enabled core containers (`db`, `redis`, `server`, `web`, `proxy`) to report healthy/running.
    public func waitForCoreHealthy(timeoutSeconds: Int = 60) async throws {
        let deadline = Date().addingTimeInterval(TimeInterval(timeoutSeconds))
        let requiredIds: Set<String> = ["db", "redis", "server", "web", "proxy"]

        while Date() < deadline {
            var allHealthy = true
            for cName in requiredIds.map({ "fynncloud-\($0)" }) {
                guard let info = try? await docker.inspectContainer(name: cName), info.running else {
                    allHealthy = false
                    break
                }
                if let hs = info.healthStatus, hs != "healthy" {
                    allHealthy = false
                    break
                }
            }
            if allHealthy {
                return
            }
            try await Task.sleep(nanoseconds: 1_500_000_000)
        }
        throw Abort(.badGateway, reason: "Core stack failed health gate within \(timeoutSeconds) seconds.")
    }

    // MARK: - Third-Party App Orchestration

    private var appsNetworkIsInternal: Bool {
        (Environment.get("AIO_APPS_NETWORK_INTERNAL") ?? "true").lowercased() != "false"
    }

    private static func networkAliases(for planId: String, network: String) -> [String] {
        guard network == ContainerPolicyEngine.appsNetwork else { return [] }
        switch planId {
        case "db":
            return ["db"]
        case "server":
            return ["server"]
        default:
            return []
        }
    }

    /// Moves any existing `fynncloud-app-*` containers off legacy per-app networks onto `fynncloud-apps-network`
    /// and removes the now-empty legacy per-app networks.
    private func migrateLegacyAppNetworksToSharedNetwork() async {
        let sharedNet = ContainerPolicyEngine.appsNetwork
        let appContainers = await docker.listContainers(namePrefix: "fynncloud-app-", includeStopped: true)
        var legacyNetworksToClean = Set<String>()

        for containerName in appContainers {
            guard let inspected = try? await docker.inspectContainer(name: containerName) else {
                continue
            }
            if !inspected.networks.contains(sharedNet) {
                do {
                    try await docker.connectContainer(containerName: containerName, toNetwork: sharedNet)
                    logger.info("Connected app container '\(containerName)' to shared network '\(sharedNet)'")
                } catch {
                    logger.warning("Failed to connect app container '\(containerName)' to '\(sharedNet)': \(error)")
                    continue
                }
            }
            for net in inspected.networks where ContainerPolicyEngine.isLegacyPerAppNetwork(net) {
                await docker.disconnectContainer(containerName: containerName, fromNetwork: net)
                legacyNetworksToClean.insert(net)
            }
        }

        for prefix in ["fynncloud-app-net-", "\(sharedNet)-"] {
            for net in await docker.listNetworks(prefix: prefix) {
                legacyNetworksToClean.insert(net)
            }
        }

        for legacyNet in legacyNetworksToClean.sorted() {
            await docker.disconnectContainer(containerName: "fynncloud-server", fromNetwork: legacyNet)
            await docker.disconnectContainer(containerName: "fynncloud-db", fromNetwork: legacyNet)
            await docker.removeNetwork(name: legacyNet)
        }
    }

    /// Ensures the shared apps network exists and that the app container, server, and database are attached to it.
    public func ensureAppOnSharedNetwork(id: String) async throws {
        let sharedNet = ContainerPolicyEngine.appsNetwork
        let cName = ContainerPolicyEngine.appContainerName(for: id)
        try await docker.ensureNetwork(name: sharedNet, isInternal: appsNetworkIsInternal)

        if (try? await docker.inspectContainer(name: "fynncloud-server")) != nil {
            try await docker.connectContainer(containerName: "fynncloud-server", toNetwork: sharedNet, aliases: ["server"])
        }
        if (try? await docker.inspectContainer(name: "fynncloud-db")) != nil {
            try await docker.connectContainer(containerName: "fynncloud-db", toNetwork: sharedNet, aliases: ["db"])
        }

        if let inspected = try await docker.inspectContainer(name: cName) {
            if !inspected.networks.contains(sharedNet) {
                try await docker.connectContainer(containerName: cName, toNetwork: sharedNet)
            }
            for net in inspected.networks where ContainerPolicyEngine.isLegacyPerAppNetwork(net) {
                await docker.disconnectContainer(containerName: cName, fromNetwork: net)
                await docker.disconnectContainer(containerName: "fynncloud-server", fromNetwork: net)
                await docker.disconnectContainer(containerName: "fynncloud-db", fromNetwork: net)
                await docker.removeNetwork(name: net)
            }
        }
    }

    public func deployApp(_ request: AIOAppDeployRequest) async throws -> AIOAppDeployResponse {
        let stack = try await store.loadOrDefault()
        let allowHostLoopbackDev = (Environment.get("AIO_ALLOW_HOST_LOOPBACK_DEV") ?? "false").lowercased() == "true"
        let allowWritableRootfs = (Environment.get("AIO_ALLOW_WRITABLE_APP_ROOTFS") ?? "false").lowercased() == "true"
        let validated = try ContainerPolicyEngine.buildAppContainerSpec(
            request: request,
            allowedRegistries: stack.appsAllowedRegistries,
            allowHostLoopbackDev: allowHostLoopbackDev,
            allowWritableRootfs: allowWritableRootfs
        )

        // Attach all third-party apps to the shared apps network (internal by default: no outbound internet / metadata egress).
        try await docker.ensureNetwork(name: validated.networkName, isInternal: appsNetworkIsInternal)
        try await docker.ensureImage(reference: validated.image)
        if let vol = validated.volumeName {
            try await docker.ensureVolume(
                name: vol,
                labels: [
                    "ch.fynncloud.managed": "true",
                    "ch.fynncloud.aio.managed": "true",
                    "ch.fynncloud.app.id": request.spec.id,
                ]
            )
        }

        try await docker.removeContainerIfPresent(name: validated.containerName)
        try await docker.createContainer(name: validated.containerName, payloadData: validated.createPayloadData)
        // Ensure `fynncloud-server` and `fynncloud-db` are connected to the shared apps network.
        if (try? await docker.inspectContainer(name: "fynncloud-server")) != nil {
            try await docker.connectContainer(
                containerName: "fynncloud-server",
                toNetwork: validated.networkName,
                aliases: ["server"]
            )
        }
        if (try? await docker.inspectContainer(name: "fynncloud-db")) != nil {
            try await docker.connectContainer(
                containerName: "fynncloud-db",
                toNetwork: validated.networkName,
                aliases: ["db"]
            )
        }
        try await docker.startContainer(name: validated.containerName)

        // Clean up any leftover legacy per-app bridge network from earlier AIO/Compose versions.
        for legacyNet in ContainerPolicyEngine.legacyPerAppNetworkNames(for: request.spec.id) {
            await docker.disconnectContainer(containerName: "fynncloud-server", fromNetwork: legacyNet)
            await docker.disconnectContainer(containerName: "fynncloud-db", fromNetwork: legacyNet)
            await docker.removeNetwork(name: legacyNet)
        }

        var endpoint = "http://\(validated.containerName):\(validated.port)"
        if allowHostLoopbackDev && request.bindLoopbackForHostDev,
           let inspected = try await docker.inspectContainer(name: validated.containerName),
           let hostPort = inspected.publishedLoopbackPorts["\(validated.port)/tcp"] {
            endpoint = "http://127.0.0.1:\(hostPort)"
        }

        return AIOAppDeployResponse(
            containerName: validated.containerName,
            internalEndpoint: endpoint,
            network: validated.networkName
        )
    }

    /// Stops and removes a third-party app container, cleans up any leftover legacy per-app network,
    /// and optionally purges its data volume.
    public func removeApp(id: String, purge: Bool) async throws {
        let cName = ContainerPolicyEngine.appContainerName(for: id)
        try await docker.removeContainerIfPresent(name: cName)
        for legacyNet in ContainerPolicyEngine.legacyPerAppNetworkNames(for: id) {
            await docker.disconnectContainer(containerName: "fynncloud-server", fromNetwork: legacyNet)
            await docker.disconnectContainer(containerName: "fynncloud-db", fromNetwork: legacyNet)
            await docker.removeNetwork(name: legacyNet)
        }
        if purge {
            try await docker.removeVolume(name: ContainerPolicyEngine.appVolumeName(for: id))
        }
    }

    public struct SupervisorInspectionDetails: Sendable {
        public let status: AIOSupervisorStatus
        public let repoDigests: [String]
    }

    public func inspectSupervisorDetails(stack: StackSpec) async -> SupervisorInspectionDetails {
        let fallbackImage = stack.pinnedImages["aio"] ?? "ghcr.io/fynncloudproject/aio:\(stack.channel.rawValue)"
        let dockerReachable = await docker.ping()

        guard dockerReachable, let inspected = try? await docker.inspectContainer(name: "fynncloud-aio") else {
            return SupervisorInspectionDetails(
                status: AIOSupervisorStatus(
                    containerName: "fynncloud-aio",
                    image: fallbackImage,
                    imageId: nil,
                    currentDigest: nil,
                    state: dockerReachable ? "missing" : "unknown"
                ),
                repoDigests: []
            )
        }

        let effectiveImage = inspected.configImage.isEmpty ? fallbackImage : inspected.configImage
        let imgInfo = await docker.inspectImage(reference: inspected.imageId.isEmpty ? effectiveImage : inspected.imageId)
        let repoDigests = imgInfo?.repoDigests ?? []
        let parsedDigest: String? = {
            for rd in repoDigests {
                if let atIdx = rd.lastIndex(of: "@") {
                    return String(rd[rd.index(after: atIdx)...])
                }
            }
            return inspected.imageId.isEmpty ? nil : inspected.imageId
        }()

        return SupervisorInspectionDetails(
            status: AIOSupervisorStatus(
                containerName: "fynncloud-aio",
                image: effectiveImage,
                imageId: inspected.imageId.isEmpty ? nil : inspected.imageId,
                currentDigest: parsedDigest,
                state: inspected.running ? "running" : "stopped"
            ),
            repoDigests: repoDigests
        )
    }

    public func inspectSupervisorStatus(stack: StackSpec) async -> AIOSupervisorStatus {
        await inspectSupervisorDetails(stack: stack).status
    }

    /// Ensures the persistent `fynncloud-aio` supervisor container (`serve` daemon) is running.
    /// Supports `docker exec -it fynncloud-aio fynncloud-aio upgrade`, one-shot
    /// `docker run -it --rm -v /var/run/docker.sock:/var/run/docker.sock -v fynncloud_aio_data:/data ... setup|upgrade`,
    /// and Web UI self-update handoffs.
    public func ensureSupervisorContainerRunning(
        defaultImage: String = "ghcr.io/fynncloudproject/aio:stable",
        replaceIfImageChanged: Bool = false,
        handoffDelaySeconds: Int = 1
    ) async throws -> AIOSupervisorLaunchOutcome {
        let supervisorName = "fynncloud-aio"
        let selfInfo = await docker.inspectCurrentContainer()
        let existing = try await docker.inspectContainer(name: supervisorName)
        let existingMounts = existing != nil ? await docker.inspectContainerMounts(name: supervisorName) : (nil, nil, [])

        let targetImage: String = {
            if replaceIfImageChanged {
                return defaultImage
            }
            return selfInfo?.image ?? existing?.configImage ?? defaultImage
        }()

        try await docker.ensureVolume(name: ContainerPolicyEngine.aioSocketVolume)
        let dataVolumeName = selfInfo?.dataMountSource ?? existingMounts.0 ?? "fynncloud_aio_data"
        if selfInfo?.dataMountSource == nil && existingMounts.0 == nil {
            try await docker.ensureVolume(name: dataVolumeName)
        }
        let dockerSocketSource = selfInfo?.dockerSocketSource ?? existingMounts.1 ?? "/var/run/docker.sock"

        // Preserve operator-configured security overrides across supervisor self-updates so hardening settings
        // (e.g. `AIO_RELEASE_PUBLIC_KEY_PEM`, `AIO_APPS_NETWORK_INTERNAL`, `AIO_SOCKET_GID`) are never wiped.
        let preservedEnvKeys: Set<String> = [
            "AIO_APPS_NETWORK_INTERNAL",
            "AIO_RELEASE_PUBLIC_KEY_PEM",
            "AIO_RELEASE_FEED_URL",
            "AIO_ALLOW_SOCKET_RECOVERY_KIT",
            "AIO_ALLOW_HOST_LOOPBACK_DEV",
            "AIO_ALLOW_WRITABLE_APP_ROOTFS",
            "AIO_ALLOW_UNSIGNED_SUPERVISOR_UPDATE",
            "AIO_ALLOW_DOWNGRADE",
            "AIO_ALLOW_CUSTOM_RELEASE_REPOS",
            "AIO_SOCKET_GID",
        ]
        var preservedMap: [String: String] = [:]
        for sourceEnv in [existingMounts.2, selfInfo?.env ?? []] {
            for entry in sourceEnv {
                guard let eqIdx = entry.firstIndex(of: "=") else { continue }
                let key = String(entry[..<eqIdx])
                if preservedEnvKeys.contains(key) {
                    preservedMap[key] = String(entry[entry.index(after: eqIdx)...])
                }
            }
        }
        for key in preservedEnvKeys {
            if let val = Environment.get(key), !val.isEmpty {
                preservedMap[key] = val
            }
        }
        let preservedEnvLines = preservedMap.keys.sorted().map { "\($0)=\(preservedMap[$0]!)" }

        func buildSupervisorPayloadData(image: String) throws -> Data {
            let supMemBytes: Int64 = 512 * 1024 * 1024
            let supervisorEnv = [
                "AIO_DATA_DIR=/data",
                "AIO_LISTEN_SOCKET=/run/fynncloud-aio/aio.sock",
                "AIO_DOCKER_SOCKET=/var/run/docker.sock",
            ] + preservedEnvLines
            let payload: [String: Any] = [
                "Image": image,
                "Cmd": ["serve"],
                "Env": supervisorEnv,
                "Labels": [
                    "ch.fynncloud.aio.managed": "true",
                    "ch.fynncloud.aio.component": "aio",
                ],
                "HostConfig": [
                    "CapDrop": ["ALL"],
                    "SecurityOpt": ["no-new-privileges:true"],
                    "Privileged": false,
                    "IpcMode": "private",
                    "ReadonlyRootfs": true,
                    "Tmpfs": ["/tmp": "rw,nosuid,nodev,noexec,size=32m"],
                    "PidsLimit": 256,
                    "Memory": supMemBytes,
                    "MemorySwap": supMemBytes,
                    "LogConfig": [
                        "Type": "json-file",
                        "Config": ["max-size": "10m", "max-file": "3"],
                    ],
                    "RestartPolicy": ["Name": "unless-stopped"],
                    "Binds": [
                        "\(dockerSocketSource):/var/run/docker.sock",
                        "\(dataVolumeName):/data",
                        "\(ContainerPolicyEngine.aioSocketVolume):/run/fynncloud-aio",
                    ],
                ],
            ]
            return try JSONSerialization.data(withJSONObject: payload)
        }

        if let existing {
            if replaceIfImageChanged {
                let targetImgInfo = await docker.inspectImage(reference: targetImage)
                let needsSwap = targetImgInfo != nil && !existing.imageId.isEmpty && existing.imageId != targetImgInfo?.id
                if needsSwap {
                    // If executing inside `fynncloud-aio` itself (via Web UI or `docker exec`), spawn a one-shot
                    // `--rm` helper from the NEW image so this container doesn't SIGKILL itself mid-swap.
                    if let selfInfo, selfInfo.id == existing.id {
                        _ = try await docker.spawnDetachedEphemeralContainer(
                            namePrefix: "fynncloud-aio-upgrader",
                            image: targetImage,
                            cmd: ["upgrade", "--no-pull", "--handoff-delay", "\(max(1, handoffDelaySeconds))"],
                            env: [
                                "AIO_DATA_DIR=/data",
                                "AIO_DOCKER_SOCKET=/var/run/docker.sock",
                            ] + preservedEnvLines,
                            binds: [
                                "\(dockerSocketSource):/var/run/docker.sock",
                                "\(dataVolumeName):/data",
                                "\(ContainerPolicyEngine.aioSocketVolume):/run/fynncloud-aio",
                            ]
                        )
                        return .handoffScheduled(image: targetImage)
                    }

                    try await docker.removeContainerIfPresent(name: supervisorName)
                    try await docker.createContainer(name: supervisorName, payloadData: try buildSupervisorPayloadData(image: targetImage))
                    try await docker.startContainer(name: supervisorName)
                    return .replacedAndStarted(image: targetImage)
                }
            }

            if let selfInfo, selfInfo.id == existing.id, getpid() == 1 {
                return .currentContainerIsPID1Supervisor
            }
            if existing.running {
                return .alreadyRunning
            }
            try await docker.startContainer(name: supervisorName)
            return .startedExisting
        }

        try await docker.createContainer(name: supervisorName, payloadData: try buildSupervisorPayloadData(image: targetImage))
        try await docker.startContainer(name: supervisorName)
        return .createdAndStarted(
            image: targetImage,
            hadPersistentDataMount: selfInfo?.dataMountSource != nil || existingMounts.0 != nil
        )
    }
}
