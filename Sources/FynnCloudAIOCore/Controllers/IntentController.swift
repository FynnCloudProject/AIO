import Foundation
import Vapor

/// Exposes the narrow, policy-checked Intent API over the Unix socket (`/v1/...`).
/// Never passes raw Docker Engine payloads from callers.
public struct IntentController: RouteCollection, Sendable {
    private let store: StackStore
    private let secrets: SecretsManager
    private let stepUpGuard: StepUpNonceGuard
    private let replayGuard: RequestReplayGuard
    private let auditLogger: AIOAuditLogger
    private let docker: DockerEngineClient
    private let reconciler: StackReconciler
    private let backupManager: BackupManager
    private let updateManager: UpdateManager
    private let diagnostics: DiagnosticsService

    public init(
        store: StackStore,
        secrets: SecretsManager,
        stepUpGuard: StepUpNonceGuard,
        replayGuard: RequestReplayGuard = RequestReplayGuard(),
        auditLogger: AIOAuditLogger,
        docker: DockerEngineClient,
        reconciler: StackReconciler,
        backupManager: BackupManager,
        updateManager: UpdateManager,
        diagnostics: DiagnosticsService
    ) {
        self.store = store
        self.secrets = secrets
        self.stepUpGuard = stepUpGuard
        self.replayGuard = replayGuard
        self.auditLogger = auditLogger
        self.docker = docker
        self.reconciler = reconciler
        self.backupManager = backupManager
        self.updateManager = updateManager
        self.diagnostics = diagnostics
    }

    public func boot(routes: any RoutesBuilder) throws {
        // Lightweight socket liveness check
        routes.get("_ping") { _ in "OK" }

        let v1 = routes.grouped("v1").grouped(AIOAuthMiddleware(secrets: secrets, replayGuard: replayGuard))

        // Status & Diagnostics
        v1.get("status", use: getStatus)
        v1.post("reconcile", use: triggerReconcile)
        v1.get("diagnostics", use: getDiagnostics)
        v1.get("diagnostics", "bundle", use: getSupportBundle)

        // First-Run Setup & Recovery Kit
        v1.get("setup", "status", use: getSetupStatus)
        v1.post("setup", "claim", use: claimSetup)
        v1.post("recovery-kit", use: exportRecoveryKit)

        // Built-in Component Catalog (`eurooffice`, `livekit`) & Maintenance Mode
        v1.get("components", "sync", use: syncComponentSettings)
        v1.post("components", ":id", use: toggleComponent)
        v1.post("maintenance", use: setMaintenanceMode)

        // Signed Updates & Automatic Rollback
        v1.post("updates", "check", use: checkUpdates)
        v1.post("updates", "apply", use: applyUpdate)
        v1.post("supervisor", "update", use: updateSupervisor)

        // Restic Backups, Restore Drills, & Instance Restore
        v1.get("backups", use: listBackups)
        v1.put("backups", "config", use: updateBackupConfig)
        v1.post("backups", "run", use: runBackup)
        v1.post("backups", "verify", use: verifyBackupDrill)
        v1.post("restore", use: restoreSnapshot)

        // Sandboxed Third-Party App Container Orchestration
        v1.post("apps", ":id", "deploy", use: deployApp)
        v1.post("apps", ":id", "start", use: startApp)
        v1.post("apps", ":id", "stop", use: stopApp)
        v1.post("apps", ":id", "restart", use: restartApp)
        v1.delete("apps", ":id", use: removeApp)
    }

    // MARK: - Status & Diagnostics

    @Sendable
    private func getStatus(req: Request) async throws -> AIOStatusResponse {
        let stack = try await store.loadOrDefault()
        let runtime = await store.loadRuntimeState()
        let supervisor = await reconciler.inspectSupervisorStatus(stack: stack)
        let components = try await reconciler.inspectComponentStatuses(stack: stack)
        let claimed = await secrets.isSetupClaimed()
        let disk = DiagnosticsService.queryDiskUsage(at: store.dataDirectory)
        let snippets = CaddyfileGenerator.generateExternalProxySnippets(for: stack)

        // Never expose embedded backup URI credentials or secret fragments in API telemetry.
        var redactedStack = stack
        redactedStack.backup.repository = DiagnosticsService.redactURI(stack.backup.repository)
        var redactedRuntime = runtime
        redactedRuntime.lastReconcileError = runtime.lastReconcileError.map(DiagnosticsService.redactSecretsInText)
        redactedRuntime.lastBackupError = runtime.lastBackupError.map(DiagnosticsService.redactSecretsInText)
        redactedRuntime.lastUpdateError = runtime.lastUpdateError.map(DiagnosticsService.redactSecretsInText)

        return AIOStatusResponse(
            managed: true,
            setupClaimed: claimed,
            stack: redactedStack,
            runtime: redactedRuntime,
            supervisor: supervisor,
            components: components,
            diskUsage: disk,
            proxySnippets: snippets
        )
    }

    @Sendable
    private func triggerReconcile(req: Request) async throws -> [AIOComponentStatus] {
        try await reconciler.reconcile()
    }

    @Sendable
    private func getDiagnostics(req: Request) async throws -> AIODiagnosticsResponse {
        try await diagnostics.runDiagnostics()
    }

    @Sendable
    private func getSupportBundle(req: Request) async throws -> AIOSupportBundleResponse {
        try await diagnostics.buildRedactedSupportBundle()
    }

    // MARK: - Setup & Recovery Kit

    @Sendable
    private func getSetupStatus(req: Request) async throws -> AIOSetupStatusResponse {
        let tokenRequired = await secrets.isSetupTokenRequired()
        let claimed = await secrets.isSetupClaimed()
        return AIOSetupStatusResponse(tokenRequired: tokenRequired, claimed: claimed)
    }

    @Sendable
    private func claimSetup(req: Request) async throws -> AIOSetupClaimResponse {
        let body = try req.content.decode(AIOSetupClaimRequest.self)
        try await secrets.claimSetupToken(body.token)

        var stack = try await store.loadOrDefault()
        var docsURL: String? = nil
        var docsSecret: String? = nil
        var livekitPublicURL: String? = nil
        var livekitInternalURL: String? = nil
        var livekitApiKey: String? = nil
        var livekitApiSecret: String? = nil
        var stackMutated = false

        if body.enableEuroOffice == true && !stack.components.eurooffice.enabled {
            stack.components.eurooffice.enabled = true
            stackMutated = true
        }
        if let wantLiveKit = body.enableLiveKit, stack.components.livekit.enabled != wantLiveKit {
            stack.components.livekit.enabled = wantLiveKit
            stackMutated = true
        }
        if stackMutated {
            try await store.save(stack, reason: "setup-claim")
            // Defer container reconciliation until after AuthController.setup writes DB settings
            // and finishes returning its response through fynncloud-proxy.
            if await docker.ping() {
                scheduleReconcileAfterResponse(logger: req.logger, delayNanoseconds: 1_500_000_000)
            }
        }

        if stack.components.eurooffice.enabled {
            docsURL = stack.resolvedEuroOfficeURL
            docsSecret = try await secrets.read(.euroofficeJwtSecret)
        }
        if stack.components.livekit.enabled {
            livekitPublicURL = stack.resolvedLiveKitURL
            livekitInternalURL = "http://fynncloud-livekit:7880"
            livekitApiKey = try await secrets.read(.livekitApiKey)
            livekitApiSecret = try await secrets.read(.livekitApiSecret)
        }

        let kit = try await secrets.exportRecoveryKit(stack: stack)
        await auditLogger.record(action: "setup:claim", detail: "Initial AIO setup claimed")
        return AIOSetupClaimResponse(
            claimed: true,
            recoveryKit: kit,
            docsServerURL: docsURL,
            docsJwtSecret: docsSecret,
            livekitPublicURL: livekitPublicURL,
            livekitInternalURL: livekitInternalURL,
            livekitApiKey: livekitApiKey,
            livekitApiSecret: livekitApiSecret
        )
    }

    @Sendable
    private func exportRecoveryKit(req: Request) async throws -> AIORecoveryKit {
        if (Environment.get("AIO_ALLOW_SOCKET_RECOVERY_KIT") ?? "true").lowercased() == "false" {
            throw Abort(
                .forbidden,
                reason: "Remote recovery-kit export is disabled by supervisor policy. Run `docker exec fynncloud-aio fynncloud-aio recovery-kit` on the host."
            )
        }
        let stepUp = try await requireStepUp(req: req, action: "recovery-kit")
        let stack = try await store.loadOrDefault()
        await auditLogger.record(action: "recovery-kit", adminId: stepUp.adminId, detail: "Exported recovery kit")
        return try await secrets.exportRecoveryKit(stack: stack)
    }

    // MARK: - Optional Components (`eurooffice`, `livekit`) & Maintenance

    @Sendable
    private func syncComponentSettings(req: Request) async throws -> AIOComponentSettingsSyncResponse {
        let stack = try await store.loadOrDefault()
        let claimed = await secrets.isSetupClaimed()
        let euroofficeEnabled = stack.components.eurooffice.enabled
        let livekitEnabled = stack.components.livekit.enabled

        return AIOComponentSettingsSyncResponse(
            setupClaimed: claimed,
            euroofficeEnabled: euroofficeEnabled,
            docsServerURL: euroofficeEnabled ? stack.resolvedEuroOfficeURL : nil,
            livekitEnabled: livekitEnabled,
            livekitPublicURL: livekitEnabled ? stack.resolvedLiveKitURL : nil,
            livekitInternalURL: livekitEnabled ? "http://fynncloud-livekit:7880" : nil,
            livekitApiKey: livekitEnabled ? (try await secrets.read(.livekitApiKey)) : nil,
            livekitApiSecret: livekitEnabled ? (try await secrets.read(.livekitApiSecret)) : nil
        )
    }

    @Sendable
    private func toggleComponent(req: Request) async throws -> AIOComponentToggleResponse {
        guard let id = req.parameters.get("id")?.lowercased(),
              id == "eurooffice" || id == "livekit"
        else {
            throw Abort(.badRequest, reason: "Component is not in the FynnCloud AIO catalog (supported optional components: 'eurooffice', 'livekit').")
        }

        let body = try req.content.decode(AIOComponentToggleRequest.self)
        let validatedCustomDomain: String??
        if let rawDomain = body.domain {
            let trimmed = rawDomain.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty {
                validatedCustomDomain = .some(nil)
            } else {
                guard StackInputValidator.isValidHostname(trimmed) else {
                    throw Abort(.unprocessableEntity, reason: "Invalid custom domain '\(trimmed)'. Must be a valid hostname or IP address.")
                }
                validatedCustomDomain = .some(trimmed)
            }
        } else {
            validatedCustomDomain = nil
        }

        var stack = try await store.loadOrDefault()
        if id == "eurooffice" {
            stack.components.eurooffice.enabled = body.enabled
            if let domainUpdate = validatedCustomDomain {
                stack.components.eurooffice.domain = domainUpdate
            }
            try await store.save(stack, reason: body.enabled ? "enable-eurooffice" : "disable-eurooffice")
        } else {
            stack.components.livekit.enabled = body.enabled
            if let domainUpdate = validatedCustomDomain {
                stack.components.livekit.domain = domainUpdate
            }
            try await store.save(stack, reason: body.enabled ? "enable-livekit" : "disable-livekit")
        }
        await auditLogger.record(action: "components:\(id)", detail: "enabled=\(body.enabled)")

        let statuses = try await reconciler.inspectComponentStatuses(stack: stack)
        if await docker.ping() {
            // Delay proxy/component reconciliation slightly so the HTTP response finishes flowing
            // through fynncloud-proxy before Caddy is recreated with the updated route.
            scheduleReconcileAfterResponse(logger: req.logger, delayNanoseconds: 1_000_000_000)
        }

        guard let compStatus = statuses.first(where: { $0.id == id }) else {
            throw Abort(.internalServerError, reason: "Component '\(id)' missing from status plan.")
        }

        if id == "eurooffice" {
            if body.enabled {
                let docsURL = stack.resolvedEuroOfficeURL
                let jwt = try await secrets.read(.euroofficeJwtSecret)
                return AIOComponentToggleResponse(
                    component: compStatus,
                    docsServerURL: docsURL,
                    docsJwtSecret: jwt,
                    wopiPublicURL: stack.publicFrontendURL
                )
            } else {
                return AIOComponentToggleResponse(
                    component: compStatus,
                    docsServerURL: "",
                    docsJwtSecret: nil,
                    wopiPublicURL: nil
                )
            }
        } else {
            if body.enabled {
                let apiKey = try await secrets.read(.livekitApiKey)
                let apiSecret = try await secrets.read(.livekitApiSecret)
                return AIOComponentToggleResponse(
                    component: compStatus,
                    livekitPublicURL: stack.resolvedLiveKitURL,
                    livekitInternalURL: "http://fynncloud-livekit:7880",
                    livekitApiKey: apiKey,
                    livekitApiSecret: apiSecret
                )
            } else {
                return AIOComponentToggleResponse(
                    component: compStatus,
                    livekitPublicURL: "",
                    livekitInternalURL: "",
                    livekitApiKey: "",
                    livekitApiSecret: ""
                )
            }
        }
    }

    @Sendable
    private func setMaintenanceMode(req: Request) async throws -> AIOStatusResponse {
        let body = try req.content.decode(AIOMaintenanceRequest.self)
        var stack = try await store.loadOrDefault()
        stack.maintenanceMode = body.enabled
        try await store.save(stack, reason: body.enabled ? "maintenance-on" : "maintenance-off")
        if await docker.ping() {
            _ = try await reconciler.reconcile()
        }
        return try await getStatus(req: req)
    }

    // MARK: - Updates

    @Sendable
    private func checkUpdates(req: Request) async throws -> AIOUpdateCheckResponse {
        let body = try? req.content.decode(AIOUpdateCheckRequest.self)
        return try await updateManager.checkForUpdates(channelOverride: body?.channel)
    }

    @Sendable
    private func applyUpdate(req: Request) async throws -> AIOUpdateApplyResponse {
        let stepUp = try await requireStepUp(req: req, action: "updates:apply")
        let body = try req.content.decode(AIOUpdateApplyRequest.self)
        await auditLogger.record(
            action: "updates:apply",
            adminId: stepUp.adminId,
            detail: "channel=\(body.channel?.rawValue ?? "default")"
        )
        return try await updateManager.applyUpdate(request: body)
    }

    @Sendable
    private func updateSupervisor(req: Request) async throws -> AIOSupervisorUpdateResponse {
        let stepUp = try await requireStepUp(req: req, action: "updates:apply")
        let body = (try? req.content.decode(AIOSupervisorUpdateRequest.self)) ?? AIOSupervisorUpdateRequest()
        await auditLogger.record(
            action: "supervisor:update",
            adminId: stepUp.adminId,
            detail: "channel=\(body.channel?.rawValue ?? "default")"
        )
        return try await updateManager.updateSupervisor(request: body)
    }

    // MARK: - Backups & Restore

    @Sendable
    private func listBackups(req: Request) async throws -> AIOBackupListResponse {
        try await backupManager.listSnapshots()
    }

    @Sendable
    private func updateBackupConfig(req: Request) async throws -> AIOBackupListResponse {
        let stepUp = try await requireStepUp(req: req, action: "backups:config")
        let body = try req.content.decode(AIOBackupConfigUpdateRequest.self)

        let trimmedSchedule = body.schedule.trimmingCharacters(in: .whitespacesAndNewlines)
        guard StackInputValidator.isValidCronSchedule(trimmedSchedule) else {
            throw Abort(.unprocessableEntity, reason: "Invalid backup cron schedule (expected 5 fields).")
        }
        let validatedRepo = try StackInputValidator.validateBackupRepository(body.repository, targetType: body.targetType)
        guard (0...365).contains(body.retention.keepDaily),
              (0...104).contains(body.retention.keepWeekly),
              (0...120).contains(body.retention.keepMonthly)
        else {
            throw Abort(.unprocessableEntity, reason: "Backup retention counts are out of allowed bounds.")
        }

        let trimmedSftpKey = body.sftpPrivateKey?.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedSftpKnownHosts = body.sftpKnownHosts?.trimmingCharacters(in: .whitespacesAndNewlines)
        if let key = trimmedSftpKey, key.contains("\0") {
            throw Abort(.unprocessableEntity, reason: "Invalid SFTP private key.")
        }
        if let hosts = trimmedSftpKnownHosts, hosts.contains("\0") {
            throw Abort(.unprocessableEntity, reason: "Invalid SFTP known_hosts content.")
        }

        if body.enabled && body.targetType == .sftp {
            let existingKey = await secrets.readOptional(.backupSftpPrivateKey)
            let existingHosts = await secrets.readOptional(.backupSftpKnownHosts)
            let hasKey = (trimmedSftpKey?.isEmpty == false) || (existingKey?.isEmpty == false)
            let hasHosts = (trimmedSftpKnownHosts?.isEmpty == false) || (existingHosts?.isEmpty == false)
            guard hasKey, hasHosts else {
                throw Abort(.unprocessableEntity, reason: "SFTP backups require both an SSH private key and a pinned known_hosts entry (from ssh-keyscan).")
            }
        }

        var stack = try await store.loadOrDefault()
        stack.backup.enabled = body.enabled
        stack.backup.schedule = trimmedSchedule
        stack.backup.targetType = body.targetType
        stack.backup.repository = validatedRepo
        stack.backup.retention = body.retention
        try await store.save(stack, reason: "backup-config")

        if let accessKey = body.s3AccessKeyId, !accessKey.isEmpty {
            try await secrets.write(.backupS3AccessKeyId, value: accessKey)
        }
        if let secretKey = body.s3SecretAccessKey, !secretKey.isEmpty {
            try await secrets.write(.backupS3SecretAccessKey, value: secretKey)
        }
        if let sftpKey = trimmedSftpKey, !sftpKey.isEmpty {
            try await secrets.write(.backupSftpPrivateKey, value: sftpKey)
        }
        if let sftpHosts = trimmedSftpKnownHosts, !sftpHosts.isEmpty {
            try await secrets.write(.backupSftpKnownHosts, value: sftpHosts)
        }

        await auditLogger.record(
            action: "backups:config",
            adminId: stepUp.adminId,
            detail: "enabled=\(body.enabled) target=\(body.targetType.rawValue)"
        )
        return try await backupManager.listSnapshots()
    }

    @Sendable
    private func runBackup(req: Request) async throws -> AIOBackupRunResponse {
        try await backupManager.runBackup(tag: "manual")
    }

    @Sendable
    private func verifyBackupDrill(req: Request) async throws -> AIORestoreDrillResponse {
        try await backupManager.runRestoreDrill()
    }

    @Sendable
    private func restoreSnapshot(req: Request) async throws -> AIORestoreResponse {
        let body = try req.content.decode(AIORestoreRequest.self)

        guard StackInputValidator.isValidSnapshotId(body.snapshotId) else {
            throw Abort(.unprocessableEntity, reason: "Invalid snapshot identifier (expected 'latest' or 8-64 hex characters).")
        }
        if let encKey = body.encryptionKey?.trimmingCharacters(in: .whitespacesAndNewlines), !encKey.isEmpty {
            guard encKey.utf8.count >= 32, !StackInputValidator.containsControlCharacters(encKey) else {
                throw Abort(.unprocessableEntity, reason: "Restored encryption key must be at least 32 characters and contain no control characters.")
            }
        }
        if let overrideRepo = body.repository?.trimmingCharacters(in: .whitespacesAndNewlines), !overrideRepo.isEmpty {
            let currentStack = try await store.loadOrDefault()
            let targetType = body.targetType ?? currentStack.backup.targetType
            _ = try StackInputValidator.validateBackupRepository(overrideRepo, targetType: targetType)
        }

        // Allow first-run restore using an unclaimed setup token; require admin step-up once claimed.
        let setupTokenUsed: String?
        let actorId: String?
        if !(await secrets.isSetupClaimed()),
           let setupToken = body.setupToken?.trimmingCharacters(in: .whitespacesAndNewlines), !setupToken.isEmpty {
            try await secrets.verifyUnclaimedSetupToken(setupToken)
            setupTokenUsed = setupToken
            actorId = "setup-token"
        } else {
            let stepUp = try await requireStepUp(req: req, action: "restore")
            setupTokenUsed = nil
            actorId = stepUp.adminId
        }

        let response = try await backupManager.restore(request: body)
        // Consume the setup token once a pre-claim restore succeeds so it can never be reused.
        if let setupTokenUsed {
            try? await secrets.claimSetupToken(setupTokenUsed)
        }
        await auditLogger.record(
            action: "restore",
            adminId: actorId,
            detail: "snapshot=\(response.restoredSnapshotId)"
        )
        return response
    }

    // MARK: - Third-Party Apps

    @Sendable
    private func deployApp(req: Request) async throws -> AIOAppDeployResponse {
        guard let id = req.parameters.get("id") else {
            throw Abort(.badRequest, reason: "Missing app ID")
        }
        let body = try req.content.decode(AIOAppDeployRequest.self)
        guard body.spec.id == id else {
            throw Abort(.badRequest, reason: "Path app ID '\(id)' does not match manifest ID '\(body.spec.id)'.")
        }
        let deployed = try await reconciler.deployApp(body)
        await auditLogger.record(action: "apps:deploy", detail: "id=\(id) image=\(body.spec.image)")
        return deployed
    }

    @Sendable
    private func startApp(req: Request) async throws -> AIOAppDeployResponse {
        let id = try requireValidAppId(req)
        let cName = ContainerPolicyEngine.appContainerName(for: id)
        let port = try requireValidPort(req)
        try await reconciler.ensureAppOnSharedNetwork(id: id)
        try await docker.startContainer(name: cName)
        return try await appEndpointResponse(id: id, containerName: cName, port: port)
    }

    @Sendable
    private func stopApp(req: Request) async throws -> HTTPStatus {
        let id = try requireValidAppId(req)
        try await docker.stopContainer(name: ContainerPolicyEngine.appContainerName(for: id))
        return .noContent
    }

    @Sendable
    private func restartApp(req: Request) async throws -> AIOAppDeployResponse {
        let id = try requireValidAppId(req)
        let cName = ContainerPolicyEngine.appContainerName(for: id)
        let port = try requireValidPort(req)
        try await reconciler.ensureAppOnSharedNetwork(id: id)
        try await docker.restartContainer(name: cName)
        return try await appEndpointResponse(id: id, containerName: cName, port: port)
    }

    private func appEndpointResponse(id: String, containerName: String, port: Int) async throws -> AIOAppDeployResponse {
        var endpoint = "http://\(containerName):\(port)"
        if let inspected = try await docker.inspectContainer(name: containerName),
           let hostPort = inspected.publishedLoopbackPorts["\(port)/tcp"] {
            endpoint = "http://127.0.0.1:\(hostPort)"
        }
        return AIOAppDeployResponse(
            containerName: containerName,
            internalEndpoint: endpoint,
            network: ContainerPolicyEngine.appsNetwork
        )
    }

    @Sendable
    private func removeApp(req: Request) async throws -> HTTPStatus {
        let id = try requireValidAppId(req)
        let purge = (try? req.query.get(Bool.self, at: "purge")) ?? false
        try await reconciler.removeApp(id: id, purge: purge)
        await auditLogger.record(action: "apps:remove", detail: "id=\(id) purge=\(purge)")
        return .noContent
    }

    // MARK: - Helpers

    private func requireValidAppId(_ req: Request) throws -> String {
        guard let id = req.parameters.get("id"), ContainerPolicyEngine.isValidAppId(id) else {
            throw Abort(.badRequest, reason: "Invalid app identifier.")
        }
        return id
    }

    private func requireValidPort(_ req: Request) throws -> Int {
        let port = (try? req.query.get(Int.self, at: "port")) ?? 8080
        guard (1...65535).contains(port) else {
            throw Abort(.badRequest, reason: "Invalid container port.")
        }
        return port
    }

    private func scheduleReconcileAfterResponse(
        logger: Logger,
        delayNanoseconds: UInt64 = 1_500_000_000
    ) {
        let reconciler = self.reconciler
        let docker = self.docker
        Task {
            try? await Task.sleep(nanoseconds: delayNanoseconds)
            guard await docker.ping() else { return }
            do {
                _ = try await reconciler.reconcile()
            } catch {
                logger.warning("Deferred AIO reconciliation failed: \(error)")
            }
        }
    }

    @discardableResult
    private func requireStepUp(req: Request, action: String) async throws -> AIOSignatureScheme.StepUpPayload {
        let secret = try await secrets.read(.aioHmacSecret)
        let headerToken = req.headers.first(name: AIOSignatureScheme.stepUpHeader)
        return try await stepUpGuard.verifyAndConsume(
            token: headerToken,
            secret: secret,
            expectedAction: action
        )
    }
}

