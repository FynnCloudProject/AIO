import Foundation
import Logging
import Vapor

/// Orchestrates encrypted restic backups (local, S3, SFTP), scheduled restore drills, and full instance restores.
public actor BackupManager {
    private static let stagingVolume = "fynncloud_backup_staging"
    private static let localBackupVolume = "fynncloud_backups_local"

    private let store: StackStore
    private let secrets: SecretsManager
    private let docker: DockerEngineClient
    private let reconciler: StackReconciler
    private let logger: Logger

    public init(
        store: StackStore,
        secrets: SecretsManager,
        docker: DockerEngineClient,
        reconciler: StackReconciler,
        logger: Logger
    ) {
        self.store = store
        self.secrets = secrets
        self.docker = docker
        self.reconciler = reconciler
        self.logger = logger
    }

    // MARK: - List Snapshots

    public func listSnapshots() async throws -> AIOBackupListResponse {
        let stack = try await store.loadOrDefault()
        let runtime = await store.loadRuntimeState()
        var safeBackupConfig = stack.backup
        safeBackupConfig.repository = DiagnosticsService.redactURI(stack.backup.repository)

        guard stack.backup.enabled, await docker.ping() else {
            return AIOBackupListResponse(
                config: safeBackupConfig,
                lastBackupAt: runtime.lastBackupAt,
                lastRestoreDrillAt: runtime.lastRestoreDrillAt,
                lastRestoreDrillPassed: runtime.lastRestoreDrillPassed,
                lastRestoreDrillMessage: runtime.lastRestoreDrillMessage,
                snapshots: []
            )
        }

        let resticImage = stack.pinnedImages["restic"] ?? StackSpec.defaultImages["restic"] ?? "restic/restic:0.17.3"
        let (env, binds) = try await buildResticEnvironment(backup: stack.backup, includeStorage: false)

        let (code, output) = try await docker.runEphemeralJob(
            namePrefix: "fynncloud-restic-list",
            image: resticImage,
            cmd: ["snapshots", "--json"],
            env: env,
            network: stack.backup.targetType == .local ? "none" : ContainerPolicyEngine.frontendNetwork,
            binds: binds,
            timeoutSeconds: 60
        )

        var snapshots: [AIOBackupSnapshot] = []
        if code == 0, let jsonStart = output.firstIndex(of: "["),
           let data = String(output[jsonStart...]).data(using: .utf8),
           let rawList = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] {
            snapshots = rawList.compactMap { item in
                guard let id = item["id"] as? String else { return nil }
                let shortId = (item["short_id"] as? String) ?? String(id.prefix(8))
                let time = (item["time"] as? String) ?? ""
                let hostname = (item["hostname"] as? String) ?? "fynncloud"
                let tags = (item["tags"] as? [String]) ?? []
                return AIOBackupSnapshot(id: id, shortId: shortId, time: time, hostname: hostname, tags: tags)
            }.reversed()
        }

        return AIOBackupListResponse(
            config: safeBackupConfig,
            lastBackupAt: runtime.lastBackupAt,
            lastRestoreDrillAt: runtime.lastRestoreDrillAt,
            lastRestoreDrillPassed: runtime.lastRestoreDrillPassed,
            lastRestoreDrillMessage: runtime.lastRestoreDrillMessage,
            snapshots: snapshots
        )
    }

    // MARK: - Run Backup

    public func runBackup(tag: String = "manual") async throws -> AIOBackupRunResponse {
        let stack = try await store.loadOrDefault()
        let dbPassword = try await secrets.read(.dbPassword)
        let dbImage = stack.pinnedImages["db"] ?? StackSpec.defaultImages["db"] ?? "pgvector/pgvector:0.8.0-pg16"
        let resticImage = stack.pinnedImages["restic"] ?? StackSpec.defaultImages["restic"] ?? "restic/restic:0.17.3"

        let safeTagRaw = tag.replacingOccurrences(of: "[^A-Za-z0-9._-]", with: "-", options: .regularExpression)
        let safeTag = safeTagRaw.isEmpty || safeTagRaw.hasPrefix("-") ? "manual" : String(safeTagRaw.prefix(64))

        // Always start from a clean staging volume and remove it deterministically after backup finishes
        // so unencrypted PostgreSQL dumps never remain on disk.
        try? await docker.removeVolume(name: Self.stagingVolume)
        try await docker.ensureVolume(name: Self.stagingVolume)
        if stack.backup.targetType == .local {
            try await docker.ensureVolume(name: Self.localBackupVolume)
        }

        do {
            // Seed current stack.yaml into staging so every snapshot is self-describing
            let stackYaml = StackYamlCodec.encode(stack)
            try await docker.populateVolume(
                volumeName: Self.stagingVolume,
                files: [.init(name: "stack.yaml", data: Data(stackYaml.utf8), mode: 0o600)],
                carrierImage: resticImage
            )

            // 1. Consistent logical PostgreSQL dump (`pg_dump -Fc`) over the internal `backend` network
            let (dumpCode, dumpOut) = try await docker.runEphemeralJob(
                namePrefix: "fynncloud-pgdump",
                image: dbImage,
                cmd: [
                    "pg_dump",
                    "-h", "fynncloud-db",
                    "-U", "fynncloud",
                    "-d", "fynncloud",
                    "-Fc",
                    "-f", "/staging/fynncloud.pgdump",
                ],
                env: ["PGPASSWORD=\(dbPassword)"],
                network: ContainerPolicyEngine.backendNetwork,
                binds: ["\(Self.stagingVolume):/staging"],
                timeoutSeconds: 600
            )
            guard dumpCode == 0 else {
                let msg = DiagnosticsService.redactSecretsInText("PostgreSQL dump failed (exit \(dumpCode)): \(dumpOut)")
                try? await store.updateRuntimeState { $0.lastBackupError = msg }
                throw Abort(.badGateway, reason: msg)
            }

            // 2. Ensure restic repository is initialized, then snapshot `/staging` + `/storage`
            let (env, binds) = try await buildResticEnvironment(
                backup: stack.backup,
                includeStorage: true,
                storageVolume: stack.resolvedServerStorageVolume
            )
            let net = stack.backup.targetType == .local ? "none" : ContainerPolicyEngine.frontendNetwork

            _ = try await docker.runEphemeralJob(
                namePrefix: "fynncloud-restic-init",
                image: resticImage,
                cmd: ["init"],
                env: env,
                network: net,
                binds: binds,
                timeoutSeconds: 60
            )

            let (backupCode, backupOut) = try await docker.runEphemeralJob(
                namePrefix: "fynncloud-restic-backup",
                image: resticImage,
                cmd: ["backup", "--json", "--tag", safeTag, "--", "/staging", "/storage"],
                env: env,
                network: net,
                binds: binds,
                capAdd: ["DAC_OVERRIDE", "DAC_READ_SEARCH"],
                timeoutSeconds: 1800
            )
            guard backupCode == 0 else {
                let msg = DiagnosticsService.redactSecretsInText("Restic backup failed (exit \(backupCode)): \(backupOut)")
                try? await store.updateRuntimeState { $0.lastBackupError = msg }
                throw Abort(.badGateway, reason: msg)
            }

            let snapshotId = Self.extractSnapshotId(fromResticJSONLines: backupOut) ?? "latest"

            // 3. Apply retention policy
            _ = try? await docker.runEphemeralJob(
                namePrefix: "fynncloud-restic-prune",
                image: resticImage,
                cmd: [
                    "forget", "--prune",
                    "--keep-daily", "\(max(1, stack.backup.retention.keepDaily))",
                    "--keep-weekly", "\(max(1, stack.backup.retention.keepWeekly))",
                    "--keep-monthly", "\(max(1, stack.backup.retention.keepMonthly))",
                ],
                env: env,
                network: net,
                binds: binds,
                timeoutSeconds: 600
            )

            try? await docker.removeVolume(name: Self.stagingVolume)

            let now = Date()
            try await store.updateRuntimeState { state in
                state.lastBackupAt = now
                state.lastBackupSnapshotId = snapshotId
                state.lastBackupError = nil
            }

            return AIOBackupRunResponse(
                snapshotId: snapshotId,
                completedAt: now,
                message: "Encrypted snapshot '\(snapshotId)' completed and pruned."
            )
        } catch {
            try? await docker.removeVolume(name: Self.stagingVolume)
            throw error
        }
    }

    // MARK: - Restore Drill (Automated Verification)

    /// Verifies repository cryptographic integrity AND extracts the latest DB dump into an isolated volume
    /// to run `pg_restore --list`, proving backups are genuinely restorable.
    public func runRestoreDrill() async throws -> AIORestoreDrillResponse {
        let stack = try await store.loadOrDefault()
        let resticImage = stack.pinnedImages["restic"] ?? StackSpec.defaultImages["restic"] ?? "restic/restic:0.17.3"
        let dbImage = stack.pinnedImages["db"] ?? StackSpec.defaultImages["db"] ?? "pgvector/pgvector:0.8.0-pg16"
        let drillVolume = "fynncloud_restore_drill"

        try? await docker.removeVolume(name: drillVolume)
        try await docker.ensureVolume(name: drillVolume)

        do {
            let (env, baseBinds) = try await buildResticEnvironment(backup: stack.backup, includeStorage: false)
            let drillBinds = baseBinds + ["\(drillVolume):/drill"]
            let net = stack.backup.targetType == .local ? "none" : ContainerPolicyEngine.frontendNetwork

            let (checkCode, checkOut) = try await docker.runEphemeralJob(
                namePrefix: "fynncloud-restic-check",
                image: resticImage,
                cmd: ["check", "--read-data-subset=5%"],
                env: env,
                network: net,
                binds: drillBinds,
                timeoutSeconds: 600
            )
            guard checkCode == 0 else {
                let msg = DiagnosticsService.redactSecretsInText("Repository integrity check failed: \(checkOut)")
                try? await docker.removeVolume(name: drillVolume)
                try await recordDrill(passed: false, message: msg)
                return AIORestoreDrillResponse(passed: false, message: msg)
            }

            let (restoreCode, restoreOut) = try await docker.runEphemeralJob(
                namePrefix: "fynncloud-restic-drill",
                image: resticImage,
                cmd: ["restore", "--target", "/drill", "--include", "/staging/fynncloud.pgdump", "--", "latest"],
                env: env,
                network: net,
                binds: drillBinds,
                capAdd: ["CHOWN", "FOWNER", "DAC_OVERRIDE"],
                timeoutSeconds: 600
            )
            guard restoreCode == 0 else {
                let msg = DiagnosticsService.redactSecretsInText("Snapshot test extraction failed: \(restoreOut)")
                try? await docker.removeVolume(name: drillVolume)
                try await recordDrill(passed: false, message: msg)
                return AIORestoreDrillResponse(passed: false, message: msg)
            }

            let (pgListCode, pgListOut) = try await docker.runEphemeralJob(
                namePrefix: "fynncloud-pgrestore-verify",
                image: dbImage,
                cmd: ["pg_restore", "--list", "/drill/staging/fynncloud.pgdump"],
                env: [],
                network: "none",
                binds: ["\(drillVolume):/drill:ro"],
                timeoutSeconds: 120
            )
            guard pgListCode == 0 else {
                let msg = DiagnosticsService.redactSecretsInText("Database archive TOC verification failed: \(pgListOut)")
                try? await docker.removeVolume(name: drillVolume)
                try await recordDrill(passed: false, message: msg)
                return AIORestoreDrillResponse(passed: false, message: msg)
            }

            try? await docker.removeVolume(name: drillVolume)
            let summary = "Verified repository integrity (5% data read) and validated PostgreSQL archive TOC."
            try await recordDrill(passed: true, message: summary)
            return AIORestoreDrillResponse(passed: true, message: summary)
        } catch {
            try? await docker.removeVolume(name: drillVolume)
            throw error
        }
    }

    // MARK: - Full Instance Restore

    public func restore(request: AIORestoreRequest) async throws -> AIORestoreResponse {
        let trimmedSnap = request.snapshotId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard StackInputValidator.isValidSnapshotId(trimmedSnap) else {
            throw Abort(.unprocessableEntity, reason: "Invalid snapshot identifier (expected 'latest' or 8-64 hex characters).")
        }
        let targetSnap = trimmedSnap.isEmpty ? "latest" : trimmedSnap

        var stack = try await store.loadOrDefault()
        var effectiveBackup = stack.backup
        if let overrideTarget = request.targetType {
            effectiveBackup.targetType = overrideTarget
        }
        if let overrideRepo = request.repository?.trimmingCharacters(in: .whitespacesAndNewlines), !overrideRepo.isEmpty {
            effectiveBackup.repository = try StackInputValidator.validateBackupRepository(
                overrideRepo,
                targetType: effectiveBackup.targetType
            )
        } else {
            effectiveBackup.repository = try StackInputValidator.validateBackupRepository(
                effectiveBackup.repository,
                targetType: effectiveBackup.targetType
            )
        }

        // Keep override credentials ephemeral until the snapshot extraction & restore succeed so a typo
        // or failed restore never clobbers the server's existing backup secrets.
        let overridePwd = request.backupPassword?.trimmingCharacters(in: .whitespacesAndNewlines)
        let overrideAccessKey = request.s3AccessKeyId?.trimmingCharacters(in: .whitespacesAndNewlines)
        let overrideSecretKey = request.s3SecretAccessKey?.trimmingCharacters(in: .whitespacesAndNewlines)

        let resticImage = stack.pinnedImages["restic"] ?? StackSpec.defaultImages["restic"] ?? "restic/restic:0.17.3"
        let dbImage = stack.pinnedImages["db"] ?? StackSpec.defaultImages["db"] ?? "pgvector/pgvector:0.8.0-pg16"
        let dbPassword = try await secrets.read(.dbPassword)

        // 1. Enable maintenance mode on the web UI while restoring (keep fynncloud-server alive
        // because this restore request is actively proxied through SystemController on fynncloud-server).
        let wasMaintenance = stack.maintenanceMode
        stack.maintenanceMode = true
        try await store.save(stack, reason: "pre-restore")
        _ = try? await reconciler.reconcile()

        let restoreScratch = "fynncloud_restore_scratch"
        do {
            try? await docker.removeVolume(name: restoreScratch)
            try await docker.ensureVolume(name: restoreScratch)

            let (env, baseBinds) = try await buildResticEnvironment(
                backup: effectiveBackup,
                includeStorage: false,
                overridePassword: (overridePwd?.isEmpty == false) ? overridePwd : nil,
                overrideS3AccessKeyId: (overrideAccessKey?.isEmpty == false) ? overrideAccessKey : nil,
                overrideS3SecretAccessKey: (overrideSecretKey?.isEmpty == false) ? overrideSecretKey : nil
            )
            let binds = baseBinds + [
                "\(restoreScratch):/restore",
            ]
            let net = effectiveBackup.targetType == .local ? "none" : ContainerPolicyEngine.frontendNetwork

            // 2. Extract snapshot into scratch volume using `--` before targetSnap to prevent restic option injection.
            let (extCode, extOut) = try await docker.runEphemeralJob(
                namePrefix: "fynncloud-restic-restore",
                image: resticImage,
                cmd: ["restore", "--target", "/restore", "--", targetSnap],
                env: env,
                network: net,
                binds: binds,
                capAdd: ["CHOWN", "FOWNER", "DAC_OVERRIDE"],
                timeoutSeconds: 1800
            )
            guard extCode == 0 else {
                throw Abort(.badGateway, reason: DiagnosticsService.redactSecretsInText("Failed to restore snapshot '\(targetSnap)': \(extOut)"))
            }

            // 3. Terminate other active DB sessions, reset public schema, and restore PostgreSQL dump cleanly
            let (pgCode, pgOut) = try await docker.runEphemeralJob(
                namePrefix: "fynncloud-pgrestore",
                image: dbImage,
                cmd: [
                    "sh", "-ec",
                    """
                    psql -h fynncloud-db -U fynncloud -d postgres -v ON_ERROR_STOP=1 -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = 'fynncloud' AND pid <> pg_backend_pid();"
                    psql -h fynncloud-db -U fynncloud -d fynncloud -v ON_ERROR_STOP=1 -c "DROP SCHEMA IF EXISTS public CASCADE; CREATE SCHEMA public AUTHORIZATION fynncloud;"
                    pg_restore -h fynncloud-db -U fynncloud -d fynncloud --no-owner --no-privileges --exit-on-error /restore/staging/fynncloud.pgdump
                    """,
                ],
                env: ["PGPASSWORD=\(dbPassword)"],
                network: ContainerPolicyEngine.backendNetwork,
                binds: ["\(restoreScratch):/restore:ro"],
                timeoutSeconds: 1200
            )
            guard pgCode == 0 else {
                throw Abort(.badGateway, reason: DiagnosticsService.redactSecretsInText("Database restore failed: \(pgOut)"))
            }

            // 4. Sync restored file storage into `server_storage` without dereferencing symlinks (`chown -Rh`)
            let (syncCode, syncOut) = try await docker.runEphemeralJob(
                namePrefix: "fynncloud-storage-sync",
                image: dbImage,
                cmd: [
                    "sh", "-ec",
                    """
                    find /storage_live -mindepth 1 -delete
                    if [ -d /restore/storage ]; then
                      cp -a /restore/storage/. /storage_live/
                    fi
                    chown -Rh 999:999 /storage_live
                    """,
                ],
                env: [],
                network: "none",
                binds: [
                    "\(restoreScratch):/restore:ro",
                    "\(stack.resolvedServerStorageVolume):/storage_live",
                ],
                capAdd: ["CHOWN", "FOWNER", "DAC_OVERRIDE"],
                timeoutSeconds: 600
            )
            guard syncCode == 0 else {
                throw Abort(.badGateway, reason: DiagnosticsService.redactSecretsInText("Storage restore failed: \(syncOut)"))
            }

            try? await docker.removeVolume(name: restoreScratch)

            // Persist validated override credentials & repository ONLY after restore succeeds.
            if let pwd = overridePwd, !pwd.isEmpty {
                try await secrets.write(.resticPassword, value: pwd)
            }
            if let key = overrideAccessKey, !key.isEmpty {
                try await secrets.write(.backupS3AccessKeyId, value: key)
            }
            if let sec = overrideSecretKey, !sec.isEmpty {
                try await secrets.write(.backupS3SecretAccessKey, value: sec)
            }
            stack.backup = effectiveBackup

            // 5. Bring stack back online and verify health
            stack.maintenanceMode = wasMaintenance
            try await store.save(stack, reason: "post-restore")
            _ = try await reconciler.reconcile()
            try await reconciler.waitForCoreHealthy(timeoutSeconds: 60)

            logger.info("Successfully restored FynnCloud from snapshot '\(targetSnap)'")
            return AIORestoreResponse(
                restoredSnapshotId: targetSnap,
                message: "Restored database and file storage from snapshot '\(targetSnap)'."
            )
        } catch {
            try? await docker.removeVolume(name: restoreScratch)
            // Ensure maintenance mode is reverted or server restarted if restore failed midway
            stack.maintenanceMode = wasMaintenance
            _ = try? await store.save(stack, reason: "restore-failed")
            _ = try? await reconciler.reconcile()
            throw error
        }
    }

    // MARK: - Private Helpers

    private func recordDrill(passed: Bool, message: String) async throws {
        try await store.updateRuntimeState { state in
            state.lastRestoreDrillAt = Date()
            state.lastRestoreDrillPassed = passed
            state.lastRestoreDrillMessage = message
        }
    }

    private func buildResticEnvironment(
        backup: BackupSpec,
        includeStorage: Bool,
        storageVolume: String = ContainerPolicyEngine.serverStorageVolume,
        overridePassword: String? = nil,
        overrideS3AccessKeyId: String? = nil,
        overrideS3SecretAccessKey: String? = nil
    ) async throws -> (env: [String], binds: [String]) {
        let resticPassword: String
        if let overridePassword, !overridePassword.isEmpty {
            resticPassword = overridePassword
        } else {
            resticPassword = try await secrets.read(.resticPassword)
        }
        var repo = try StackInputValidator.validateBackupRepository(backup.repository, targetType: backup.targetType)
        var binds: [String] = []

        if backup.targetType == .local {
            repo = "/backups/restic"
            binds.append("\(Self.localBackupVolume):/backups")
        }
        if includeStorage {
            binds.append("\(Self.stagingVolume):/staging:ro")
            binds.append("\(storageVolume):/storage:ro")
        }

        var env = [
            "RESTIC_REPOSITORY=\(repo)",
            "RESTIC_PASSWORD=\(resticPassword)",
        ]
        if backup.targetType == .s3 {
            let storedKeyId = await secrets.readOptional(.backupS3AccessKeyId)
            if let keyId = overrideS3AccessKeyId ?? storedKeyId {
                env.append("AWS_ACCESS_KEY_ID=\(keyId)")
            }
            let storedSecretKey = await secrets.readOptional(.backupS3SecretAccessKey)
            if let secretKey = overrideS3SecretAccessKey ?? storedSecretKey {
                env.append("AWS_SECRET_ACCESS_KEY=\(secretKey)")
            }
        }
        return (env, binds)
    }

    public static func extractSnapshotId(fromResticJSONLines output: String) -> String? {
        for line in output.components(separatedBy: .newlines).reversed() {
            guard line.contains("\"summary\""),
                  let data = line.data(using: .utf8),
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let snapId = obj["snapshot_id"] as? String
            else { continue }
            return String(snapId.prefix(12))
        }
        return nil
    }
}
