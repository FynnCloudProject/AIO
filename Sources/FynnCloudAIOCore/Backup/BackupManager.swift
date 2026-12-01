#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
import Foundation
import Logging
import Vapor

/// Orchestrates consistent encrypted restic backups (local, S3, SFTP), scheduled restore drills,
/// and full instance restores covering PostgreSQL (`public` + `app_*` schemas and roles), file storage,
/// and third-party app data volumes.
public actor BackupManager {
    private static let stagingVolume = "fynncloud_backup_staging"
    private static let localBackupVolume = "fynncloud_backups_local"
    private static let sshSecretsVolume = "fynncloud_backup_ssh"
    private static let appDataVolumePrefix = "fynncloud-app-data-"
    private static let warmupTag = "_fynncloud_warmup"
    public static let backupLockFileName = "backup.lock"

    private let store: StackStore
    private let secrets: SecretsManager
    private let docker: DockerEngineClient
    private let reconciler: StackReconciler
    private let logger: Logger
    private let socketDirectory: String

    public private(set) var isBackupOrRestoreActive: Bool = false

    public init(
        store: StackStore,
        secrets: SecretsManager,
        docker: DockerEngineClient,
        reconciler: StackReconciler,
        logger: Logger,
        socketDirectory: String? = nil
    ) {
        self.store = store
        self.secrets = secrets
        self.docker = docker
        self.reconciler = reconciler
        self.logger = logger
        self.socketDirectory = socketDirectory ?? "/run/fynncloud-aio"
    }

    public static func clearStaleFreezeLock(in socketDirectory: String) {
        let lockPath = (socketDirectory as NSString).appendingPathComponent(backupLockFileName)
        try? FileManager.default.removeItem(atPath: lockPath)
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
        let resticCtx = try await prepareResticContext(
            backup: stack.backup,
            resticImage: resticImage,
            includeStaging: false,
            includeStorage: false
        )

        let code: Int
        let output: String
        do {
            (code, output) = try await docker.runEphemeralJob(
                namePrefix: "fynncloud-restic-list",
                image: resticImage,
                cmd: resticCtx.globalArgs + ["snapshots", "--json"],
                env: resticCtx.env,
                network: resticCtx.network,
                binds: resticCtx.binds,
                timeoutSeconds: 60
            )
            await cleanupResticContext(resticCtx)
        } catch {
            await cleanupResticContext(resticCtx)
            throw error
        }

        var snapshots: [AIOBackupSnapshot] = []
        if code == 0, let jsonStart = output.firstIndex(of: "["),
           let data = String(output[jsonStart...]).data(using: .utf8),
           let rawList = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] {
            snapshots = rawList.compactMap { item in
                guard let id = item["id"] as? String else { return nil }
                let tags = (item["tags"] as? [String]) ?? []
                if tags.contains(Self.warmupTag) { return nil }
                let shortId = (item["short_id"] as? String) ?? String(id.prefix(8))
                let time = (item["time"] as? String) ?? ""
                let hostname = (item["hostname"] as? String) ?? "fynncloud"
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

    // MARK: - Run Consistent Atomic Backup

    public func runBackup(tag: String = "manual", stopServerForFreeze: Bool = false) async throws -> AIOBackupRunResponse {
        guard !isBackupOrRestoreActive else {
            throw Abort(.conflict, reason: "A backup or restore operation is already in progress.")
        }
        isBackupOrRestoreActive = true
        defer { isBackupOrRestoreActive = false }

        let stack = try await store.loadOrDefault()
        let dbPassword = try await secrets.read(.dbPassword)
        let dbImage = stack.pinnedImages["db"] ?? StackSpec.defaultImages["db"] ?? "pgvector/pgvector:0.8.0-pg16"
        let resticImage = stack.pinnedImages["restic"] ?? StackSpec.defaultImages["restic"] ?? "restic/restic:0.17.3"

        let safeTagRaw = tag.replacingOccurrences(of: "[^A-Za-z0-9._-]", with: "-", options: .regularExpression)
        let safeTag = safeTagRaw.isEmpty || safeTagRaw.hasPrefix("-") || safeTagRaw == Self.warmupTag
            ? "manual"
            : String(safeTagRaw.prefix(64))

        // Always start from a clean staging volume and delete it deterministically afterwards
        // so unencrypted database dumps never linger on disk.
        try? await docker.removeVolume(name: Self.stagingVolume)
        try await docker.ensureVolume(name: Self.stagingVolume)
        if stack.backup.targetType == .local {
            try await docker.ensureVolume(name: Self.localBackupVolume)
        }

        let appVolumes = await discoverAppDataVolumes()
        let resticCtx = try await prepareResticContext(
            backup: stack.backup,
            resticImage: resticImage,
            includeStaging: true,
            includeStorage: true,
            storageVolume: stack.resolvedServerStorageVolume,
            appDataVolumes: appVolumes
        )

        var didWarmup = false
        do {
            // Ensure restic repository is initialized before entering freeze.
            _ = try await docker.runEphemeralJob(
                namePrefix: "fynncloud-restic-init",
                image: resticImage,
                cmd: resticCtx.globalArgs + ["init"],
                env: resticCtx.env,
                network: resticCtx.network,
                binds: resticCtx.binds,
                timeoutSeconds: 60
            )

            // 1. Online warm-up pass for remote repositories (S3 / SFTP): uploads 99%+ of file blobs
            // while FynnCloud remains completely online so the consistent freeze below takes only seconds.
            if stack.backup.targetType != .local {
                var warmPaths = ["/storage"]
                if !appVolumes.isEmpty { warmPaths.append("/app-data") }
                let (warmCode, _) = try await docker.runEphemeralJob(
                    namePrefix: "fynncloud-restic-warmup",
                    image: resticImage,
                    cmd: resticCtx.globalArgs + ["backup", "--tag", Self.warmupTag, "--"] + warmPaths,
                    env: resticCtx.env,
                    network: resticCtx.network,
                    binds: resticCtx.binds,
                    capAdd: ["DAC_OVERRIDE", "DAC_READ_SEARCH"],
                    timeoutSeconds: 1800
                )
                didWarmup = (warmCode == 0)
            }

            // 2. Enter brief consistent write-freeze: lock server mutations + stop running app containers
            // (and stop fynncloud-server on unattended scheduled backups) so Postgres, storage, and app data
            // are captured at the exact same consistent point in time.
            let freeze = await acquireWriteFreeze(stopServer: stopServerForFreeze)
            let snapshotId: String
            do {
                // Seed current stack.yaml into staging so every snapshot is self-describing.
                let stackYaml = StackYamlCodec.encode(stack)
                try await docker.populateVolume(
                    volumeName: Self.stagingVolume,
                    files: [.init(name: "stack.yaml", data: Data(stackYaml.utf8), mode: 0o600)],
                    carrierImage: resticImage
                )

                // Dump full database (public + all app_* schemas) AND cluster-wide app_* roles
                // (excluding superusers fynncloud/postgres so new-host restores keep their own DB password).
                let dumpScript = """
                pg_dump -h fynncloud-db -U fynncloud -d fynncloud -Fc -f /staging/fynncloud.pgdump
                pg_dumpall -h fynncloud-db -U fynncloud --roles-only \
                  | grep -E '^(CREATE|ALTER) ROLE "?app_[a-z0-9_]+"?([ ;]|$)' \
                  > /staging/app_roles.sql || true
                """
                let (dumpCode, dumpOut) = try await docker.runEphemeralJob(
                    namePrefix: "fynncloud-pgdump",
                    image: dbImage,
                    cmd: ["sh", "-ec", dumpScript],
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

                // Consistent restic snapshot of DB dump + roles + stack.yaml + live storage + app data volumes.
                var snapshotPaths = ["/staging", "/storage"]
                if !appVolumes.isEmpty { snapshotPaths.append("/app-data") }

                let (backupCode, backupOut) = try await docker.runEphemeralJob(
                    namePrefix: "fynncloud-restic-backup",
                    image: resticImage,
                    cmd: resticCtx.globalArgs + ["backup", "--json", "--tag", safeTag, "--"] + snapshotPaths,
                    env: resticCtx.env,
                    network: resticCtx.network,
                    binds: resticCtx.binds,
                    capAdd: ["DAC_OVERRIDE", "DAC_READ_SEARCH"],
                    timeoutSeconds: 1800
                )
                guard backupCode == 0 else {
                    let msg = DiagnosticsService.redactSecretsInText("Restic backup failed (exit \(backupCode)): \(backupOut)")
                    try? await store.updateRuntimeState { $0.lastBackupError = msg }
                    throw Abort(.badGateway, reason: msg)
                }

                snapshotId = Self.extractSnapshotId(fromResticJSONLines: backupOut) ?? "latest"
                await releaseWriteFreeze(freeze)
            } catch {
                await releaseWriteFreeze(freeze)
                throw error
            }

            // 3. Post-freeze housekeeping (completely online): remove temporary warmup tag & enforce retention.
            if didWarmup {
                _ = try? await docker.runEphemeralJob(
                    namePrefix: "fynncloud-restic-cleanwarm",
                    image: resticImage,
                    cmd: resticCtx.globalArgs + ["forget", "--tag", Self.warmupTag, "--keep-last", "0"],
                    env: resticCtx.env,
                    network: resticCtx.network,
                    binds: resticCtx.binds,
                    timeoutSeconds: 120
                )
            }

            _ = try? await docker.runEphemeralJob(
                namePrefix: "fynncloud-restic-prune",
                image: resticImage,
                cmd: resticCtx.globalArgs + [
                    "forget", "--prune",
                    "--keep-daily", "\(max(1, stack.backup.retention.keepDaily))",
                    "--keep-weekly", "\(max(1, stack.backup.retention.keepWeekly))",
                    "--keep-monthly", "\(max(1, stack.backup.retention.keepMonthly))",
                ],
                env: resticCtx.env,
                network: resticCtx.network,
                binds: resticCtx.binds,
                timeoutSeconds: 600
            )

            try? await docker.removeVolume(name: Self.stagingVolume)
            await cleanupResticContext(resticCtx)

            let now = Date()
            try await store.updateRuntimeState { state in
                state.lastBackupAt = now
                state.lastBackupSnapshotId = snapshotId
                state.lastBackupError = nil
            }

            let appSuffix = appVolumes.isEmpty ? "" : " (including \(appVolumes.count) app volume(s))"
            return AIOBackupRunResponse(
                snapshotId: snapshotId,
                completedAt: now,
                message: "Consistent encrypted snapshot '\(snapshotId)' completed\(appSuffix) and pruned."
            )
        } catch {
            if didWarmup {
                _ = try? await docker.runEphemeralJob(
                    namePrefix: "fynncloud-restic-cleanwarm",
                    image: resticImage,
                    cmd: resticCtx.globalArgs + ["forget", "--tag", Self.warmupTag, "--keep-last", "0"],
                    env: resticCtx.env,
                    network: resticCtx.network,
                    binds: resticCtx.binds,
                    timeoutSeconds: 120
                )
            }
            try? await docker.removeVolume(name: Self.stagingVolume)
            await cleanupResticContext(resticCtx)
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

        let resticCtx = try await prepareResticContext(
            backup: stack.backup,
            resticImage: resticImage,
            includeStaging: false,
            includeStorage: false
        )

        do {
            let drillBinds = resticCtx.binds + ["\(drillVolume):/drill"]

            let (checkCode, checkOut) = try await docker.runEphemeralJob(
                namePrefix: "fynncloud-restic-check",
                image: resticImage,
                cmd: resticCtx.globalArgs + ["check", "--read-data-subset=5%"],
                env: resticCtx.env,
                network: resticCtx.network,
                binds: drillBinds,
                timeoutSeconds: 600
            )
            guard checkCode == 0 else {
                let msg = DiagnosticsService.redactSecretsInText("Repository integrity check failed: \(checkOut)")
                try? await docker.removeVolume(name: drillVolume)
                await cleanupResticContext(resticCtx)
                try await recordDrill(passed: false, message: msg)
                return AIORestoreDrillResponse(passed: false, message: msg)
            }

            let (restoreCode, restoreOut) = try await docker.runEphemeralJob(
                namePrefix: "fynncloud-restic-drill",
                image: resticImage,
                cmd: resticCtx.globalArgs + ["restore", "--target", "/drill", "--include", "/staging/fynncloud.pgdump", "--", "latest"],
                env: resticCtx.env,
                network: resticCtx.network,
                binds: drillBinds,
                capAdd: ["CHOWN", "FOWNER", "DAC_OVERRIDE"],
                timeoutSeconds: 600
            )
            guard restoreCode == 0 else {
                let msg = DiagnosticsService.redactSecretsInText("Snapshot test extraction failed: \(restoreOut)")
                try? await docker.removeVolume(name: drillVolume)
                await cleanupResticContext(resticCtx)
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
                await cleanupResticContext(resticCtx)
                try await recordDrill(passed: false, message: msg)
                return AIORestoreDrillResponse(passed: false, message: msg)
            }

            try? await docker.removeVolume(name: drillVolume)
            await cleanupResticContext(resticCtx)
            let summary = "Verified repository integrity (5% data read) and validated PostgreSQL archive TOC."
            try await recordDrill(passed: true, message: summary)
            return AIORestoreDrillResponse(passed: true, message: summary)
        } catch {
            try? await docker.removeVolume(name: drillVolume)
            await cleanupResticContext(resticCtx)
            throw error
        }
    }

    // MARK: - Full Instance Restore

    public func restore(request: AIORestoreRequest) async throws -> AIORestoreResponse {
        guard !isBackupOrRestoreActive else {
            throw Abort(.conflict, reason: "A backup or restore operation is already in progress.")
        }
        isBackupOrRestoreActive = true
        defer { isBackupOrRestoreActive = false }

        let trimmedSnap = request.snapshotId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard StackInputValidator.isValidSnapshotId(trimmedSnap) else {
            throw Abort(.unprocessableEntity, reason: "Invalid snapshot identifier (expected 'latest' or 8-64 hex characters).")
        }
        let targetSnap = trimmedSnap.isEmpty ? "latest" : trimmedSnap

        let overrideEncKey = request.encryptionKey?.trimmingCharacters(in: .whitespacesAndNewlines)
        if let key = overrideEncKey, !key.isEmpty {
            guard key.utf8.count >= 32, !StackInputValidator.containsControlCharacters(key) else {
                throw Abort(.unprocessableEntity, reason: "Encryption key must be at least 32 characters and contain no control characters.")
            }
        }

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

        // Keep override credentials ephemeral until extraction & restore succeed so a typo
        // or failed restore never clobbers the server's existing secrets.
        let overridePwd = request.backupPassword?.trimmingCharacters(in: .whitespacesAndNewlines)
        let overrideAccessKey = request.s3AccessKeyId?.trimmingCharacters(in: .whitespacesAndNewlines)
        let overrideSecretKey = request.s3SecretAccessKey?.trimmingCharacters(in: .whitespacesAndNewlines)
        let overrideSftpKey = request.sftpPrivateKey?.trimmingCharacters(in: .whitespacesAndNewlines)
        let overrideSftpHosts = request.sftpKnownHosts?.trimmingCharacters(in: .whitespacesAndNewlines)

        let resticImage = stack.pinnedImages["restic"] ?? StackSpec.defaultImages["restic"] ?? "restic/restic:0.17.3"
        let dbImage = stack.pinnedImages["db"] ?? StackSpec.defaultImages["db"] ?? "pgvector/pgvector:0.8.0-pg16"
        let dbPassword = try await secrets.read(.dbPassword)

        // 1. Freeze server mutations + stop running app containers + show web maintenance banner
        // (keep fynncloud-server alive because this restore request is proxied through SystemController).
        let wasMaintenance = stack.maintenanceMode
        stack.maintenanceMode = true
        try await store.save(stack, reason: "pre-restore")
        _ = try? await reconciler.reconcile()

        let freeze = await acquireWriteFreeze(stopServer: false)
        let restoreScratch = "fynncloud_restore_scratch"
        var resticCtx: ResticContext? = nil

        do {
            try? await docker.removeVolume(name: restoreScratch)
            try await docker.ensureVolume(name: restoreScratch)

            let ctx = try await prepareResticContext(
                backup: effectiveBackup,
                resticImage: resticImage,
                includeStaging: false,
                includeStorage: false,
                overridePassword: (overridePwd?.isEmpty == false) ? overridePwd : nil,
                overrideS3AccessKeyId: (overrideAccessKey?.isEmpty == false) ? overrideAccessKey : nil,
                overrideS3SecretAccessKey: (overrideSecretKey?.isEmpty == false) ? overrideSecretKey : nil,
                overrideSftpPrivateKey: (overrideSftpKey?.isEmpty == false) ? overrideSftpKey : nil,
                overrideSftpKnownHosts: (overrideSftpHosts?.isEmpty == false) ? overrideSftpHosts : nil
            )
            resticCtx = ctx

            let binds = ctx.binds + ["\(restoreScratch):/restore"]

            // 2. Extract snapshot into scratch volume using `--` before targetSnap to prevent restic flag injection.
            let (extCode, extOut) = try await docker.runEphemeralJob(
                namePrefix: "fynncloud-restic-restore",
                image: resticImage,
                cmd: ctx.globalArgs + ["restore", "--target", "/restore", "--", targetSnap],
                env: ctx.env,
                network: ctx.network,
                binds: binds,
                capAdd: ["CHOWN", "FOWNER", "DAC_OVERRIDE"],
                timeoutSeconds: 1800
            )
            guard extCode == 0 else {
                throw Abort(.badGateway, reason: DiagnosticsService.redactSecretsInText("Failed to restore snapshot '\(targetSnap)': \(extOut)"))
            }

            // 3. Terminate active DB sessions, drop `public` + all `app_*` schemas, restore `app_*` roles,
            // run `pg_restore`, and repair ownership/grants for every restored app schema.
            let restoreDBScript = """
            psql -h fynncloud-db -U fynncloud -d postgres -v ON_ERROR_STOP=1 -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = 'fynncloud' AND pid <> pg_backend_pid();"
            psql -h fynncloud-db -U fynncloud -d fynncloud -v ON_ERROR_STOP=1 <<'SQL'
            DO $$
            DECLARE r RECORD;
            BEGIN
              FOR r IN SELECT schema_name FROM information_schema.schemata WHERE schema_name LIKE 'app\\_%' ESCAPE '\\' LOOP
                EXECUTE format('DROP SCHEMA IF EXISTS %I CASCADE', r.schema_name);
              END LOOP;
            END $$;
            DROP SCHEMA IF EXISTS public CASCADE;
            CREATE SCHEMA public AUTHORIZATION fynncloud;
            SQL
            if [ -s /restore/staging/app_roles.sql ]; then
              psql -h fynncloud-db -U fynncloud -d postgres -f /restore/staging/app_roles.sql || true
            fi
            pg_restore -h fynncloud-db -U fynncloud -d fynncloud --no-owner --no-privileges --exit-on-error /restore/staging/fynncloud.pgdump
            psql -h fynncloud-db -U fynncloud -d fynncloud -v ON_ERROR_STOP=1 <<'SQL'
            DO $$
            DECLARE
              r RECORD;
              role_name TEXT;
            BEGIN
              FOR r IN SELECT schema_name FROM information_schema.schemata WHERE schema_name LIKE 'app\\_%' ESCAPE '\\' LOOP
                role_name := r.schema_name || '_user';
                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = role_name) THEN
                  EXECUTE format('GRANT ALL PRIVILEGES ON SCHEMA %I TO %I', r.schema_name, role_name);
                  EXECUTE format('GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA %I TO %I', r.schema_name, role_name);
                  EXECUTE format('GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA %I TO %I', r.schema_name, role_name);
                  EXECUTE format('GRANT ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA %I TO %I', r.schema_name, role_name);
                  EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA %I GRANT ALL ON TABLES TO %I', r.schema_name, role_name);
                  EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA %I GRANT ALL ON SEQUENCES TO %I', r.schema_name, role_name);
                  EXECUTE format('ALTER ROLE %I SET search_path TO %I', role_name, r.schema_name);
                  EXECUTE format('REVOKE ALL ON SCHEMA public FROM %I', role_name);
                END IF;
              END LOOP;
            END $$;
            SQL
            """
            let (pgCode, pgOut) = try await docker.runEphemeralJob(
                namePrefix: "fynncloud-pgrestore",
                image: dbImage,
                cmd: ["sh", "-ec", restoreDBScript],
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

            // 5. Restore any snapshotted third-party app volumes (`fynncloud-app-data-<id>`)
            let (appListCode, appListOut) = try await docker.runEphemeralJob(
                namePrefix: "fynncloud-appdata-list",
                image: dbImage,
                cmd: ["sh", "-c", "if [ -d /restore/app-data ]; then ls -1 /restore/app-data; fi"],
                env: [],
                network: "none",
                binds: ["\(restoreScratch):/restore:ro"],
                timeoutSeconds: 60
            )
            var restoredAppVolumes = 0
            if appListCode == 0 {
                let appIds = appListOut
                    .components(separatedBy: .newlines)
                    .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                    .filter { ContainerPolicyEngine.isValidAppId($0) }
                for appId in appIds {
                    let targetVol = "\(Self.appDataVolumePrefix)\(appId)"
                    try await docker.ensureVolume(name: targetVol)
                    let (appSyncCode, appSyncOut) = try await docker.runEphemeralJob(
                        namePrefix: "fynncloud-appdata-sync",
                        image: dbImage,
                        cmd: [
                            "sh", "-ec",
                            """
                            find /app_live -mindepth 1 -delete
                            if [ -n "$(ls -A /restore/app-data/\(appId) 2>/dev/null)" ]; then
                              cp -a /restore/app-data/\(appId)/. /app_live/
                            fi
                            """,
                        ],
                        env: [],
                        network: "none",
                        binds: [
                            "\(restoreScratch):/restore:ro",
                            "\(targetVol):/app_live",
                        ],
                        capAdd: ["CHOWN", "FOWNER", "DAC_OVERRIDE", "DAC_READ_SEARCH"],
                        timeoutSeconds: 600
                    )
                    guard appSyncCode == 0 else {
                        throw Abort(.badGateway, reason: DiagnosticsService.redactSecretsInText("App volume restore for '\(appId)' failed: \(appSyncOut)"))
                    }
                    restoredAppVolumes += 1
                }
            }

            try? await docker.removeVolume(name: restoreScratch)
            if let resticCtx { await cleanupResticContext(resticCtx) }

            // 6. Persist validated override credentials & encryption key ONLY after restore succeeds.
            var encryptionKeyChanged = false
            if let encKey = overrideEncKey, !encKey.isEmpty {
                let currentEnc = await secrets.readOptional(.encryptionKey)
                if currentEnc != encKey {
                    try await secrets.write(.encryptionKey, value: encKey)
                    encryptionKeyChanged = true
                }
            }
            if let pwd = overridePwd, !pwd.isEmpty {
                try await secrets.write(.resticPassword, value: pwd)
            }
            if let key = overrideAccessKey, !key.isEmpty {
                try await secrets.write(.backupS3AccessKeyId, value: key)
            }
            if let sec = overrideSecretKey, !sec.isEmpty {
                try await secrets.write(.backupS3SecretAccessKey, value: sec)
            }
            if let sftpKey = overrideSftpKey, !sftpKey.isEmpty {
                try await secrets.write(.backupSftpPrivateKey, value: sftpKey)
            }
            if let sftpHosts = overrideSftpHosts, !sftpHosts.isEmpty {
                try await secrets.write(.backupSftpKnownHosts, value: sftpHosts)
            }
            stack.backup = effectiveBackup
            stack.maintenanceMode = wasMaintenance
            try await store.save(stack, reason: "post-restore")

            await releaseWriteFreeze(freeze)

            // 7. Bring stack back online. If encryptionKey changed, schedule reconcile slightly after returning
            // HTTP 200 so the caller receives a clean response before fynncloud-server restarts with the new key.
            if encryptionKeyChanged {
                let rec = self.reconciler
                Task {
                    try? await Task.sleep(nanoseconds: 500_000_000)
                    _ = try? await rec.reconcile()
                }
            } else {
                _ = try await reconciler.reconcile()
                try await reconciler.waitForCoreHealthy(timeoutSeconds: 60)
            }

            logger.info("Successfully restored FynnCloud from snapshot '\(targetSnap)'")
            let appNote = restoredAppVolumes > 0 ? " and \(restoredAppVolumes) app volume(s)" : ""
            let encNote = encryptionKeyChanged ? " Server is restarting to apply the restored encryption key." : ""
            return AIORestoreResponse(
                restoredSnapshotId: targetSnap,
                message: "Restored database, file storage\(appNote) from snapshot '\(targetSnap)'.\(encNote)"
            )
        } catch {
            try? await docker.removeVolume(name: restoreScratch)
            if let resticCtx { await cleanupResticContext(resticCtx) }
            await releaseWriteFreeze(freeze)
            stack.maintenanceMode = wasMaintenance
            _ = try? await store.save(stack, reason: "restore-failed")
            _ = try? await reconciler.reconcile()
            throw error
        }
    }

    // MARK: - Write Freeze & App Discovery Helpers

    private struct WriteFreezeState: Sendable {
        let lockPath: String
        let stoppedServer: Bool
        let stoppedAppContainers: [String]
    }

    private func acquireWriteFreeze(stopServer: Bool) async -> WriteFreezeState {
        let lockPath = (socketDirectory as NSString).appendingPathComponent(Self.backupLockFileName)
        let stamp = Data("\(ISO8601DateFormatter().string(from: Date()))\n".utf8)
        if FileManager.default.fileExists(atPath: socketDirectory) {
            try? SecureFileIO.writePrivateFile(data: stamp, to: lockPath, mode: 0o644)
        }

        // Stop running third-party app containers so they cannot mutate app_* DB schemas or app volumes mid-backup.
        let runningApps = await docker.listRunningContainers(namePrefix: "fynncloud-app-")
        var stoppedApps: [String] = []
        for appName in runningApps {
            do {
                try await docker.stopContainer(name: appName, timeoutSeconds: 15)
                stoppedApps.append(appName)
            } catch {
                logger.warning("Failed to stop app container '\(appName)' for backup freeze: \(error)")
            }
        }

        var stoppedServer = false
        if stopServer {
            do {
                try await docker.stopContainer(name: "fynncloud-server", timeoutSeconds: 15)
                stoppedServer = true
            } catch {
                logger.warning("Failed to stop fynncloud-server for scheduled backup freeze: \(error)")
            }
        } else {
            // Brief drain window for any short in-flight HTTP mutations while BackupFreezeMiddleware rejects new writes.
            try? await Task.sleep(nanoseconds: 1_500_000_000)
        }

        return WriteFreezeState(
            lockPath: lockPath,
            stoppedServer: stoppedServer,
            stoppedAppContainers: stoppedApps
        )
    }

    private func releaseWriteFreeze(_ state: WriteFreezeState) async {
        try? FileManager.default.removeItem(atPath: state.lockPath)
        if state.stoppedServer {
            try? await docker.startContainer(name: "fynncloud-server")
        }
        for appName in state.stoppedAppContainers {
            try? await docker.startContainer(name: appName)
        }
    }

    private func discoverAppDataVolumes() async -> [(appId: String, volumeName: String)] {
        let names = await docker.listVolumes(prefix: Self.appDataVolumePrefix)
        return names.compactMap { vol in
            let appId = String(vol.dropFirst(Self.appDataVolumePrefix.count))
            guard ContainerPolicyEngine.isValidAppId(appId) else { return nil }
            return (appId: appId, volumeName: vol)
        }
    }

    // MARK: - Restic Context & SSH Key Management

    private struct ResticContext: Sendable {
        let env: [String]
        let binds: [String]
        let globalArgs: [String]
        let network: String
        let createdSSHVolume: Bool
    }

    private func prepareResticContext(
        backup: BackupSpec,
        resticImage: String,
        includeStaging: Bool,
        includeStorage: Bool,
        storageVolume: String = ContainerPolicyEngine.serverStorageVolume,
        appDataVolumes: [(appId: String, volumeName: String)] = [],
        overridePassword: String? = nil,
        overrideS3AccessKeyId: String? = nil,
        overrideS3SecretAccessKey: String? = nil,
        overrideSftpPrivateKey: String? = nil,
        overrideSftpKnownHosts: String? = nil
    ) async throws -> ResticContext {
        let resticPassword: String
        if let overridePassword, !overridePassword.isEmpty {
            resticPassword = overridePassword
        } else {
            resticPassword = try await secrets.read(.resticPassword)
        }
        var repo = try StackInputValidator.validateBackupRepository(backup.repository, targetType: backup.targetType)
        var binds: [String] = []
        var globalArgs: [String] = []
        var createdSSHVolume = false

        if backup.targetType == .local {
            repo = "/backups/restic"
            binds.append("\(Self.localBackupVolume):/backups")
        }
        if includeStaging {
            binds.append("\(Self.stagingVolume):/staging:ro")
        }
        if includeStorage {
            binds.append("\(storageVolume):/storage:ro")
            for item in appDataVolumes {
                binds.append("\(item.volumeName):/app-data/\(item.appId):ro")
            }
        }

        var env = [
            "RESTIC_REPOSITORY=\(repo)",
            "RESTIC_PASSWORD=\(resticPassword)",
        ]

        switch backup.targetType {
        case .local:
            break
        case .s3:
            let storedKeyId = await secrets.readOptional(.backupS3AccessKeyId)
            if let keyId = overrideS3AccessKeyId ?? storedKeyId {
                env.append("AWS_ACCESS_KEY_ID=\(keyId)")
            }
            let storedSecretKey = await secrets.readOptional(.backupS3SecretAccessKey)
            if let secretKey = overrideS3SecretAccessKey ?? storedSecretKey {
                env.append("AWS_SECRET_ACCESS_KEY=\(secretKey)")
            }
        case .sftp:
            let storedPrivKey = await secrets.readOptional(.backupSftpPrivateKey)
            let storedKnownHosts = await secrets.readOptional(.backupSftpKnownHosts)
            guard let privKey = overrideSftpPrivateKey ?? storedPrivKey, !privKey.isEmpty,
                  let knownHosts = overrideSftpKnownHosts ?? storedKnownHosts, !knownHosts.isEmpty
            else {
                throw Abort(.unprocessableEntity, reason: "SFTP backups require both an SSH private key and a pinned known_hosts entry.")
            }

            try? await docker.removeVolume(name: Self.sshSecretsVolume)
            try await docker.populateVolume(
                volumeName: Self.sshSecretsVolume,
                files: [
                    .init(name: "id_key", data: Data((privKey + "\n").utf8), mode: 0o600, uid: 0, gid: 0),
                    .init(name: "known_hosts", data: Data((knownHosts + "\n").utf8), mode: 0o644, uid: 0, gid: 0),
                ],
                carrierImage: resticImage
            )
            createdSSHVolume = true
            binds.append("\(Self.sshSecretsVolume):/run/ssh:ro")
            globalArgs.append(contentsOf: [
                "-o",
                "sftp.args=-i /run/ssh/id_key -o UserKnownHostsFile=/run/ssh/known_hosts -o StrictHostKeyChecking=yes -o BatchMode=yes -o IdentitiesOnly=yes",
            ])
        }

        let network = backup.targetType == .local ? "none" : ContainerPolicyEngine.frontendNetwork
        return ResticContext(
            env: env,
            binds: binds,
            globalArgs: globalArgs,
            network: network,
            createdSSHVolume: createdSSHVolume
        )
    }

    private func cleanupResticContext(_ ctx: ResticContext) async {
        if ctx.createdSSHVolume {
            try? await docker.removeVolume(name: Self.sshSecretsVolume)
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

    public static func extractSnapshotId(fromResticJSONLines output: String) -> String? {
        for line in output.components(separatedBy: .newlines).reversed() {
            guard line.contains("\"summary\""),
                  let data = line.data(using: .utf8),
                  let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let snapId = json["snapshot_id"] as? String,
                  !snapId.isEmpty
            else {
                continue
            }
            return String(snapId.prefix(8))
        }
        return nil
    }
}
