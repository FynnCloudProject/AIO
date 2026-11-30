#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
import Foundation
import Vapor

private let nonDaemonSubcommands: Set<String> = [
    "setup",
    "migrate",
    "upgrade",
    "recovery-kit",
    "--help",
    "-h",
    "routes",
]

private func applySocketPermissions(at socketPath: String) {
    // Use 0660 root:<gid> when AIO_SOCKET_GID matches the server's group; fall back to 0666
    // inside the dedicated fynncloud_aio_sock volume (all /v1/* calls still require HMAC).
    if let gidRaw = Environment.get("AIO_SOCKET_GID")?.trimmingCharacters(in: .whitespacesAndNewlines),
       let gid = gid_t(gidRaw)
    {
        _ = chown(socketPath, getuid(), gid)
        _ = chmod(socketPath, 0o660)
    } else {
        _ = chmod(socketPath, 0o666)
    }
}

public enum AIOSetupAbortedKey: StorageKey {
    public typealias Value = Bool
}

public struct AIOConfiguration: Sendable {
    public let dataDirectory: String
    public let socketPath: String?
    public let dockerSocketPathOrURL: String

    public init(
        dataDirectory: String = Environment.get("AIO_DATA_DIR") ?? "/data",
        socketPath: String? = Environment.get("AIO_LISTEN_SOCKET") ?? Environment.get("AIO_SOCKET_PATH") ?? "/run/fynncloud-aio/aio.sock",
        dockerSocketPathOrURL: String = Environment.get("AIO_DOCKER_SOCKET") ?? Environment.get("DOCKER_HOST") ?? "/var/run/docker.sock"
    ) {
        self.dataDirectory = dataDirectory
        self.socketPath = socketPath
        self.dockerSocketPathOrURL = dockerSocketPathOrURL
    }
}

struct AIODaemonLifecycleHandler: LifecycleHandler {
    let socketPath: String?
    let store: StackStore
    let docker: DockerEngineClient
    let reconciler: StackReconciler
    let backupManager: BackupManager

    func didBoot(_ app: Application) throws {
        guard !CommandLine.arguments.dropFirst().contains(where: { nonDaemonSubcommands.contains($0) }) else {
            return
        }

        if let socketPath, FileManager.default.fileExists(atPath: socketPath) {
            applySocketPermissions(at: socketPath)
        }

        guard app.environment != .testing else { return }

        Task {
            // Vapor binds the Unix socket after didBoot returns.
            if let socketPath, !socketPath.isEmpty {
                for _ in 0..<500 {
                    if FileManager.default.fileExists(atPath: socketPath) {
                        applySocketPermissions(at: socketPath)
                        break
                    }
                    try? await Task.sleep(nanoseconds: 10_000_000)
                }
            }
            if await docker.ping(), await store.exists {
                _ = try? await reconciler.reconcile()
            }

            var tick = 0
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 15 * 1_000_000_000)
                tick += 1
                guard await docker.ping(), let stack = try? await store.loadOrDefault() else { continue }
                let runtime = await store.loadRuntimeState()

                if !stack.maintenanceMode && !runtime.updateInProgress {
                    if let statuses = try? await reconciler.inspectComponentStatuses(stack: stack),
                       statuses.contains(where: { $0.enabled && ($0.state == "missing" || $0.state == "stopped") }) {
                        app.logger.warning("Detected stopped/missing enabled container(s); triggering reconcile")
                        _ = try? await reconciler.reconcile()
                    }
                }

                if tick % 4 == 0, stack.backup.enabled {
                    let shouldBackup = runtime.lastBackupAt.map { Date().timeIntervalSince($0) >= 24 * 3600 } ?? true
                    if shouldBackup && Self.matchesCurrentHourMinute(cron: stack.backup.schedule) {
                        _ = try? await backupManager.runBackup(tag: "scheduled")
                        let latestRuntime = await store.loadRuntimeState()
                        let shouldDrill = latestRuntime.lastRestoreDrillAt.map { Date().timeIntervalSince($0) >= 7 * 24 * 3600 } ?? true
                        if shouldDrill {
                            _ = try? await backupManager.runRestoreDrill()
                        }
                    }
                }
            }
        }
    }

    static func matchesCurrentHourMinute(cron: String, now: Date = Date()) -> Bool {
        let fields = cron.split(separator: " ").map(String.init)
        guard fields.count >= 2 else { return false }
        let cal = Calendar(identifier: .gregorian)
        let comps = cal.dateComponents([.minute, .hour], from: now)
        let minMatch = fields[0] == "*" || Int(fields[0]) == comps.minute
        let hourMatch = fields[1] == "*" || Int(fields[1]) == comps.hour
        return minMatch && hourMatch
    }
}

public func configureAIOApplication(
    _ app: Application,
    config: AIOConfiguration = AIOConfiguration()
) async throws {
    let encoder = JSONEncoder()
    encoder.dateEncodingStrategy = .iso8601
    ContentConfiguration.global.use(encoder: encoder, for: .json)

    let decoder = JSONDecoder()
    decoder.dateDecodingStrategy = .iso8601
    ContentConfiguration.global.use(decoder: decoder, for: .json)

    let store = StackStore(dataDirectory: config.dataDirectory)
    let secrets = SecretsManager(dataDirectory: config.dataDirectory)
    let isDaemonSocketCommand = !CommandLine.arguments.dropFirst().contains {
        nonDaemonSubcommands.contains($0)
    }
    try await secrets.ensureInitialized()

    let consumedNoncePath = (config.dataDirectory as NSString)
        .appendingPathComponent("secrets/consumed_stepup_nonces.json")
    let stepUpGuard = StepUpNonceGuard(persistencePath: consumedNoncePath)
    let replayGuard = RequestReplayGuard()
    let auditLogger = AIOAuditLogger(dataDirectory: config.dataDirectory)
    let docker = DockerEngineClient(socketPathOrURL: config.dockerSocketPathOrURL, client: app.http.client.shared)
    let reconciler = StackReconciler(store: store, secrets: secrets, docker: docker, logger: app.logger)
    let backupManager = BackupManager(store: store, secrets: secrets, docker: docker, reconciler: reconciler, logger: app.logger)
    let updateManager = UpdateManager(store: store, docker: docker, reconciler: reconciler, backupManager: backupManager, httpClient: app.http.client.shared, logger: app.logger)
    let diagnostics = DiagnosticsService(store: store, secrets: secrets, docker: docker, reconciler: reconciler)

    if app.environment != .testing, isDaemonSocketCommand, let sock = config.socketPath, !sock.isEmpty {
        let dir = (sock as NSString).deletingLastPathComponent
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        if FileManager.default.fileExists(atPath: sock) {
            try? FileManager.default.removeItem(atPath: sock)
        }
        app.http.server.configuration.address = .unixDomainSocket(path: sock)
    }

    app.asyncCommands.use(
        AIOSetupCommand(store: store, secrets: secrets, docker: docker, reconciler: reconciler, diagnostics: diagnostics),
        as: "setup"
    )
    app.asyncCommands.use(
        AIOMigrateCommand(store: store, secrets: secrets, docker: docker, reconciler: reconciler),
        as: "migrate"
    )
    app.asyncCommands.use(
        AIOUpgradeCommand(store: store, secrets: secrets, docker: docker, reconciler: reconciler),
        as: "upgrade"
    )
    app.asyncCommands.use(AIORecoveryKitCommand(store: store, secrets: secrets), as: "recovery-kit")

    let controller = IntentController(
        store: store,
        secrets: secrets,
        stepUpGuard: stepUpGuard,
        replayGuard: replayGuard,
        auditLogger: auditLogger,
        docker: docker,
        reconciler: reconciler,
        backupManager: backupManager,
        updateManager: updateManager,
        diagnostics: diagnostics
    )
    try app.register(collection: controller)

    app.lifecycle.use(
        AIODaemonLifecycleHandler(
            socketPath: config.socketPath,
            store: store,
            docker: docker,
            reconciler: reconciler,
            backupManager: backupManager
        )
    )
}
