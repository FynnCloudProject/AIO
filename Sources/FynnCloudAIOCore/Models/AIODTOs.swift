import Foundation
import Vapor

// MARK: - Status & Component DTOs

public struct AIOComponentStatus: Content, Sendable, Equatable {
    public let id: String
    public let name: String
    public let description: String
    public let core: Bool
    public let enabled: Bool
    public let containerName: String
    public let image: String
    public let state: String // "running", "stopped", "unhealthy", "missing", "disabled"
    public let estimatedMemoryMB: Int
    public let publicURL: String?

    public init(
        id: String,
        name: String,
        description: String,
        core: Bool,
        enabled: Bool,
        containerName: String,
        image: String,
        state: String,
        estimatedMemoryMB: Int,
        publicURL: String? = nil
    ) {
        self.id = id
        self.name = name
        self.description = description
        self.core = core
        self.enabled = enabled
        self.containerName = containerName
        self.image = image
        self.state = state
        self.estimatedMemoryMB = estimatedMemoryMB
        self.publicURL = publicURL
    }
}

public struct AIODiskUsage: Content, Sendable, Equatable {
    public let totalBytes: Int64
    public let availableBytes: Int64
    public let usedBytes: Int64

    public init(totalBytes: Int64, availableBytes: Int64, usedBytes: Int64) {
        self.totalBytes = totalBytes
        self.availableBytes = availableBytes
        self.usedBytes = usedBytes
    }
}

public struct AIOProxySnippets: Content, Sendable, Equatable {
    public let caddy: String
    public let nginx: String
    public let traefik: String

    public init(caddy: String, nginx: String, traefik: String) {
        self.caddy = caddy
        self.nginx = nginx
        self.traefik = traefik
    }
}

public struct AIOSupervisorStatus: Content, Sendable, Equatable {
    public let containerName: String
    public let image: String
    public let imageId: String?
    public let currentDigest: String?
    public let state: String // "running", "stopped", "missing"

    public init(
        containerName: String = "fynncloud-aio",
        image: String,
        imageId: String? = nil,
        currentDigest: String? = nil,
        state: String
    ) {
        self.containerName = containerName
        self.image = image
        self.imageId = imageId
        self.currentDigest = currentDigest
        self.state = state
    }
}

public struct AIOStatusResponse: Content, Sendable, Equatable {
    public let managed: Bool
    public let setupClaimed: Bool
    public let stack: StackSpec
    public let runtime: AIORuntimeState
    public let supervisor: AIOSupervisorStatus?
    public let components: [AIOComponentStatus]
    public let diskUsage: AIODiskUsage?
    public let proxySnippets: AIOProxySnippets

    public init(
        managed: Bool = true,
        setupClaimed: Bool,
        stack: StackSpec,
        runtime: AIORuntimeState,
        supervisor: AIOSupervisorStatus? = nil,
        components: [AIOComponentStatus],
        diskUsage: AIODiskUsage?,
        proxySnippets: AIOProxySnippets
    ) {
        self.managed = managed
        self.setupClaimed = setupClaimed
        self.stack = stack
        self.runtime = runtime
        self.supervisor = supervisor
        self.components = components
        self.diskUsage = diskUsage
        self.proxySnippets = proxySnippets
    }
}

public struct AIOComponentToggleRequest: Content, Sendable {
    public let enabled: Bool
    public let domain: String?

    public init(enabled: Bool, domain: String? = nil) {
        self.enabled = enabled
        self.domain = domain
    }
}

public struct AIOComponentToggleResponse: Content, Sendable {
    public let component: AIOComponentStatus
    public let docsServerURL: String?
    public let docsJwtSecret: String?
    public let wopiPublicURL: String?
    public let livekitPublicURL: String?
    public let livekitInternalURL: String?
    public let livekitApiKey: String?
    public let livekitApiSecret: String?

    public init(
        component: AIOComponentStatus,
        docsServerURL: String? = nil,
        docsJwtSecret: String? = nil,
        wopiPublicURL: String? = nil,
        livekitPublicURL: String? = nil,
        livekitInternalURL: String? = nil,
        livekitApiKey: String? = nil,
        livekitApiSecret: String? = nil
    ) {
        self.component = component
        self.docsServerURL = docsServerURL
        self.docsJwtSecret = docsJwtSecret
        self.wopiPublicURL = wopiPublicURL
        self.livekitPublicURL = livekitPublicURL
        self.livekitInternalURL = livekitInternalURL
        self.livekitApiKey = livekitApiKey
        self.livekitApiSecret = livekitApiSecret
    }
}

public struct AIOComponentSettingsSyncResponse: Content, Sendable {
    public let setupClaimed: Bool
    public let euroofficeEnabled: Bool
    public let docsServerURL: String?
    public let livekitEnabled: Bool
    public let livekitPublicURL: String?
    public let livekitInternalURL: String?
    public let livekitApiKey: String?
    public let livekitApiSecret: String?

    public init(
        setupClaimed: Bool,
        euroofficeEnabled: Bool,
        docsServerURL: String? = nil,
        livekitEnabled: Bool,
        livekitPublicURL: String? = nil,
        livekitInternalURL: String? = nil,
        livekitApiKey: String? = nil,
        livekitApiSecret: String? = nil
    ) {
        self.setupClaimed = setupClaimed
        self.euroofficeEnabled = euroofficeEnabled
        self.docsServerURL = docsServerURL
        self.livekitEnabled = livekitEnabled
        self.livekitPublicURL = livekitPublicURL
        self.livekitInternalURL = livekitInternalURL
        self.livekitApiKey = livekitApiKey
        self.livekitApiSecret = livekitApiSecret
    }
}

public struct AIOMaintenanceRequest: Content, Sendable {
    public let enabled: Bool

    public init(enabled: Bool) {
        self.enabled = enabled
    }
}

// MARK: - Diagnostics DTOs

public struct AIODiagnosticCheck: Content, Sendable, Equatable {
    public let id: String
    public let title: String
    public let status: String // "pass", "warn", "fail"
    public let summary: String
    public let remediation: String?

    public init(id: String, title: String, status: String, summary: String, remediation: String? = nil) {
        self.id = id
        self.title = title
        self.status = status
        self.summary = summary
        self.remediation = remediation
    }
}

public struct AIODiagnosticsResponse: Content, Sendable, Equatable {
    public let checkedAt: Date
    public let overallStatus: String
    public let checks: [AIODiagnosticCheck]

    public init(checkedAt: Date = Date(), overallStatus: String, checks: [AIODiagnosticCheck]) {
        self.checkedAt = checkedAt
        self.overallStatus = overallStatus
        self.checks = checks
    }
}

public struct AIOSupportBundleResponse: Content, Sendable {
    public let generatedAt: Date
    public let markdown: String

    public init(generatedAt: Date = Date(), markdown: String) {
        self.generatedAt = generatedAt
        self.markdown = markdown
    }
}

// MARK: - Setup & Recovery Kit DTOs

public struct AIORecoveryKit: Content, Sendable, Equatable {
    public let generatedAt: Date
    public let domain: String
    public let encryptionKey: String
    public let backupPassword: String
    public let databasePassword: String
    public let backupRepository: String

    public init(
        generatedAt: Date = Date(),
        domain: String,
        encryptionKey: String,
        backupPassword: String,
        databasePassword: String,
        backupRepository: String
    ) {
        self.generatedAt = generatedAt
        self.domain = domain
        self.encryptionKey = encryptionKey
        self.backupPassword = backupPassword
        self.databasePassword = databasePassword
        self.backupRepository = backupRepository
    }
}

public struct AIOSetupClaimRequest: Content, Sendable {
    public let token: String
    public let enableEuroOffice: Bool?
    public let enableLiveKit: Bool?

    public init(token: String, enableEuroOffice: Bool? = nil, enableLiveKit: Bool? = nil) {
        self.token = token
        self.enableEuroOffice = enableEuroOffice
        self.enableLiveKit = enableLiveKit
    }
}

public struct AIOSetupClaimResponse: Content, Sendable {
    public let claimed: Bool
    public let recoveryKit: AIORecoveryKit
    public let docsServerURL: String?
    public let docsJwtSecret: String?
    public let livekitPublicURL: String?
    public let livekitInternalURL: String?
    public let livekitApiKey: String?
    public let livekitApiSecret: String?

    public init(
        claimed: Bool,
        recoveryKit: AIORecoveryKit,
        docsServerURL: String? = nil,
        docsJwtSecret: String? = nil,
        livekitPublicURL: String? = nil,
        livekitInternalURL: String? = nil,
        livekitApiKey: String? = nil,
        livekitApiSecret: String? = nil
    ) {
        self.claimed = claimed
        self.recoveryKit = recoveryKit
        self.docsServerURL = docsServerURL
        self.docsJwtSecret = docsJwtSecret
        self.livekitPublicURL = livekitPublicURL
        self.livekitInternalURL = livekitInternalURL
        self.livekitApiKey = livekitApiKey
        self.livekitApiSecret = livekitApiSecret
    }
}

public struct AIOSetupStatusResponse: Content, Sendable {
    public let tokenRequired: Bool
    public let claimed: Bool

    public init(tokenRequired: Bool, claimed: Bool) {
        self.tokenRequired = tokenRequired
        self.claimed = claimed
    }
}

// MARK: - Signed Release & Update DTOs

public struct AIOReleaseManifest: Content, Sendable, Equatable {
    public let version: String
    public let channel: ReleaseChannel
    public let publishedAt: String
    /// Optional ISO-8601 expiration timestamp preventing indefinite replay of frozen/stale manifests.
    public let expiresAt: String?
    public let releaseNotes: String
    public let images: [String: String]

    public init(
        version: String,
        channel: ReleaseChannel,
        publishedAt: String,
        expiresAt: String? = nil,
        releaseNotes: String,
        images: [String: String]
    ) {
        self.version = version
        self.channel = channel
        self.publishedAt = publishedAt
        self.expiresAt = expiresAt
        self.releaseNotes = releaseNotes
        self.images = images
    }

    /// Canonical UTF-8 payload signed by release CI (sorted keys, no whitespace variance).
    public func canonicalSigningBytes() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(self)
    }
}

public struct AIOSignedReleaseEnvelope: Content, Sendable, Equatable {
    public let manifest: AIOReleaseManifest
    /// Base64-encoded P-256 ECDSA DER or raw signature over `manifest.canonicalSigningBytes()`.
    public let signatureBase64: String
    /// Optional key identifier for seamless multi-key rotation.
    public let keyId: String?

    public init(manifest: AIOReleaseManifest, signatureBase64: String, keyId: String? = nil) {
        self.manifest = manifest
        self.signatureBase64 = signatureBase64
        self.keyId = keyId
    }
}

public struct AIOUpdateCheckRequest: Content, Sendable {
    public let channel: ReleaseChannel?

    public init(channel: ReleaseChannel? = nil) {
        self.channel = channel
    }
}

public struct AIOUpdateCheckResponse: Content, Sendable {
    public let currentVersion: String
    public let channel: ReleaseChannel
    public let updateAvailable: Bool
    public let latestRelease: AIOReleaseManifest?
    public let signatureVerified: Bool
    public let supervisorImage: String?
    public let supervisorCurrentDigest: String?
    public let supervisorLatestDigest: String?
    public let supervisorUpdateAvailable: Bool

    public init(
        currentVersion: String,
        channel: ReleaseChannel,
        updateAvailable: Bool,
        latestRelease: AIOReleaseManifest?,
        signatureVerified: Bool,
        supervisorImage: String? = nil,
        supervisorCurrentDigest: String? = nil,
        supervisorLatestDigest: String? = nil,
        supervisorUpdateAvailable: Bool = false
    ) {
        self.currentVersion = currentVersion
        self.channel = channel
        self.updateAvailable = updateAvailable
        self.latestRelease = latestRelease
        self.signatureVerified = signatureVerified
        self.supervisorImage = supervisorImage
        self.supervisorCurrentDigest = supervisorCurrentDigest
        self.supervisorLatestDigest = supervisorLatestDigest
        self.supervisorUpdateAvailable = supervisorUpdateAvailable
    }
}

public struct AIOSupervisorUpdateRequest: Content, Sendable {
    public let channel: ReleaseChannel?

    public init(channel: ReleaseChannel? = nil) {
        self.channel = channel
    }
}

public struct AIOSupervisorUpdateResponse: Content, Sendable {
    public let restarting: Bool
    public let previousDigest: String?
    public let targetImage: String
    public let targetDigest: String?
    public let message: String

    public init(
        restarting: Bool,
        previousDigest: String? = nil,
        targetImage: String,
        targetDigest: String? = nil,
        message: String
    ) {
        self.restarting = restarting
        self.previousDigest = previousDigest
        self.targetImage = targetImage
        self.targetDigest = targetDigest
        self.message = message
    }
}

public struct AIOUpdateApplyRequest: Content, Sendable {
    public let channel: ReleaseChannel?
    /// Optional explicit signed release envelope (used in airgapped setups or tests); otherwise fetched from release feed.
    public let signedEnvelope: AIOSignedReleaseEnvelope?

    public init(channel: ReleaseChannel? = nil, signedEnvelope: AIOSignedReleaseEnvelope? = nil) {
        self.channel = channel
        self.signedEnvelope = signedEnvelope
    }
}

public struct AIOUpdateApplyResponse: Content, Sendable {
    public let previousVersion: String
    public let currentVersion: String
    public let rolledBack: Bool
    public let snapshotId: String?
    public let inProgress: Bool?
    public let message: String

    public init(
        previousVersion: String,
        currentVersion: String,
        rolledBack: Bool,
        snapshotId: String?,
        inProgress: Bool? = nil,
        message: String
    ) {
        self.previousVersion = previousVersion
        self.currentVersion = currentVersion
        self.rolledBack = rolledBack
        self.snapshotId = snapshotId
        self.inProgress = inProgress
        self.message = message
    }
}

// MARK: - Backup & Restore DTOs

public struct AIOBackupConfigUpdateRequest: Content, Sendable {
    public let enabled: Bool
    public let schedule: String
    public let targetType: BackupTargetType
    public let repository: String
    public let retention: BackupRetentionSpec
    public let s3AccessKeyId: String?
    public let s3SecretAccessKey: String?
    public let sftpPrivateKey: String?
    public let sftpKnownHosts: String?

    public init(
        enabled: Bool,
        schedule: String,
        targetType: BackupTargetType,
        repository: String,
        retention: BackupRetentionSpec,
        s3AccessKeyId: String? = nil,
        s3SecretAccessKey: String? = nil,
        sftpPrivateKey: String? = nil,
        sftpKnownHosts: String? = nil
    ) {
        self.enabled = enabled
        self.schedule = schedule
        self.targetType = targetType
        self.repository = repository
        self.retention = retention
        self.s3AccessKeyId = s3AccessKeyId
        self.s3SecretAccessKey = s3SecretAccessKey
        self.sftpPrivateKey = sftpPrivateKey
        self.sftpKnownHosts = sftpKnownHosts
    }
}

public struct AIOBackupSnapshot: Content, Sendable, Equatable {
    public let id: String
    public let shortId: String
    public let time: String
    public let hostname: String
    public let tags: [String]

    public init(id: String, shortId: String, time: String, hostname: String, tags: [String]) {
        self.id = id
        self.shortId = shortId
        self.time = time
        self.hostname = hostname
        self.tags = tags
    }
}

public struct AIOBackupListResponse: Content, Sendable {
    public let config: BackupSpec
    public let lastBackupAt: Date?
    public let lastRestoreDrillAt: Date?
    public let lastRestoreDrillPassed: Bool?
    public let lastRestoreDrillMessage: String?
    public let snapshots: [AIOBackupSnapshot]

    public init(
        config: BackupSpec,
        lastBackupAt: Date?,
        lastRestoreDrillAt: Date?,
        lastRestoreDrillPassed: Bool?,
        lastRestoreDrillMessage: String?,
        snapshots: [AIOBackupSnapshot]
    ) {
        self.config = config
        self.lastBackupAt = lastBackupAt
        self.lastRestoreDrillAt = lastRestoreDrillAt
        self.lastRestoreDrillPassed = lastRestoreDrillPassed
        self.lastRestoreDrillMessage = lastRestoreDrillMessage
        self.snapshots = snapshots
    }
}

public struct AIOBackupRunResponse: Content, Sendable {
    public let snapshotId: String
    public let completedAt: Date
    public let message: String

    public init(snapshotId: String, completedAt: Date = Date(), message: String) {
        self.snapshotId = snapshotId
        self.completedAt = completedAt
        self.message = message
    }
}

public struct AIORestoreDrillResponse: Content, Sendable {
    public let passed: Bool
    public let checkedAt: Date
    public let message: String

    public init(passed: Bool, checkedAt: Date = Date(), message: String) {
        self.passed = passed
        self.checkedAt = checkedAt
        self.message = message
    }
}

public struct AIORestoreRequest: Content, Sendable {
    public let snapshotId: String
    /// Optional override repository + backupPassword when restoring onto a brand-new host during initial setup.
    public let repository: String?
    public let targetType: BackupTargetType?
    public let backupPassword: String?
    /// Optional `SECURITY_ENCRYPTION_KEY` from the Recovery Kit when restoring onto a brand-new host
    /// so restored 2FA/TOTP secrets, app secrets, and encrypted DB settings remain decryptable.
    public let encryptionKey: String?
    public let s3AccessKeyId: String?
    public let s3SecretAccessKey: String?
    public let sftpPrivateKey: String?
    public let sftpKnownHosts: String?
    /// Required when called during first-run setup instead of an admin step-up token.
    public let setupToken: String?

    public init(
        snapshotId: String,
        repository: String? = nil,
        targetType: BackupTargetType? = nil,
        backupPassword: String? = nil,
        encryptionKey: String? = nil,
        s3AccessKeyId: String? = nil,
        s3SecretAccessKey: String? = nil,
        sftpPrivateKey: String? = nil,
        sftpKnownHosts: String? = nil,
        setupToken: String? = nil
    ) {
        self.snapshotId = snapshotId
        self.repository = repository
        self.targetType = targetType
        self.backupPassword = backupPassword
        self.encryptionKey = encryptionKey
        self.s3AccessKeyId = s3AccessKeyId
        self.s3SecretAccessKey = s3SecretAccessKey
        self.sftpPrivateKey = sftpPrivateKey
        self.sftpKnownHosts = sftpKnownHosts
        self.setupToken = setupToken
    }
}

public struct AIORestoreResponse: Content, Sendable {
    public let restoredSnapshotId: String
    public let completedAt: Date
    public let message: String

    public init(restoredSnapshotId: String, completedAt: Date = Date(), message: String) {
        self.restoredSnapshotId = restoredSnapshotId
        self.completedAt = completedAt
        self.message = message
    }
}

// MARK: - Third-Party App Intent DTOs

public struct AIOAppDeploySpec: Content, Sendable, Equatable {
    public struct ResourcesSpec: Content, Sendable, Equatable {
        public var memory: String?
        public var cpu: Double?

        public init(memory: String? = nil, cpu: Double? = nil) {
            self.memory = memory
            self.cpu = cpu
        }
    }

    public struct StorageSpec: Content, Sendable, Equatable {
        public var volumeRequired: Bool
        public var mountPath: String

        public init(volumeRequired: Bool = false, mountPath: String = "/data") {
            self.volumeRequired = volumeRequired
            self.mountPath = mountPath
        }
    }

    public var id: String
    public var version: String
    public var image: String
    public var port: Int
    public var env: [String: String]
    public var user: String?
    public var readOnlyRootfs: Bool
    public var resources: ResourcesSpec?
    public var storage: StorageSpec?
    public var hasWebhookSubscriptions: Bool

    public init(
        id: String,
        version: String,
        image: String,
        port: Int = 8080,
        env: [String: String] = [:],
        user: String? = nil,
        readOnlyRootfs: Bool = true,
        resources: ResourcesSpec? = nil,
        storage: StorageSpec? = nil,
        hasWebhookSubscriptions: Bool = false
    ) {
        self.id = id
        self.version = version
        self.image = image
        self.port = port
        self.env = env
        self.user = user
        self.readOnlyRootfs = readOnlyRootfs
        self.resources = resources
        self.storage = storage
        self.hasWebhookSubscriptions = hasWebhookSubscriptions
    }
}

public struct AIOAppDeployRequest: Content, Sendable {
    public let spec: AIOAppDeploySpec
    public let appSecret: String
    public let databaseConnectionURI: String?
    public let internalAPIURL: String
    public let bindLoopbackForHostDev: Bool

    public init(
        spec: AIOAppDeploySpec,
        appSecret: String,
        databaseConnectionURI: String?,
        internalAPIURL: String,
        bindLoopbackForHostDev: Bool = false
    ) {
        self.spec = spec
        self.appSecret = appSecret
        self.databaseConnectionURI = databaseConnectionURI
        self.internalAPIURL = internalAPIURL
        self.bindLoopbackForHostDev = bindLoopbackForHostDev
    }
}

public struct AIOAppDeployResponse: Content, Sendable {
    public let containerName: String
    public let internalEndpoint: String
    public let network: String

    public init(containerName: String, internalEndpoint: String, network: String) {
        self.containerName = containerName
        self.internalEndpoint = internalEndpoint
        self.network = network
    }
}

