import Foundation
import Vapor

public enum ReleaseChannel: String, Codable, Sendable, CaseIterable {
    case stable
    case beta
}

public enum IngressMode: String, Codable, Sendable, CaseIterable {
    case caddy
    case behindProxy = "behind_proxy"
}

public struct IngressSpec: Codable, Sendable, Equatable {
    public var mode: IngressMode
    public var bindAddress: String
    public var httpPort: Int
    public var httpsPort: Int
    public var trustedProxies: [String]

    public init(
        mode: IngressMode = .caddy,
        bindAddress: String = "0.0.0.0",
        httpPort: Int = 80,
        httpsPort: Int = 443,
        trustedProxies: [String] = []
    ) {
        self.mode = mode
        self.bindAddress = bindAddress
        self.httpPort = httpPort
        self.httpsPort = httpsPort
        self.trustedProxies = trustedProxies
    }

    public static func behindExistingProxy(
        bindAddress: String = "127.0.0.1",
        httpPort: Int = 11000,
        trustedProxies: [String] = ["127.0.0.1/32", "::1/128", "172.16.0.0/12"]
    ) -> IngressSpec {
        IngressSpec(
            mode: .behindProxy,
            bindAddress: bindAddress,
            httpPort: httpPort,
            httpsPort: 443,
            trustedProxies: trustedProxies
        )
    }
}

public struct EuroOfficeComponentSpec: Codable, Sendable, Equatable {
    public var enabled: Bool
    public var domain: String?

    public init(enabled: Bool = false, domain: String? = nil) {
        self.enabled = enabled
        self.domain = domain
    }
}

public struct LiveKitComponentSpec: Codable, Sendable, Equatable {
    public var enabled: Bool
    public var domain: String?
    public var udpPort: Int
    public var tcpPort: Int
    public var turnEnabled: Bool
    public var turnUdpPort: Int
    public var externalIP: String?

    public init(
        enabled: Bool = false,
        domain: String? = nil,
        udpPort: Int = 7882,
        tcpPort: Int = 7881,
        turnEnabled: Bool = true,
        turnUdpPort: Int = 3478,
        externalIP: String? = nil
    ) {
        self.enabled = enabled
        self.domain = domain
        self.udpPort = udpPort
        self.tcpPort = tcpPort
        self.turnEnabled = turnEnabled
        self.turnUdpPort = turnUdpPort
        self.externalIP = externalIP
    }
}

public struct ComponentsSpec: Codable, Sendable, Equatable {
    public var eurooffice: EuroOfficeComponentSpec
    public var livekit: LiveKitComponentSpec

    public init(
        eurooffice: EuroOfficeComponentSpec = .init(),
        livekit: LiveKitComponentSpec = .init()
    ) {
        self.eurooffice = eurooffice
        self.livekit = livekit
    }
}

public enum BackupTargetType: String, Codable, Sendable, CaseIterable {
    case local
    case s3
    case sftp
}

public struct BackupRetentionSpec: Codable, Sendable, Equatable {
    public var keepDaily: Int
    public var keepWeekly: Int
    public var keepMonthly: Int

    public init(keepDaily: Int = 7, keepWeekly: Int = 4, keepMonthly: Int = 6) {
        self.keepDaily = keepDaily
        self.keepWeekly = keepWeekly
        self.keepMonthly = keepMonthly
    }
}

public struct BackupSpec: Codable, Sendable, Equatable {
    public var enabled: Bool
    public var schedule: String
    public var targetType: BackupTargetType
    public var repository: String
    public var retention: BackupRetentionSpec

    public init(
        enabled: Bool = false,
        schedule: String = "0 3 * * *",
        targetType: BackupTargetType = .local,
        repository: String = "/backups/restic",
        retention: BackupRetentionSpec = .init()
    ) {
        self.enabled = enabled
        self.schedule = schedule
        self.targetType = targetType
        self.repository = repository
        self.retention = retention
    }
}

public struct StackVolumesSpec: Codable, Sendable, Equatable {
    public var postgres: String?
    public var redis: String?
    public var serverStorage: String?
    public var euroofficeData: String?
    public var euroofficeLog: String?
    public var euroofficeLib: String?

    public init(
        postgres: String? = nil,
        redis: String? = nil,
        serverStorage: String? = nil,
        euroofficeData: String? = nil,
        euroofficeLog: String? = nil,
        euroofficeLib: String? = nil
    ) {
        self.postgres = postgres
        self.redis = redis
        self.serverStorage = serverStorage
        self.euroofficeData = euroofficeData
        self.euroofficeLog = euroofficeLog
        self.euroofficeLib = euroofficeLib
    }

    public var isDefault: Bool {
        postgres == nil && redis == nil && serverStorage == nil
            && euroofficeData == nil && euroofficeLog == nil && euroofficeLib == nil
    }
}

public struct StackSpec: Codable, Sendable, Equatable {
    public var version: String
    public var channel: ReleaseChannel
    public var domain: String
    public var ingress: IngressSpec
    public var components: ComponentsSpec
    public var maintenanceMode: Bool
    public var maxBodySizeMB: Int
    public var appsAllowedRegistries: [String]
    public var backup: BackupSpec
    public var pinnedImages: [String: String]
    public var volumes: StackVolumesSpec?

    public init(
        version: String = "1.0.0",
        channel: ReleaseChannel = .stable,
        domain: String = "localhost",
        ingress: IngressSpec = .init(),
        components: ComponentsSpec = .init(),
        maintenanceMode: Bool = false,
        maxBodySizeMB: Int = 100,
        appsAllowedRegistries: [String] = [],
        backup: BackupSpec = .init(),
        pinnedImages: [String: String] = Self.defaultImages,
        volumes: StackVolumesSpec? = nil
    ) {
        self.version = version
        self.channel = channel
        self.domain = domain
        self.ingress = ingress
        self.components = components
        self.maintenanceMode = maintenanceMode
        self.maxBodySizeMB = maxBodySizeMB
        self.appsAllowedRegistries = appsAllowedRegistries
        self.backup = backup
        self.pinnedImages = pinnedImages
        self.volumes = volumes
    }

    public static let defaultImages: [String: String] = [
        "proxy": "caddy:2.11.9-alpine",
        "db": "pgvector/pgvector:0.8.0-pg16",
        "redis": "redis:7.4.1-alpine",
        "server": "ghcr.io/fynncloudproject/server:1.0.0",
        "web": "ghcr.io/fynncloudproject/web:1.0.0",
        "eurooffice": "ghcr.io/euro-office/documentserver:v9.3.8",
        "livekit": "livekit/livekit-server:v1.13.11",
        "restic": "restic/restic:0.17.3",
    ]

    public func validate() throws {
        guard !StackInputValidator.containsControlCharacters(version), !version.isEmpty, version.count <= 64 else {
            throw Abort(.unprocessableEntity, reason: "Invalid stack version string.")
        }
        guard StackInputValidator.isValidHostname(domain) else {
            throw Abort(.unprocessableEntity, reason: "Invalid domain '\(domain)'. Use a valid hostname or IP address.")
        }
        guard StackInputValidator.isValidBindAddress(ingress.bindAddress) else {
            throw Abort(.unprocessableEntity, reason: "Invalid ingress bind address '\(ingress.bindAddress)'.")
        }
        guard (1...65535).contains(ingress.httpPort), (1...65535).contains(ingress.httpsPort) else {
            throw Abort(.unprocessableEntity, reason: "Ingress ports must be between 1 and 65535.")
        }
        for proxy in ingress.trustedProxies {
            guard StackInputValidator.isValidCIDRorIP(proxy) else {
                throw Abort(.unprocessableEntity, reason: "Invalid trusted proxy CIDR/IP '\(proxy)'.")
            }
        }
        guard (1...10240).contains(maxBodySizeMB) else {
            throw Abort(.unprocessableEntity, reason: "maxBodySizeMB must be between 1 and 10240.")
        }
        if let officeDomain = euroOfficeCustomDomain {
            guard StackInputValidator.isValidHostname(officeDomain) else {
                throw Abort(.unprocessableEntity, reason: "Invalid EuroOffice custom domain.")
            }
        }
        if let lkDomain = liveKitCustomDomain {
            guard StackInputValidator.isValidHostname(lkDomain) else {
                throw Abort(.unprocessableEntity, reason: "Invalid LiveKit custom domain.")
            }
        }
        if let extIP = components.livekit.externalIP?.trimmingCharacters(in: .whitespacesAndNewlines), !extIP.isEmpty {
            guard StackInputValidator.isValidIPAddress(extIP) else {
                throw Abort(.unprocessableEntity, reason: "Invalid LiveKit external IP address.")
            }
        }
        guard (1...65535).contains(components.livekit.udpPort),
              (1...65535).contains(components.livekit.tcpPort),
              (1...65535).contains(components.livekit.turnUdpPort)
        else {
            throw Abort(.unprocessableEntity, reason: "LiveKit ports must be between 1 and 65535.")
        }
        for registry in appsAllowedRegistries {
            guard !StackInputValidator.containsControlCharacters(registry),
                  registry.rangeOfCharacter(from: .whitespacesAndNewlines) == nil
            else {
                throw Abort(.unprocessableEntity, reason: "Invalid registry entry in appsAllowedRegistries.")
            }
        }
        guard StackInputValidator.isValidCronSchedule(backup.schedule) else {
            throw Abort(.unprocessableEntity, reason: "Invalid backup cron schedule (expected 5 fields).")
        }
        _ = try StackInputValidator.validateBackupRepository(backup.repository, targetType: backup.targetType)
        guard (0...365).contains(backup.retention.keepDaily),
              (0...104).contains(backup.retention.keepWeekly),
              (0...120).contains(backup.retention.keepMonthly)
        else {
            throw Abort(.unprocessableEntity, reason: "Backup retention values are out of allowed bounds.")
        }
        for (comp, image) in pinnedImages {
            guard !StackInputValidator.containsControlCharacters(comp),
                  !StackInputValidator.containsControlCharacters(image),
                  ContainerPolicyEngine.isSafeImageReference(image)
            else {
                throw Abort(.unprocessableEntity, reason: "Invalid pinned image reference for '\(comp)'.")
            }
        }
        if let volumes {
            let overrides: [(String, String?)] = [
                ("postgres", volumes.postgres),
                ("redis", volumes.redis),
                ("server_storage", volumes.serverStorage),
                ("eurooffice_data", volumes.euroofficeData),
                ("eurooffice_log", volumes.euroofficeLog),
                ("eurooffice_lib", volumes.euroofficeLib),
            ]
            for (name, value) in overrides {
                if let value, !value.isEmpty {
                    guard StackInputValidator.isValidVolumeSource(value) else {
                        throw Abort(.unprocessableEntity, reason: "Invalid volume source '\(value)' for '\(name)'.")
                    }
                }
            }
        }
    }

    public var resolvedPostgresVolume: String {
        volumes?.postgres.flatMap { $0.isEmpty ? nil : $0 } ?? ContainerPolicyEngine.postgresVolume
    }

    public var resolvedRedisVolume: String {
        volumes?.redis.flatMap { $0.isEmpty ? nil : $0 } ?? ContainerPolicyEngine.redisVolume
    }

    public var resolvedServerStorageVolume: String {
        volumes?.serverStorage.flatMap { $0.isEmpty ? nil : $0 } ?? ContainerPolicyEngine.serverStorageVolume
    }

    public var resolvedEuroOfficeDataVolume: String {
        volumes?.euroofficeData.flatMap { $0.isEmpty ? nil : $0 } ?? ContainerPolicyEngine.euroofficeDataVolume
    }

    public var resolvedEuroOfficeLogVolume: String {
        volumes?.euroofficeLog.flatMap { $0.isEmpty ? nil : $0 } ?? ContainerPolicyEngine.euroofficeLogVolume
    }

    public var resolvedEuroOfficeLibVolume: String {
        volumes?.euroofficeLib.flatMap { $0.isEmpty ? nil : $0 } ?? ContainerPolicyEngine.euroofficeLibVolume
    }

    public var euroOfficeCustomDomain: String? {
        guard let custom = components.eurooffice.domain?.trimmingCharacters(in: .whitespacesAndNewlines),
              !custom.isEmpty
        else {
            return nil
        }
        return custom
    }

    public var resolvedEuroOfficeDomain: String {
        euroOfficeCustomDomain ?? "office.\(domain)"
    }

    public var resolvedEuroOfficeURL: String {
        if let custom = euroOfficeCustomDomain {
            return "\(publicScheme)://\(custom)"
        }
        return "\(publicFrontendURL)/eurooffice"
    }

    public var liveKitCustomDomain: String? {
        guard let custom = components.livekit.domain?.trimmingCharacters(in: .whitespacesAndNewlines),
              !custom.isEmpty
        else {
            return nil
        }
        return custom
    }

    public var publicWebSocketScheme: String {
        publicScheme == "https" ? "wss" : "ws"
    }

    public var resolvedLiveKitURL: String {
        if let custom = liveKitCustomDomain {
            if ingress.mode == .caddy && ingress.httpsPort != 443 {
                return "wss://\(custom):\(ingress.httpsPort)"
            }
            return "\(publicWebSocketScheme)://\(custom)"
        }
        let base = publicFrontendURL
        if base.hasPrefix("https://") {
            return "wss://" + base.dropFirst("https://".count) + "/livekit"
        } else if base.hasPrefix("http://") {
            return "ws://" + base.dropFirst("http://".count) + "/livekit"
        }
        return "\(publicWebSocketScheme)://\(domain)/livekit"
    }

    public var publicScheme: String {
        if ingress.mode == .behindProxy {
            return domain == "localhost" || domain.hasPrefix("127.") ? "http" : "https"
        }
        return "https"
    }

    public var publicFrontendURL: String {
        if ingress.mode == .caddy {
            if ingress.httpsPort != 443 {
                return "https://\(domain):\(ingress.httpsPort)"
            }
            return "https://\(domain)"
        }
        return "\(publicScheme)://\(domain)"
    }
}

public struct AIORuntimeState: Codable, Sendable, Equatable {
    public var lastReconciledAt: Date?
    public var lastReconcileError: String?
    public var lastBackupAt: Date?
    public var lastBackupSnapshotId: String?
    public var lastBackupError: String?
    public var lastRestoreDrillAt: Date?
    public var lastRestoreDrillPassed: Bool?
    public var lastRestoreDrillMessage: String?
    public var lastUpdateAt: Date?
    public var lastUpdateError: String?
    public var updateInProgress: Bool

    public init(
        lastReconciledAt: Date? = nil,
        lastReconcileError: String? = nil,
        lastBackupAt: Date? = nil,
        lastBackupSnapshotId: String? = nil,
        lastBackupError: String? = nil,
        lastRestoreDrillAt: Date? = nil,
        lastRestoreDrillPassed: Bool? = nil,
        lastRestoreDrillMessage: String? = nil,
        lastUpdateAt: Date? = nil,
        lastUpdateError: String? = nil,
        updateInProgress: Bool = false
    ) {
        self.lastReconciledAt = lastReconciledAt
        self.lastReconcileError = lastReconcileError
        self.lastBackupAt = lastBackupAt
        self.lastBackupSnapshotId = lastBackupSnapshotId
        self.lastBackupError = lastBackupError
        self.lastRestoreDrillAt = lastRestoreDrillAt
        self.lastRestoreDrillPassed = lastRestoreDrillPassed
        self.lastRestoreDrillMessage = lastRestoreDrillMessage
        self.lastUpdateAt = lastUpdateAt
        self.lastUpdateError = lastUpdateError
        self.updateInProgress = updateInProgress
    }
}
