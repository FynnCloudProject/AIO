import Crypto
import Foundation
import Vapor

public enum ContainerPolicyEngine {
    public static let frontendNetwork = "fynncloud-frontend"
    public static let backendNetwork = "fynncloud-backend"
    public static let appsNetwork = "fynncloud-apps-network"

    public static let aioSocketVolume = "fynncloud_aio_sock"
    public static let serverSecretsVolume = "fynncloud_server_secrets"
    public static let dbSecretsVolume = "fynncloud_db_secrets"
    public static let redisEtcVolume = "fynncloud_redis_etc"
    public static let caddyEtcVolume = "fynncloud_caddy_etc"
    public static let caddyConfigVolume = "fynncloud_caddy_config"
    public static let caddyDataVolume = "fynncloud_caddy_data"
    public static let postgresVolume = "postgres_data"
    public static let redisVolume = "redis_data"
    public static let serverStorageVolume = "server_storage"
    public static let euroofficeDataVolume = "onlyoffice_data"
    public static let euroofficeLogVolume = "onlyoffice_log"
    public static let euroofficeLibVolume = "onlyoffice_lib"
    public static let livekitEtcVolume = "fynncloud_livekit_etc"

    private static let appIdPattern = "^[a-z0-9]+(-[a-z0-9]+)*$"
    private static let envKeyPattern = "^[A-Za-z_][A-Za-z0-9_]{0,127}$"
    private static let imagePattern = "^[a-z0-9][A-Za-z0-9._\\-/:@]{0,254}$"
    private static let sha256DigestSuffixPattern = "@sha256:[0-9a-f]{64}$"
    private static let sha512DigestSuffixPattern = "@sha512:[0-9a-f]{128}$"
    private static let userPattern = "^[0-9]{1,10}(:[0-9]{1,10})?$"
    private static let mountPathPattern = "^/[A-Za-z0-9._/\\-]{1,200}$"

    public static let defaultAppUser = "65532:65532"
    public static let maxAppMemoryBytes: Int64 = 4 * 1024 * 1024 * 1024
    public static let maxAppNanoCPUs: Int64 = 4_000_000_000

    public static let reservedAppEnvKeys: Set<String> = [
        "PORT",
        "PATH",
        "IFS",
        "FYNNCLOUD_API_URL",
        "FYNNCLOUD_APP_ID",
        "FYNNCLOUD_APP_SECRET",
        "WEBHOOK_SECRET",
        "DATABASE_URL",
        "STORAGE_PATH",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "LD_DEBUG",
        "DYLD_INSERT_LIBRARIES",
        "NODE_OPTIONS",
        "NODE_EXTRA_CA_CERTS",
        "PYTHONSTARTUP",
        "PYTHONPATH",
        "RUBYOPT",
        "PERL5OPT",
        "BASH_ENV",
        "ENV",
        "GCONV_PATH",
        "HOSTALIASES",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "CURL_CA_BUNDLE",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
    ]

    static var appLogConfig: [String: Any] {
        [
            "Type": "json-file",
            "Config": [
                "max-size": "10m",
                "max-file": "3",
            ],
        ]
    }

    static var coreLogConfig: [String: Any] {
        [
            "Type": "json-file",
            "Config": [
                "max-size": "20m",
                "max-file": "5",
            ],
        ]
    }

    public static func isValidAppId(_ id: String) -> Bool {
        guard (2...32).contains(id.count) else { return false }
        return id.range(of: appIdPattern, options: .regularExpression) != nil
    }

    public static func isSafeImageReference(_ image: String) -> Bool {
        image.range(of: imagePattern, options: .regularExpression) != nil && !image.contains("..")
    }

    public static func hasValidSHA256Digest(_ image: String) -> Bool {
        image.range(of: sha256DigestSuffixPattern, options: .regularExpression) != nil
    }

    public static func isPinnedImageReference(_ image: String) -> Bool {
        if hasValidSHA256Digest(image) { return true }
        if image.range(of: sha512DigestSuffixPattern, options: .regularExpression) != nil { return true }
        if image.contains("@") { return false }
        let lastComponent = image.split(separator: "/").last.map(String.init) ?? image
        guard let colon = lastComponent.lastIndex(of: ":") else { return false }
        let tag = lastComponent[lastComponent.index(after: colon)...]
        return !tag.isEmpty && tag.lowercased() != "latest"
    }

    public static func registry(of image: String) -> String {
        let parts = image.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count > 1 else { return "docker.io" }
        let first = String(parts[0])
        return (first.contains(".") || first.contains(":") || first == "localhost")
            ? first.lowercased() : "docker.io"
    }

    public static func isValidEnvKey(_ key: String) -> Bool {
        key.range(of: envKeyPattern, options: .regularExpression) != nil
    }

    public static func appContainerName(for appId: String) -> String {
        "fynncloud-app-\(appId)"
    }

    public static func appVolumeName(for appId: String) -> String {
        "fynncloud-app-data-\(appId)"
    }

    public static func appNetworkName(for appId: String) -> String {
        appsNetwork
    }

    public static func legacyPerAppNetworkNames(for appId: String) -> [String] {
        [
            "fynncloud-app-net-\(appId)",
            "\(appsNetwork)-\(appId)",
        ]
    }

    public static func isLegacyPerAppNetwork(_ networkName: String) -> Bool {
        networkName.hasPrefix("fynncloud-app-net-") || networkName.hasPrefix("\(appsNetwork)-")
    }

    public static func sanitizedMountPath(_ raw: String?) -> String {
        guard let raw = raw?.trimmingCharacters(in: .whitespacesAndNewlines),
              raw.hasPrefix("/"),
              !raw.contains(".."),
              !raw.contains(":"),
              !raw.contains("\0"),
              !StackInputValidator.containsControlCharacters(raw),
              raw.range(of: mountPathPattern, options: .regularExpression) != nil
        else {
            return "/data"
        }

        var collapsed = raw
        while collapsed.contains("//") {
            collapsed = collapsed.replacingOccurrences(of: "//", with: "/")
        }
        let normalized = collapsed.count > 1 && collapsed.hasSuffix("/")
            ? String(collapsed.dropLast())
            : collapsed

        if normalized == "/" {
            return "/data"
        }

        let forbiddenPrefixes = [
            "/bin", "/sbin", "/usr", "/etc", "/lib", "/lib64",
            "/proc", "/sys", "/dev", "/run", "/var/run", "/boot", "/root",
        ]
        for prefix in forbiddenPrefixes {
            if normalized == prefix || normalized.hasPrefix(prefix + "/") {
                return "/data"
            }
        }
        return normalized
    }

    public static func parseMemoryBytes(_ memory: String?) -> Int64? {
        guard let raw = memory?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
              !raw.isEmpty
        else {
            return nil
        }
        let maxDouble = Double(maxAppMemoryBytes)
        let multipliers: [(String, Double)] = [
            ("gib", 1024 * 1024 * 1024),
            ("gb", 1024 * 1024 * 1024),
            ("g", 1024 * 1024 * 1024),
            ("mib", 1024 * 1024),
            ("mb", 1024 * 1024),
            ("m", 1024 * 1024),
            ("kib", 1024),
            ("kb", 1024),
            ("k", 1024),
        ]
        for (suffix, mult) in multipliers where raw.hasSuffix(suffix) {
            let numPart = String(raw.dropLast(suffix.count)).trimmingCharacters(in: .whitespaces)
            if let val = Double(numPart), val.isFinite, val > 0 {
                let product = val * mult
                guard product.isFinite else { return maxAppMemoryBytes }
                return Int64(min(product.rounded(), maxDouble))
            }
            return nil
        }
        if let bytes = Int64(raw), bytes > 0 {
            return min(bytes, maxAppMemoryBytes)
        }
        return nil
    }

    public static func isValidInternalAPIURL(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              !StackInputValidator.containsControlCharacters(trimmed),
              let components = URLComponents(string: trimmed),
              let scheme = components.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = components.host?.lowercased()
        else {
            return false
        }
        return host == "fynncloud-server" || host == "host.docker.internal"
    }

    public static func isValidAppDatabaseURI(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              !StackInputValidator.containsControlCharacters(trimmed),
              let components = URLComponents(string: trimmed),
              let scheme = components.scheme?.lowercased(),
              scheme == "postgres" || scheme == "postgresql",
              let host = components.host?.lowercased()
        else {
            return false
        }
        return host == "fynncloud-db" || host == "host.docker.internal"
    }

    public struct ValidatedAppContainerSpec: Sendable {
        public let containerName: String
        public let volumeName: String?
        public let image: String
        public let port: Int
        public let networkName: String
        public let requiresDatabase: Bool
        public let createPayloadData: Data

        public func decodedPayload() throws -> [String: Any] {
            (try JSONSerialization.jsonObject(with: createPayloadData) as? [String: Any]) ?? [:]
        }
    }

    public static func buildAppContainerSpec(
        request: AIOAppDeployRequest,
        allowedRegistries: [String],
        allowHostLoopbackDev: Bool = false,
        allowWritableRootfs: Bool = false
    ) throws -> ValidatedAppContainerSpec {
        let spec = request.spec
        guard isValidAppId(spec.id) else {
            throw Abort(.badRequest, reason: "Invalid app identifier '\(spec.id)'.")
        }

        let image = spec.image.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !image.isEmpty, isSafeImageReference(image) else {
            throw Abort(.unprocessableEntity, reason: "Invalid container image reference.")
        }
        guard isPinnedImageReference(image) else {
            throw Abort(.unprocessableEntity, reason: "Container image must use an explicit version tag or @sha256 digest (not ':latest').")
        }

        let normalizedAllowlist = allowedRegistries
            .map { $0.trimmingCharacters(in: .whitespaces).lowercased() }
            .filter { !$0.isEmpty }
        if !normalizedAllowlist.isEmpty {
            let imgRegistry = registry(of: image)
            guard normalizedAllowlist.contains(imgRegistry) else {
                throw Abort(.unprocessableEntity, reason: "Container registry '\(imgRegistry)' is not allowed on this server.")
            }
        }

        guard (1...65535).contains(spec.port) else {
            throw Abort(.unprocessableEntity, reason: "Container port must be between 1 and 65535.")
        }
        guard isValidInternalAPIURL(request.internalAPIURL) else {
            throw Abort(.unprocessableEntity, reason: "Invalid internalAPIURL for third-party app container.")
        }

        let resolvedUser: String
        if let rawUser = spec.user?.trimmingCharacters(in: .whitespacesAndNewlines), !rawUser.isEmpty {
            guard rawUser.range(of: userPattern, options: .regularExpression) != nil else {
                throw Abort(.unprocessableEntity, reason: "deploy.user must be a numeric uid[:gid].")
            }
            let parts = rawUser.split(separator: ":")
            guard let uid = UInt64(parts[0]), uid > 0 else {
                throw Abort(.unprocessableEntity, reason: "deploy.user must be a non-root UID (UID 0 is forbidden).")
            }
            if parts.count == 2 {
                guard let gid = UInt64(parts[1]), gid > 0 else {
                    throw Abort(.unprocessableEntity, reason: "deploy.user must use a non-root GID (GID 0 is forbidden).")
                }
            }
            resolvedUser = rawUser
        } else {
            resolvedUser = defaultAppUser
        }

        guard !StackInputValidator.containsControlCharacters(request.appSecret), !request.appSecret.isEmpty else {
            throw Abort(.unprocessableEntity, reason: "Invalid appSecret.")
        }

        var envList: [String] = [
            "PORT=\(spec.port)",
            "FYNNCLOUD_API_URL=\(request.internalAPIURL.trimmingCharacters(in: .whitespacesAndNewlines))",
            "FYNNCLOUD_APP_ID=\(spec.id)",
            "FYNNCLOUD_APP_SECRET=\(request.appSecret)",
        ]
        var requiresDatabase = false
        if let dbURI = request.databaseConnectionURI?.trimmingCharacters(in: .whitespacesAndNewlines), !dbURI.isEmpty {
            guard isValidAppDatabaseURI(dbURI) else {
                throw Abort(.unprocessableEntity, reason: "Invalid databaseConnectionURI for third-party app container.")
            }
            envList.append("DATABASE_URL=\(dbURI)")
            requiresDatabase = true
        }

        let needsVolume = spec.storage?.volumeRequired ?? false
        let mountPath = sanitizedMountPath(spec.storage?.mountPath)
        if needsVolume {
            envList.append("STORAGE_PATH=\(mountPath)")
        }

        for key in spec.env.keys.sorted() {
            let trimmedKey = key.trimmingCharacters(in: .whitespacesAndNewlines)
            guard isValidEnvKey(trimmedKey) else {
                throw Abort(.unprocessableEntity, reason: "Invalid environment variable name '\(key)'.")
            }
            let upper = trimmedKey.uppercased()
            if reservedAppEnvKeys.contains(upper) || upper.hasPrefix("FYNNCLOUD_") {
                continue
            }
            if let val = spec.env[key], !val.contains("\0") {
                envList.append("\(trimmedKey)=\(val)")
            }
        }

        let requestedMemory = parseMemoryBytes(spec.resources?.memory) ?? (256 * 1024 * 1024)
        let boundedMemory = min(max(64 * 1024 * 1024, requestedMemory), maxAppMemoryBytes)

        let rawCPU = spec.resources?.cpu ?? 0.5
        let safeCPUCores = (rawCPU.isFinite && rawCPU > 0)
            ? min(max(0.1, rawCPU), Double(maxAppNanoCPUs) / 1_000_000_000.0)
            : 0.5
        let boundedCPU = min(max(100_000_000, Int64((safeCPUCores * 1_000_000_000.0).rounded())), maxAppNanoCPUs)

        let cName = appContainerName(for: spec.id)
        let vName = appVolumeName(for: spec.id)
        let netName = appsNetwork
        let portKey = "\(spec.port)/tcp"

        var hostConfig: [String: Any] = [
            "NetworkMode": netName,
            "RestartPolicy": ["Name": "unless-stopped"],
            "CapDrop": ["ALL"],
            "CapAdd": [String](),
            "SecurityOpt": ["no-new-privileges:true"],
            "Privileged": false,
            "IpcMode": "private",
            "PidsLimit": 512,
            "Memory": boundedMemory,
            "MemorySwap": boundedMemory,
            "NanoCPUs": boundedCPU,
            "Ulimits": [
                ["Name": "nofile", "Soft": 1024, "Hard": 2048],
            ],
            "LogConfig": appLogConfig,
        ]

        let enforceReadOnlyRootfs = allowWritableRootfs ? spec.readOnlyRootfs : true
        if enforceReadOnlyRootfs {
            hostConfig["ReadonlyRootfs"] = true
            hostConfig["Tmpfs"] = [
                "/tmp": "rw,nosuid,nodev,noexec,size=64m",
                "/run": "rw,nosuid,nodev,noexec,size=16m",
            ]
        }

        if needsVolume {
            // Named Docker volume only (never a host bind path).
            precondition(!vName.contains("/"))
            hostConfig["Binds"] = ["\(vName):\(mountPath)"]
        }

        if allowHostLoopbackDev && request.bindLoopbackForHostDev {
            hostConfig["PortBindings"] = [
                portKey: [
                    ["HostIp": "127.0.0.1", "HostPort": ""]
                ]
            ]
        }

        let payload: [String: Any] = [
            "Image": image,
            "User": resolvedUser,
            "Env": envList,
            "ExposedPorts": [portKey: [String: String]()],
            "Labels": [
                "ch.fynncloud.managed": "true",
                "ch.fynncloud.aio.managed": "true",
                "ch.fynncloud.app.id": spec.id,
                "ch.fynncloud.app.version": spec.version,
            ],
            "HostConfig": hostConfig,
        ]

        let payloadData = try JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])

        return ValidatedAppContainerSpec(
            containerName: cName,
            volumeName: needsVolume ? vName : nil,
            image: image,
            port: spec.port,
            networkName: netName,
            requiresDatabase: requiresDatabase,
            createPayloadData: payloadData
        )
    }

    static func isLocalDomain(_ domain: String) -> Bool {
        let lowerDomain = domain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return lowerDomain == "localhost"
            || lowerDomain == "127.0.0.1"
            || lowerDomain == "::1"
            || lowerDomain.hasSuffix(".local")
            || lowerDomain.hasSuffix(".localhost")
    }

    public static func generateRedisConfig(password: String) -> (conf: String, sha256: String) {
        let safePassword = password
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
            .replacingOccurrences(of: "\n", with: "")
            .replacingOccurrences(of: "\r", with: "")
        let lines = [
            "# Generated by fynncloud-aio",
            "bind 0.0.0.0",
            "protected-mode yes",
            "save 60 1",
            "loglevel warning",
            "requirepass \"\(safePassword)\"",
            "",
        ]
        let conf = lines.joined(separator: "\n")
        let hash = SHA256.hash(data: Data(conf.utf8)).map { String(format: "%02x", $0) }.joined()
        return (conf, hash)
    }

    public static func generateLiveKitConfig(
        stack: StackSpec,
        apiKey: String,
        apiSecret: String
    ) -> (yaml: String, sha256: String) {
        let lk = stack.components.livekit
        let isLocal = isLocalDomain(stack.domain)
        let customNodeIP = lk.externalIP?.trimmingCharacters(in: .whitespacesAndNewlines)
        let validCustomNodeIP: String? = {
            guard let ip = customNodeIP, !ip.isEmpty, StackInputValidator.isValidIPAddress(ip) else {
                return nil
            }
            return ip
        }()

        let safeApiKey = apiKey.filter { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_" || $0 == "-") }
        let safeApiSecret = apiSecret
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
            .replacingOccurrences(of: "\n", with: "")
            .replacingOccurrences(of: "\r", with: "")

        var lines: [String] = [
            "# Generated by fynncloud-aio",
            "port: 7880",
            "log_level: info",
            "rtc:",
            "  udp_port: \(lk.udpPort)",
            "  tcp_port: \(lk.tcpPort)",
        ]
        if let customNodeIP = validCustomNodeIP {
            lines.append("  use_external_ip: false")
            lines.append("  node_ip: \"\(customNodeIP)\"")
        } else if isLocal {
            // Docker Desktop proxies UDP through a userland NAT gateway; force ICE/TCP on localhost.
            lines.append("  force_tcp: true")
            lines.append("  use_external_ip: false")
            lines.append("  node_ip: \"127.0.0.1\"")
        } else {
            lines.append("  use_external_ip: true")
        }

        let effectiveTurnEnabled = lk.turnEnabled && !isLocal
        lines.append("turn:")
        lines.append("  enabled: \(effectiveTurnEnabled ? "true" : "false")")
        if effectiveTurnEnabled {
            let turnHost = (stack.liveKitCustomDomain ?? stack.domain).trimmingCharacters(in: .whitespacesAndNewlines)
            if !turnHost.isEmpty, !turnHost.contains(":"), StackInputValidator.isValidHostname(turnHost) {
                lines.append("  domain: \"\(turnHost)\"")
            }
            lines.append("  udp_port: \(lk.turnUdpPort)")
        }

        lines.append("keys:")
        lines.append("  \(safeApiKey): \"\(safeApiSecret)\"")
        lines.append("")

        let yaml = lines.joined(separator: "\n")
        let hash = SHA256.hash(data: Data(yaml.utf8)).map { String(format: "%02x", $0) }.joined()
        return (yaml, hash)
    }
}
