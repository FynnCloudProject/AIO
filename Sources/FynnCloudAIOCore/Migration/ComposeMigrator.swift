import Foundation
import Vapor

/// Discovers and migrates an existing `FynnCloud-Infrastructure` Docker Compose stack to FynnCloud AIO.
public enum ComposeMigrator {
    public enum MigrationError: Error, CustomStringConvertible, Equatable {
        case dockerUnreachable
        case alreadyManagedByAIO
        case missingSourceInstallation
        case missingSecret(String)
        case missingDatabaseVolume
        case unsupportedDatabaseConfiguration(String)
        case destinationVolumeNotEmpty(String)
        case invalidOption(String)

        public var description: String {
            switch self {
            case .dockerUnreachable:
                return "Cannot connect to Docker Engine over /var/run/docker.sock."
            case .alreadyManagedByAIO:
                return "This host already appears to be managed by FynnCloud AIO. Pass --force to override."
            case .missingSourceInstallation:
                return "No existing FynnCloud Compose containers or --env-file found. Run while the Compose containers exist, or pass --env-file and --compose-project."
            case .missingSecret(let name):
                return "Could not find required secret '\(name)' in existing containers or --env-file."
            case .missingDatabaseVolume:
                return "Could not find the existing PostgreSQL volume. Keep the Compose containers present (stopped or running), or pass --compose-project <name>."
            case .unsupportedDatabaseConfiguration(let detail):
                return "Unsupported database configuration: \(detail)"
            case .destinationVolumeNotEmpty(let name):
                return "Target AIO volume '\(name)' already contains data. Pass --reuse-volumes to mount the existing Compose volumes directly, or --force to overwrite."
            case .invalidOption(let detail):
                return detail
            }
        }
    }

    public struct DiscoveredState: Sendable {
        public let composeProject: String?
        public let containers: [String: DockerContainerDetails]
        public let dbPassword: String
        public let redisPassword: String?
        public let jwtSecret: String?
        public let encryptionKey: String
        public let euroofficeJwtSecret: String?
        public let domain: String
        public let inferredBehindProxy: Bool
        public let detectedProxyPort: Int
        public let detectedProxyBindAddress: String
        public let maxBodySizeMB: Int
        public let appsAllowedRegistries: [String]
        public let euroofficeEnabled: Bool
        public let euroofficeDomain: String?
        public let postgresSource: String
        public let serverStorageSource: String?
        public let redisSource: String?
        public let euroofficeDataSource: String?
        public let euroofficeLogSource: String?
        public let euroofficeLibSource: String?
        public let preservedImages: [String: String]
        public let extraServerEnv: [String: String]
        public let warnings: [String]

        public var volumeCopyPairs: [(label: String, source: String, target: String)] {
            var pairs: [(String, String, String)] = [
                ("PostgreSQL", postgresSource, ContainerPolicyEngine.postgresVolume)
            ]
            if let src = serverStorageSource, !src.isEmpty {
                pairs.append(("File Storage", src, ContainerPolicyEngine.serverStorageVolume))
            }
            if let src = redisSource, !src.isEmpty {
                pairs.append(("Redis", src, ContainerPolicyEngine.redisVolume))
            }
            if euroofficeEnabled {
                if let src = euroofficeDataSource, !src.isEmpty {
                    pairs.append(("EuroOffice Data", src, ContainerPolicyEngine.euroofficeDataVolume))
                }
                if let src = euroofficeLogSource, !src.isEmpty {
                    pairs.append(("EuroOffice Logs", src, ContainerPolicyEngine.euroofficeLogVolume))
                }
                if let src = euroofficeLibSource, !src.isEmpty {
                    pairs.append(("EuroOffice Lib", src, ContainerPolicyEngine.euroofficeLibVolume))
                }
            }
            return pairs
        }

        public func reusedVolumesSpec() -> StackVolumesSpec? {
            let spec = StackVolumesSpec(
                postgres: postgresSource != ContainerPolicyEngine.postgresVolume ? postgresSource : nil,
                redis: redisSource.flatMap { $0 != ContainerPolicyEngine.redisVolume ? $0 : nil },
                serverStorage: serverStorageSource.flatMap { $0 != ContainerPolicyEngine.serverStorageVolume ? $0 : nil },
                euroofficeData: euroofficeEnabled ? euroofficeDataSource.flatMap { $0 != ContainerPolicyEngine.euroofficeDataVolume ? $0 : nil } : nil,
                euroofficeLog: euroofficeEnabled ? euroofficeLogSource.flatMap { $0 != ContainerPolicyEngine.euroofficeLogVolume ? $0 : nil } : nil,
                euroofficeLib: euroofficeEnabled ? euroofficeLibSource.flatMap { $0 != ContainerPolicyEngine.euroofficeLibVolume ? $0 : nil } : nil
            )
            return spec.isDefault ? nil : spec
        }
    }

    public static let composeContainerNames: [(id: String, name: String)] = [
        ("proxy", "fynncloud-proxy"),
        ("web", "fynncloud-web"),
        ("server", "fynncloud-server"),
        ("eurooffice", "fynncloud-eurooffice"),
        ("redis", "fynncloud-redis"),
        ("db", "fynncloud-db"),
    ]

    /// Stop order: ingress -> app -> database so PostgreSQL flushes cleanly with zero active writers.
    public static let stopOrderContainerNames: [String] = [
        "fynncloud-proxy",
        "fynncloud-web",
        "fynncloud-server",
        "fynncloud-eurooffice",
        "fynncloud-redis",
        "fynncloud-db",
    ]

    /// Rollback start order: database -> cache -> backend -> frontend -> proxy.
    public static let rollbackStartOrderContainerNames: [String] = [
        "fynncloud-db",
        "fynncloud-redis",
        "fynncloud-server",
        "fynncloud-web",
        "fynncloud-eurooffice",
        "fynncloud-proxy",
    ]

    // MARK: - .env Parsing

    public static func parseDotEnv(_ raw: String) -> [String: String] {
        var result: [String: String] = [:]
        for rawLine in raw.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || line.hasPrefix("#") {
                continue
            }
            var body = line
            if body.hasPrefix("export ") {
                body = String(body.dropFirst("export ".count)).trimmingCharacters(in: .whitespaces)
            }
            guard let eqIndex = body.firstIndex(of: "=") else { continue }
            let key = String(body[..<eqIndex]).trimmingCharacters(in: .whitespaces)
            guard !key.isEmpty else { continue }
            var value = String(body[body.index(after: eqIndex)...]).trimmingCharacters(in: .whitespaces)

            if value.count >= 2 && value.hasPrefix("\"") && value.hasSuffix("\"") {
                value = String(value.dropFirst().dropLast())
                    .replacingOccurrences(of: "\\\"", with: "\"")
                    .replacingOccurrences(of: "\\\\", with: "\\")
            } else if value.count >= 2 && value.hasPrefix("'") && value.hasSuffix("'") {
                value = String(value.dropFirst().dropLast())
            } else if let hashIndex = value.range(of: " #")?.lowerBound {
                value = String(value[..<hashIndex]).trimmingCharacters(in: .whitespaces)
            }
            result[key] = value
        }
        return result
    }

    // MARK: - Credential & Config Extraction

    private static let unreservedURLChars: CharacterSet = {
        var set = CharacterSet.alphanumerics
        set.insert(charactersIn: "-._~")
        return set
    }()

    public static func isURLSafeUnreserved(_ raw: String) -> Bool {
        !raw.isEmpty && raw.unicodeScalars.allSatisfy { unreservedURLChars.contains($0) }
    }

    public static func extractPasswordFromDatabaseURL(_ rawURL: String) -> String? {
        let trimmed = rawURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let schemeRange = trimmed.range(of: "://") else { return nil }
        let afterScheme = trimmed[schemeRange.upperBound...]
        // Split at the LAST '@' before any '/' path separator? Wait: raw base64 passwords can contain '/',
        // so anchor on the LAST '@' in the URL (authority delimiter before host:port/db).
        guard let atIndex = afterScheme.lastIndex(of: "@") else { return nil }
        let userInfo = afterScheme[..<atIndex]
        guard let colonIndex = userInfo.firstIndex(of: ":") else { return nil }
        let rawPass = String(userInfo[userInfo.index(after: colonIndex)...])
        guard !rawPass.isEmpty else { return nil }
        return rawPass.removingPercentEncoding ?? rawPass
    }

    public static func extractPasswordFromRedisCmd(_ cmd: [String]) -> String? {
        guard let idx = cmd.firstIndex(of: "--requirepass"), idx + 1 < cmd.count else {
            return nil
        }
        let val = cmd[idx + 1].trimmingCharacters(in: .whitespacesAndNewlines)
        return val.isEmpty ? nil : val
    }

    public static func extractHostFromURL(_ rawURL: String) -> (scheme: String?, host: String?) {
        let trimmed = rawURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return (nil, nil) }
        let candidate = trimmed.contains("://") ? trimmed : "https://\(trimmed)"
        guard let comps = URLComponents(string: candidate), let host = comps.host, !host.isEmpty else {
            return (nil, nil)
        }
        return (comps.scheme?.lowercased(), host.lowercased())
    }

    public static func parseMegabytes(_ raw: String?) -> Int? {
        guard let raw else { return nil }
        let clean = raw
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .replacingOccurrences(of: "mb", with: "")
            .replacingOccurrences(of: "m", with: "")
        guard let val = Int(clean), (1...10240).contains(val) else { return nil }
        return val
    }

    /// Maps legacy `FynnCloud-Infrastructure` env var names to canonical `FynnCloud-Backend` env keys.
    private static let legacyToCanonicalExtraEnv: [String: String] = [
        "S3_BUCKET": "STORAGE_S3_BUCKET",
        "AWS_ACCESS_KEY_ID": "STORAGE_AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY": "STORAGE_AWS_SECRET_ACCESS_KEY",
        "AWS_REGION": "STORAGE_AWS_REGION",
        "AWS_ENDPOINT": "STORAGE_AWS_ENDPOINT",
        "S3_ENDPOINT": "STORAGE_AWS_ENDPOINT",
        "S3_TIMEOUT": "STORAGE_S3_TIMEOUT",
        "APP_NAME": "BRANDING_APP_NAME",
        "PRIMARY_COLOR": "BRANDING_PRIMARY_COLOR",
        "SHOW_LOGO_AND_NAME": "BRANDING_SHOW_LOGO_AND_NAME",
        "SVG_COLOR_MODE": "BRANDING_SVG_COLOR_MODE",
        "TRASH_RETENTION_DAYS": "STORAGE_TRASH_RETENTION_DAYS",
        "MAX_FILE_VERSIONS": "STORAGE_MAX_FILE_VERSIONS",
        "REGISTRATION_ENABLED": "ACCESS_REGISTRATION_ENABLED",
        "AI_URL": "AI_API_URL",
        "OPENAI_BASE_URL": "AI_API_URL",
        "OPENAI_API_KEY": "AI_API_KEY",
        "EMBEDDING_ENABLED": "AI_EMBEDDING_ENABLED",
        "EMBEDDING_URL": "AI_EMBEDDING_URL",
        "EMBEDDING_API_KEY": "AI_EMBEDDING_API_KEY",
        "EMBEDDING_MODEL": "AI_EMBEDDING_MODEL",
        "SEMANTIC_SEARCH_THRESHOLD": "AI_SEMANTIC_SEARCH_THRESHOLD",
        "AI_RATE_LIMIT": "RATE_LIMIT_AI",
        "DOCUMENT_SERVER_URL": "DOCS_SERVER_URL",
        "EUROOFFICE_URL": "DOCS_SERVER_URL",
        "OFFICE_PROVIDER": "DOCS_PROVIDER",
        "WOPI_PUBLIC_URL": "DOCS_WOPI_PUBLIC_URL",
        "LDAP_ENABLED": "SSO_LDAP_ENABLED",
        "LDAP_HOST": "SSO_LDAP_HOST",
        "LDAP_PORT": "SSO_LDAP_PORT",
        "LDAP_USE_SSL": "SSO_LDAP_USE_SSL",
        "LDAP_BASE_DN": "SSO_LDAP_BASE_DN",
        "LDAP_BIND_DN": "SSO_LDAP_BIND_DN",
        "LDAP_BIND_PASSWORD": "SSO_LDAP_BIND_PASSWORD",
        "LDAP_PASSWORD": "SSO_LDAP_BIND_PASSWORD",
        "LDAP_USER_FILTER": "SSO_LDAP_USER_FILTER",
        "LDAP_GROUP_BASE_DN": "SSO_LDAP_GROUP_BASE_DN",
        "LDAP_GROUP_FILTER": "SSO_LDAP_GROUP_FILTER",
        "LDAP_TRUST_EMAIL": "SSO_LDAP_TRUST_EMAIL",
        "LDAP_UUID_ATTRIBUTE": "SSO_LDAP_UUID_ATTRIBUTE",
        "OIDC_ENABLED": "SSO_OIDC_ENABLED",
        "OIDC_PROVIDER_KEY": "SSO_OIDC_PROVIDER_KEY",
        "OIDC_DISPLAY_NAME": "SSO_OIDC_DISPLAY_NAME",
        "OIDC_ISSUER_URL": "SSO_OIDC_ISSUER_URL",
        "OIDC_CLIENT_ID": "SSO_OIDC_CLIENT_ID",
        "OIDC_CLIENT_SECRET": "SSO_OIDC_CLIENT_SECRET",
        "OIDC_SCOPES": "SSO_OIDC_SCOPES",
        "OIDC_GROUPS_CLAIM": "SSO_OIDC_GROUPS_CLAIM",
        "SMTP_HOST": "MAIL_SMTP_HOST",
        "SMTP_PORT": "MAIL_SMTP_PORT",
        "SMTP_USERNAME": "MAIL_SMTP_USERNAME",
        "SMTP_PASSWORD": "MAIL_SMTP_PASSWORD",
        "SMTP_ENCRYPTION": "MAIL_SMTP_ENCRYPTION",
    ]

    /// Stock defaults injected by `FynnCloud-Infrastructure/docker-compose.yml` that should not clutter `extraServerEnv`.
    private static let composeStockDefaults: [String: String] = [
        "BRANDING_APP_NAME": "FynnCloud",
        "BRANDING_PRIMARY_COLOR": "blue",
        "BRANDING_SHOW_LOGO_AND_NAME": "false",
        "BRANDING_SVG_COLOR_MODE": "monochrome",
        "STORAGE_TRASH_RETENTION_DAYS": "30",
        "ACCESS_REGISTRATION_ENABLED": "false",
        "RATE_LIMIT_ENABLED": "true",
        "RATE_LIMIT_AUTH": "10",
        "RATE_LIMIT_SHARE": "60",
        "RATE_LIMIT_API": "300",
        "RATE_LIMIT_AI": "20",
        "DOCS_PROVIDER": "eurooffice",
        "AI_ENABLED": "false",
        "AI_API_URL": "https://api.openai.com/v1/chat/completions",
        "AI_MODEL": "gpt-4o-mini",
        "AI_EMBEDDING_MODEL": "jinaai/jina-clip-v2",
    ]

    public static func extractExtraServerEnv(
        serverEnv: [String: String],
        dotEnv: [String: String],
        aioManagesEuroOffice: Bool
    ) -> [String: String] {
        // Prefer running server container env, fall back to .env
        var merged = dotEnv
        for (k, v) in serverEnv where !v.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            merged[k] = v
        }

        var canonical: [String: String] = [:]
        // Apply legacy aliases first, then canonical keys so canonical always wins.
        for (legacy, target) in legacyToCanonicalExtraEnv {
            if let val = merged[legacy]?.trimmingCharacters(in: .whitespacesAndNewlines), !val.isEmpty {
                canonical[target] = val
            }
        }
        for (key, rawVal) in merged {
            let val = rawVal.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !val.isEmpty, ContainerPolicyEngine.isAllowedExtraServerEnvKey(key) else { continue }
            canonical[key] = val
        }

        var filtered: [String: String] = [:]
        for (key, val) in canonical {
            guard ContainerPolicyEngine.isAllowedExtraServerEnvKey(key) else { continue }
            if aioManagesEuroOffice && (key == "DOCS_SERVER_URL" || key == "DOCS_WOPI_PUBLIC_URL") {
                continue
            }
            if let stock = composeStockDefaults[key], stock == val {
                continue
            }
            filtered[key] = val
        }
        return filtered
    }

    public static func resolveDiscoveredState(
        containers: [String: DockerContainerDetails],
        dotEnv: [String: String],
        composeProjectOverride: String?,
        existingVolumes: Set<String> = [],
        force: Bool = false
    ) throws -> DiscoveredState {
        guard !containers.isEmpty || !dotEnv.isEmpty else {
            throw MigrationError.missingSourceInstallation
        }

        if !force {
            let managedCount = containers.values.filter { $0.labels["ch.fynncloud.aio.managed"] == "true" }.count
            if managedCount > 0 {
                throw MigrationError.alreadyManagedByAIO
            }
        }

        let dbContainer = containers["db"]
        let redisContainer = containers["redis"]
        let serverContainer = containers["server"]
        let webContainer = containers["web"]
        let proxyContainer = containers["proxy"]
        let officeContainer = containers["eurooffice"]

        let dbEnv = dbContainer?.envMap ?? [:]
        let serverEnv = serverContainer?.envMap ?? [:]
        let officeEnv = officeContainer?.envMap ?? [:]

        // Validate DB user/name match AIO's fixed schema expectations.
        if let pgUser = dbEnv["POSTGRES_USER"], !pgUser.isEmpty, pgUser != "fynncloud" {
            throw MigrationError.unsupportedDatabaseConfiguration("POSTGRES_USER is '\(pgUser)', expected 'fynncloud'.")
        }
        if let pgDb = dbEnv["POSTGRES_DB"], !pgDb.isEmpty, pgDb != "fynncloud" {
            throw MigrationError.unsupportedDatabaseConfiguration("POSTGRES_DB is '\(pgDb)', expected 'fynncloud'.")
        }

        let detectedProject: String? = {
            if let override = composeProjectOverride?.trimmingCharacters(in: .whitespacesAndNewlines), !override.isEmpty {
                return override
            }
            for c in [serverContainer, dbContainer, proxyContainer, webContainer, redisContainer, officeContainer].compactMap({ $0 }) {
                if let proj = c.labels["com.docker.compose.project"], !proj.isEmpty {
                    return proj
                }
            }
            return nil
        }()

        func firstNonEmpty(_ candidates: [String?]) -> String? {
            for raw in candidates {
                if let val = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !val.isEmpty {
                    return val
                }
            }
            return nil
        }

        var warnings: [String] = []

        // 1. Secrets
        let dbPassword = firstNonEmpty([
            dbEnv["POSTGRES_PASSWORD"],
            dotEnv["DB_PASSWORD"],
            serverEnv["DATABASE_URL"].flatMap(extractPasswordFromDatabaseURL),
            dotEnv["DATABASE_URL"].flatMap(extractPasswordFromDatabaseURL),
        ])
        guard let dbPassword, dbPassword != "changeme" else {
            throw MigrationError.missingSecret("DB_PASSWORD")
        }

        let encryptionKey = firstNonEmpty([
            serverEnv["SECURITY_ENCRYPTION_KEY"],
            serverEnv["APP_ENCRYPTION_KEY"],
            serverEnv["ENCRYPTION_KEY"],
            dotEnv["SECURITY_ENCRYPTION_KEY"],
            dotEnv["APP_ENCRYPTION_KEY"],
            dotEnv["ENCRYPTION_KEY"],
        ])
        guard let encryptionKey else {
            throw MigrationError.missingSecret("SECURITY_ENCRYPTION_KEY")
        }
        if encryptionKey.utf8.count < 32 {
            warnings.append("Existing SECURITY_ENCRYPTION_KEY is shorter than 32 bytes; newer FynnCloud Server builds require at least 32 bytes in production.")
        }

        let rawJwtSecret = firstNonEmpty([
            serverEnv["AUTH_JWT_SECRET"],
            serverEnv["JWT_SECRET"],
            dotEnv["AUTH_JWT_SECRET"],
            dotEnv["JWT_SECRET"],
        ])
        let jwtSecret: String?
        if let rawJwtSecret {
            if rawJwtSecret.utf8.count >= 32 {
                jwtSecret = rawJwtSecret
            } else {
                jwtSecret = nil
                warnings.append("Existing AUTH_JWT_SECRET is shorter than 32 bytes; AIO will generate a new 256-bit JWT secret (existing sessions will need to sign in again).")
            }
        } else {
            jwtSecret = nil
            warnings.append("No AUTH_JWT_SECRET found; AIO will generate a new 256-bit JWT secret (existing sessions will need to sign in again).")
        }

        let rawRedisPassword = firstNonEmpty([
            redisContainer.flatMap { extractPasswordFromRedisCmd($0.cmd) },
            dotEnv["REDIS_PASSWORD"],
            serverEnv["REDIS_URL"].flatMap(extractPasswordFromDatabaseURL),
            dotEnv["REDIS_URL"].flatMap(extractPasswordFromDatabaseURL),
        ])
        let redisPassword: String?
        if let rawRedisPassword, rawRedisPassword != "changeme" {
            if isURLSafeUnreserved(rawRedisPassword) {
                redisPassword = rawRedisPassword
            } else {
                redisPassword = nil
                warnings.append("Existing REDIS_PASSWORD contains URL-special characters; AIO will generate a URL-safe hex Redis password (Redis data does not depend on the password).")
            }
        } else {
            redisPassword = nil
        }

        let euroofficeJwtSecret = firstNonEmpty([
            officeEnv["JWT_SECRET"],
            serverEnv["DOCS_JWT_SECRET"],
            serverEnv["EUROOFFICE_JWT_SECRET"],
            serverEnv["DOCUMENT_SERVER_JWT_SECRET"],
            dotEnv["DOCS_JWT_SECRET"],
            dotEnv["EUROOFFICE_JWT_SECRET"],
            dotEnv["DOCUMENT_SERVER_JWT_SECRET"],
        ])

        // 2. Domain, proxy port & ingress inference
        let frontendURL = firstNonEmpty([
            serverEnv["APP_FRONTEND_URL"],
            serverEnv["SERVER_FRONTEND_URL"],
            serverEnv["FRONTEND_URL"],
            dotEnv["APP_FRONTEND_URL"],
            dotEnv["FRONTEND_URL"],
        ]) ?? "http://localhost"

        let (frontendScheme, frontendHost) = extractHostFromURL(frontendURL)
        let domain: String
        if let host = frontendHost, StackInputValidator.isValidHostname(host) {
            domain = host
        } else {
            domain = "localhost"
        }

        var detectedProxyPort = 80
        var detectedProxyBindAddress = "0.0.0.0"
        if let binding = proxyContainer?.portBindings["80/tcp"]?.first {
            if let parsedPort = Int(binding.hostPort), (1...65535).contains(parsedPort) {
                detectedProxyPort = parsedPort
            }
            if !binding.hostIP.isEmpty, StackInputValidator.isValidBindAddress(binding.hostIP) {
                detectedProxyBindAddress = binding.hostIP
            }
        } else if let envPort = dotEnv["PROXY_PORT"].flatMap(Int.init), (1...65535).contains(envPort) {
            detectedProxyPort = envPort
        }

        // Compose's nginx only spoke plain HTTP; if APP_FRONTEND_URL was https:// or bound on a non-80 port,
        // the user almost certainly already has an external TLS reverse proxy in front.
        let inferredBehindProxy = (frontendScheme == "https") || (detectedProxyPort != 80)

        let maxBodySizeMB = parseMegabytes(firstNonEmpty([
            serverEnv["MAX_BODY_SIZE"],
            serverEnv["SERVER_MAX_BODY_SIZE"],
            dotEnv["MAX_BODY_SIZE"],
            dotEnv["SERVER_MAX_BODY_SIZE"],
            dotEnv["STORAGE_MAX_CHUNK_SIZE"],
        ])) ?? 100

        let appsAllowedRaw = firstNonEmpty([
            serverEnv["APPS_ALLOWED_REGISTRIES"],
            dotEnv["APPS_ALLOWED_REGISTRIES"],
        ]) ?? ""
        let appsAllowedRegistries = appsAllowedRaw
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }

        // 3. Optional EuroOffice component
        let docsServerURL = firstNonEmpty([
            serverEnv["DOCS_SERVER_URL"],
            serverEnv["DOCUMENT_SERVER_URL"],
            serverEnv["EUROOFFICE_URL"],
            dotEnv["DOCS_SERVER_URL"],
            dotEnv["DOCUMENT_SERVER_URL"],
            dotEnv["EUROOFFICE_URL"],
        ])
        let euroofficeEnabled = (officeContainer != nil)
        let euroofficeDomain: String? = {
            guard euroofficeEnabled, let docsServerURL else { return nil }
            let (_, docsHost) = extractHostFromURL(docsServerURL)
            if let docsHost, docsHost != domain, StackInputValidator.isValidHostname(docsHost) {
                return docsHost
            }
            return nil
        }()

        // 4. Volumes discovery (from live mounts first, falling back to `<project>_<vol>` / `<vol>`)
        func discoverVolume(
            container: DockerContainerDetails?,
            mountDest: String,
            composeVolumeSuffix: String
        ) -> String? {
            if let mount = container?.mount(at: mountDest) {
                let src = mount.bindSource.trimmingCharacters(in: .whitespacesAndNewlines)
                if !src.isEmpty { return src }
            }
            if let proj = detectedProject {
                let prefixed = "\(proj)_\(composeVolumeSuffix)"
                if existingVolumes.isEmpty || existingVolumes.contains(prefixed) {
                    return prefixed
                }
            }
            if existingVolumes.contains(composeVolumeSuffix) {
                return composeVolumeSuffix
            }
            return nil
        }

        guard let postgresSource = discoverVolume(
            container: dbContainer,
            mountDest: "/var/lib/postgresql/data",
            composeVolumeSuffix: "postgres_data"
        ) else {
            throw MigrationError.missingDatabaseVolume
        }

        let serverStorageSource = discoverVolume(
            container: serverContainer,
            mountDest: "/app/Storage",
            composeVolumeSuffix: "server_storage"
        )
        let redisSource = discoverVolume(
            container: redisContainer,
            mountDest: "/data",
            composeVolumeSuffix: "redis_data"
        )
        let euroofficeDataSource = discoverVolume(
            container: officeContainer,
            mountDest: "/var/www/onlyoffice/Data",
            composeVolumeSuffix: "onlyoffice_data"
        )
        let euroofficeLogSource = discoverVolume(
            container: officeContainer,
            mountDest: "/var/log/onlyoffice",
            composeVolumeSuffix: "onlyoffice_log"
        )
        let euroofficeLibSource = discoverVolume(
            container: officeContainer,
            mountDest: "/var/lib/onlyoffice",
            composeVolumeSuffix: "onlyoffice_lib"
        )

        // 5. Capture currently running app/data images (used when --keep-images is set or when preserving an incompatible DB major version).
        var preservedImages = StackSpec.defaultImages
        let preservePairs: [(String, DockerContainerDetails?)] = [
            ("db", dbContainer),
            ("redis", redisContainer),
            ("server", serverContainer),
            ("web", webContainer),
            ("eurooffice", officeContainer),
        ]
        for (key, container) in preservePairs {
            if let img = container?.configImage.trimmingCharacters(in: .whitespacesAndNewlines),
               !img.isEmpty,
               ContainerPolicyEngine.isSafeImageReference(img)
            {
                preservedImages[key] = img
            }
        }

        // 6. Extra server env vars (S3, SSO, AI, Branding, Mail, etc.)
        let extraServerEnv = extractExtraServerEnv(
            serverEnv: serverEnv,
            dotEnv: dotEnv,
            aioManagesEuroOffice: euroofficeEnabled
        )
        if extraServerEnv["STORAGE_S3_BUCKET"] != nil {
            warnings.append("Detected S3 object storage configuration — preserving STORAGE_S3_* / STORAGE_AWS_* settings.")
        }
        if extraServerEnv.keys.contains(where: { $0.hasPrefix("SSO_") }) {
            warnings.append("Detected SSO configuration in environment — preserving SSO_* settings.")
        }
        if extraServerEnv["AI_ENABLED"] == "true" || extraServerEnv["AI_EMBEDDING_URL"] != nil {
            warnings.append("Detected AI / embeddings configuration in environment — preserving AI_* settings.")
        }

        return DiscoveredState(
            composeProject: detectedProject,
            containers: containers,
            dbPassword: dbPassword,
            redisPassword: redisPassword,
            jwtSecret: jwtSecret,
            encryptionKey: encryptionKey,
            euroofficeJwtSecret: euroofficeJwtSecret,
            domain: domain,
            inferredBehindProxy: inferredBehindProxy,
            detectedProxyPort: detectedProxyPort,
            detectedProxyBindAddress: detectedProxyBindAddress,
            maxBodySizeMB: maxBodySizeMB,
            appsAllowedRegistries: appsAllowedRegistries,
            euroofficeEnabled: euroofficeEnabled,
            euroofficeDomain: euroofficeDomain,
            postgresSource: postgresSource,
            serverStorageSource: serverStorageSource,
            redisSource: redisSource,
            euroofficeDataSource: euroofficeDataSource,
            euroofficeLogSource: euroofficeLogSource,
            euroofficeLibSource: euroofficeLibSource,
            preservedImages: preservedImages,
            extraServerEnv: extraServerEnv,
            warnings: warnings
        )
    }

    // MARK: - Target Release Image Resolution

    public struct ResolvedMigrationImages: Sendable, Equatable {
        public let version: String
        public let images: [String: String]
        public let warnings: [String]
    }

    public static func extractPostgresMajorVersion(from image: String) -> Int? {
        let withoutDigest = image.split(separator: "@", maxSplits: 1).first.map(String.init) ?? image
        let lastComponent = withoutDigest.split(separator: "/").last.map(String.init) ?? withoutDigest
        guard let colonIdx = lastComponent.lastIndex(of: ":") else { return nil }
        let tag = String(lastComponent[lastComponent.index(after: colonIdx)...]).lowercased()
        guard !tag.isEmpty else { return nil }

        // 1. Explicit `pg<N>` marker (e.g. `pgvector/pgvector:0.8.0-pg16`, `pg17-trixie`).
        if let regex = try? NSRegularExpression(pattern: "(?:^|[-_.])pg([0-9]+)(?:$|[^0-9])"),
           let match = regex.firstMatch(in: tag, range: NSRange(tag.startIndex..., in: tag)),
           let range = Range(match.range(at: 1), in: tag),
           let major = Int(tag[range]),
           (9...99).contains(major)
        {
            return major
        }

        // 2. Leading major version on standard postgres tags (e.g. `postgres:16-alpine`, `postgres:16.4`).
        if let regex = try? NSRegularExpression(pattern: "^([0-9]+)(?:$|[.-])"),
           let match = regex.firstMatch(in: tag, range: NSRange(tag.startIndex..., in: tag)),
           let range = Range(match.range(at: 1), in: tag),
           let major = Int(tag[range]),
           (9...99).contains(major)
        {
            return major
        }

        return nil
    }

    /// Resolves the target AIO release version and pinned container images for a Compose migration.
    /// By default (`keepExistingImages == false`), adopts the latest verified AIO release (or built-in defaults
    /// if the feed is unreachable) while guarding against incompatible PostgreSQL major-version/libc jumps.
    public static func resolveTargetImages(
        discovered: DiscoveredState,
        releaseManifest: AIOReleaseManifest?,
        keepExistingImages: Bool
    ) -> ResolvedMigrationImages {
        var warnings: [String] = []
        let currentDBImage = discovered.containers["db"]?.configImage.trimmingCharacters(in: .whitespacesAndNewlines)

        if keepExistingImages {
            if let dbImg = currentDBImage,
               !dbImg.isEmpty,
               let curMajor = extractPostgresMajorVersion(from: dbImg),
               curMajor != 16
            {
                warnings.append("Detected non-PG16 database image '\(dbImg)' — preserving your exact image tag.")
            }
            return ResolvedMigrationImages(
                version: StackSpec().version,
                images: discovered.preservedImages,
                warnings: warnings
            )
        }

        var targetImages = StackSpec.defaultImages
        let targetVersion: String
        if let manifest = releaseManifest {
            targetVersion = manifest.version
            for (comp, ref) in manifest.images {
                targetImages[comp] = ref
            }
        } else {
            targetVersion = StackSpec().version
        }

        // Never jump PostgreSQL major versions or libc flavor (musl/alpine vs glibc) across an existing data directory.
        if let dbImg = currentDBImage,
           !dbImg.isEmpty,
           ContainerPolicyEngine.isSafeImageReference(dbImg),
           let targetDB = targetImages["db"]
        {
            let curMajor = extractPostgresMajorVersion(from: dbImg)
            let targetMajor = extractPostgresMajorVersion(from: targetDB)
            let alpineMismatch = dbImg.lowercased().contains("alpine") != targetDB.lowercased().contains("alpine")
            if let curMajor, let targetMajor, curMajor != targetMajor {
                targetImages["db"] = dbImg
                warnings.append("Detected PostgreSQL \(curMajor) database image '\(dbImg)' (AIO release uses PostgreSQL \(targetMajor)) — keeping existing DB image to avoid an incompatible major-version upgrade.")
            } else if alpineMismatch {
                targetImages["db"] = dbImg
                warnings.append("Detected Alpine/non-Alpine database image mismatch ('\(dbImg)' vs '\(targetDB)') — keeping existing DB image to avoid collation incompatibility.")
            }
        }

        return ResolvedMigrationImages(
            version: targetVersion,
            images: targetImages,
            warnings: warnings
        )
    }

    // MARK: - Live Docker Discovery

    public static func discoverFromDocker(
        docker: DockerEngineClient,
        envFilePath: String?,
        composeProjectOverride: String?,
        force: Bool
    ) async throws -> DiscoveredState {
        guard await docker.ping() else {
            throw MigrationError.dockerUnreachable
        }

        var containers: [String: DockerContainerDetails] = [:]
        for (id, name) in composeContainerNames {
            if let details = try await docker.inspectContainerDetailed(name: name) {
                containers[id] = details
            }
        }

        var dotEnv: [String: String] = [:]
        if let envFilePath, !envFilePath.isEmpty {
            guard let raw = try? String(contentsOfFile: envFilePath, encoding: .utf8) else {
                throw MigrationError.invalidOption("Could not read --env-file at '\(envFilePath)'.")
            }
            dotEnv = parseDotEnv(raw)
        } else if FileManager.default.fileExists(atPath: "/migrate/.env"),
                  let raw = try? String(contentsOfFile: "/migrate/.env", encoding: .utf8)
        {
            dotEnv = parseDotEnv(raw)
        }

        var candidateVolumes = Set<String>()
        let suffixes = ["postgres_data", "server_storage", "redis_data", "onlyoffice_data", "onlyoffice_log", "onlyoffice_lib"]
        let projectHint = composeProjectOverride?.trimmingCharacters(in: .whitespacesAndNewlines)
            ?? containers.values.compactMap { $0.labels["com.docker.compose.project"] }.first

        for suffix in suffixes {
            if await docker.volumeExists(name: suffix) {
                candidateVolumes.insert(suffix)
            }
            if let proj = projectHint, !proj.isEmpty {
                let prefixed = "\(proj)_\(suffix)"
                if await docker.volumeExists(name: prefixed) {
                    candidateVolumes.insert(prefixed)
                }
            }
        }

        return try resolveDiscoveredState(
            containers: containers,
            dotEnv: dotEnv,
            composeProjectOverride: composeProjectOverride,
            existingVolumes: candidateVolumes,
            force: force
        )
    }
}
