import Crypto
import Foundation

extension ContainerPolicyEngine {
    public struct CoreContainerPlan: Sendable {
        public let id: String
        public let name: String
        public let description: String
        public let core: Bool
        public let enabled: Bool
        public let containerName: String
        public let image: String
        public let primaryNetwork: String
        public let additionalNetworks: [String]
        public let estimatedMemoryMB: Int
        public let specHash: String
        public let createPayloadData: Data

        public func decodedPayload() throws -> [String: Any] {
            (try JSONSerialization.jsonObject(with: createPayloadData) as? [String: Any]) ?? [:]
        }
    }

    public struct CoreSecretsSnapshot: Sendable {
        public let dbPassword: String
        public let redisPassword: String
        public let jwtSecret: String
        public let encryptionKey: String
        public let euroofficeJwtSecret: String
        public let livekitApiKey: String
        public let livekitApiSecret: String
        public let aioHmacSecret: String

        public init(
            dbPassword: String,
            redisPassword: String,
            jwtSecret: String,
            encryptionKey: String,
            euroofficeJwtSecret: String,
            livekitApiKey: String,
            livekitApiSecret: String,
            aioHmacSecret: String
        ) {
            self.dbPassword = dbPassword
            self.redisPassword = redisPassword
            self.jwtSecret = jwtSecret
            self.encryptionKey = encryptionKey
            self.euroofficeJwtSecret = euroofficeJwtSecret
            self.livekitApiKey = livekitApiKey
            self.livekitApiSecret = livekitApiSecret
            self.aioHmacSecret = aioHmacSecret
        }
    }

    private static let urlCredentialAllowed: CharacterSet = {
        var set = CharacterSet.alphanumerics
        set.insert(charactersIn: "-._~")
        return set
    }()

    /// Percent-encodes a password for safe embedding in a `postgresql://` or `redis://` URI.
    public static func encodeURLCredential(_ raw: String) -> String {
        raw.addingPercentEncoding(withAllowedCharacters: urlCredentialAllowed) ?? raw
    }

    private static let allowedExtraServerEnvPrefixes: [String] = [
        "STORAGE_S3_",
        "STORAGE_AWS_",
        "SSO_",
        "AI_",
        "BRANDING_",
        "MAIL_",
        "RATE_LIMIT_",
    ]

    private static let allowedExtraServerEnvExactKeys: Set<String> = [
        "STORAGE_TRASH_RETENTION_DAYS",
        "STORAGE_MAX_FILE_VERSIONS",
        "ACCESS_REGISTRATION_ENABLED",
        "DOCS_PROVIDER",
        "DOCS_SERVER_URL",
        "DOCS_WOPI_PUBLIC_URL",
    ]

    public static func isAllowedExtraServerEnvKey(_ key: String) -> Bool {
        guard isValidEnvKey(key), !reservedAppEnvKeys.contains(key) else { return false }
        if allowedExtraServerEnvExactKeys.contains(key) {
            return true
        }
        return allowedExtraServerEnvPrefixes.contains(where: { key.hasPrefix($0) })
    }

    public static func isSensitiveExtraServerEnvKey(_ key: String) -> Bool {
        let upper = key.uppercased()
        return upper.contains("SECRET")
            || upper.contains("PASSWORD")
            || upper.contains("API_KEY")
            || upper.contains("TOKEN")
            || upper.contains("ACCESS_KEY")
    }

    public static func extraServerEnvSecretFileName(for key: String) -> String {
        "extra_\(key.lowercased())"
    }

    public static func buildCoreStackPlans(
        stack: StackSpec,
        secrets: CoreSecretsSnapshot,
        caddyfileHash: String,
        useSecretFilesVolume: Bool = true,
        extraServerEnv: [String: String] = [:]
    ) -> [CoreContainerPlan] {
        let img = { (key: String) -> String in
            stack.pinnedImages[key] ?? StackSpec.defaultImages[key] ?? ""
        }
        let secretDigest = { (value: String) -> String in
            SHA256.hash(data: Data(value.utf8)).map { String(format: "%02x", $0) }.joined()
        }

        // PostgreSQL (internal backend network + shared internal apps network for DB-enabled apps)
        let dbImage = img("db")
        var dbBinds = ["\(stack.resolvedPostgresVolume):/var/lib/postgresql/data"]
        var dbEnv = [
            "POSTGRES_DB=fynncloud",
            "POSTGRES_USER=fynncloud",
        ]
        if useSecretFilesVolume {
            dbBinds.append("\(dbSecretsVolume):/run/secrets:ro")
            dbEnv.append("POSTGRES_PASSWORD_FILE=/run/secrets/db_password")
        } else {
            dbEnv.append("POSTGRES_PASSWORD=\(secrets.dbPassword)")
        }
        let dbHostConfig: [String: Any] = [
            "NetworkMode": backendNetwork,
            "RestartPolicy": ["Name": "unless-stopped"],
            "CapDrop": ["ALL"],
            "CapAdd": ["CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID"],
            "SecurityOpt": ["no-new-privileges:true"],
            "Privileged": false,
            "IpcMode": "private",
            "PidsLimit": 512,
            "LogConfig": coreLogConfig,
            "Binds": dbBinds,
        ]
        let dbPlan = makeCorePlan(
            id: "db",
            name: "PostgreSQL",
            description: "Primary database & pgvector search",
            core: true,
            enabled: true,
            containerName: "fynncloud-db",
            image: dbImage,
            primaryNetwork: backendNetwork,
            additionalNetworks: [appsNetwork],
            estimatedMemoryMB: 512,
            env: dbEnv,
            cmd: nil,
            hostConfig: dbHostConfig,
            healthcheck: ["CMD-SHELL", "pg_isready -U fynncloud -d fynncloud"],
            extraHashSalt: secretDigest(secrets.dbPassword)
        )

        // Redis (internal backend network; password loaded from read-only config)
        let redisImage = img("redis")
        let (_, redisConfigHash) = generateRedisConfig(password: secrets.redisPassword)
        let redisMemBytes: Int64 = 512 * 1024 * 1024
        var redisBinds = ["\(stack.resolvedRedisVolume):/data"]
        let redisCmd: [String]
        let redisHealthcheck: [String]
        if useSecretFilesVolume {
            redisBinds.append("\(redisEtcVolume):/etc/redis:ro")
            redisCmd = ["redis-server", "/etc/redis/redis.conf"]
            redisHealthcheck = ["CMD-SHELL", "REDISCLI_AUTH=\"$(cat /etc/redis/redis_password)\" redis-cli ping | grep -q PONG"]
        } else {
            redisCmd = ["redis-server", "--save", "60", "1", "--loglevel", "warning", "--requirepass", secrets.redisPassword]
            redisHealthcheck = ["CMD-SHELL", "REDISCLI_AUTH=\"$REDIS_PASSWORD\" redis-cli ping | grep -q PONG"]
        }
        let redisHostConfig: [String: Any] = [
            "NetworkMode": backendNetwork,
            "RestartPolicy": ["Name": "unless-stopped"],
            "CapDrop": ["ALL"],
            "CapAdd": ["SETGID", "SETUID", "DAC_OVERRIDE"],
            "SecurityOpt": ["no-new-privileges:true"],
            "Privileged": false,
            "IpcMode": "private",
            "ReadonlyRootfs": true,
            "Tmpfs": ["/tmp": "rw,nosuid,nodev,size=16m"],
            "PidsLimit": 256,
            "Memory": redisMemBytes,
            "MemorySwap": redisMemBytes,
            "LogConfig": coreLogConfig,
            "Binds": redisBinds,
        ]
        let redisPlan = makeCorePlan(
            id: "redis",
            name: "Redis",
            description: "Cache, locks, and job queues",
            core: true,
            enabled: true,
            containerName: "fynncloud-redis",
            image: redisImage,
            primaryNetwork: backendNetwork,
            additionalNetworks: [],
            estimatedMemoryMB: 128,
            env: useSecretFilesVolume ? [] : ["REDIS_PASSWORD=\(secrets.redisPassword)"],
            cmd: redisCmd,
            hostConfig: redisHostConfig,
            healthcheck: redisHealthcheck,
            extraHashSalt: redisConfigHash
        )

        // FynnCloud Server
        let serverImage = img("server")
        var serverBinds = [
            "\(stack.resolvedServerStorageVolume):/app/Storage",
            "\(aioSocketVolume):/run/fynncloud-aio",
        ]
        var serverEnv: [String] = [
            "POSTGRES_HOST=fynncloud-db",
            "POSTGRES_PORT=5432",
            "POSTGRES_DB=fynncloud",
            "AIO_SOCKET_PATH=/run/fynncloud-aio/aio.sock",
            "DOCKER_APPS_NETWORK=\(appsNetwork)",
            "APPS_ALLOWED_REGISTRIES=\(stack.appsAllowedRegistries.joined(separator: ","))",
            "FYNNCLOUD_INTERNAL_API_URL=http://fynncloud-server:8080",
            "DATABASE_AUTO_MIGRATE=true",
            "STORAGE_PATH=/app/Storage/",
            "APP_FRONTEND_URL=\(stack.publicFrontendURL)",
            "SERVER_CORS_ALLOWED_ORIGINS=\(stack.publicFrontendURL)",
            "STORAGE_MAX_CHUNK_SIZE=\(stack.maxBodySizeMB)mb",
            "MAX_BODY_SIZE=\(stack.maxBodySizeMB)mb",
            "RATE_LIMIT_ENABLED=true",
            "DOCS_WOPI_PUBLIC_URL=http://fynncloud-server:8080",
            "DOCS_SERVER_INTERNAL_URL=http://fynncloud-eurooffice",
        ]
        if useSecretFilesVolume {
            serverBinds.append("\(serverSecretsVolume):/run/secrets:ro")
            serverEnv.append(contentsOf: [
                "DATABASE_URL_FILE=/run/secrets/database_url",
                "REDIS_URL_FILE=/run/secrets/redis_url",
                "AUTH_JWT_SECRET_FILE=/run/secrets/jwt_secret",
                "SECURITY_ENCRYPTION_KEY_FILE=/run/secrets/encryption_key",
                "DOCS_JWT_SECRET_FILE=/run/secrets/eurooffice_jwt_secret",
                "AIO_HMAC_SECRET_FILE=/run/secrets/aio_hmac_secret",
            ])
        } else {
            let encodedDBPass = encodeURLCredential(secrets.dbPassword)
            let encodedRedisPass = encodeURLCredential(secrets.redisPassword)
            serverEnv.append(contentsOf: [
                "DATABASE_URL=postgresql://fynncloud:\(encodedDBPass)@fynncloud-db:5432/fynncloud",
                "REDIS_URL=redis://:\(encodedRedisPass)@fynncloud-redis:6379",
                "AUTH_JWT_SECRET=\(secrets.jwtSecret)",
                "SECURITY_ENCRYPTION_KEY=\(secrets.encryptionKey)",
                "DOCS_JWT_SECRET=\(secrets.euroofficeJwtSecret)",
                "AIO_HMAC_SECRET=\(secrets.aioHmacSecret)",
            ])
        }

        var extraSaltParts: [String] = []
        for key in extraServerEnv.keys.sorted() {
            guard isAllowedExtraServerEnvKey(key),
                  let rawValue = extraServerEnv[key],
                  !rawValue.isEmpty,
                  !rawValue.contains("\0"),
                  !rawValue.contains("\n"),
                  !rawValue.contains("\r")
            else {
                continue
            }
            // Replace default value if an allowlisted setting (e.g. RATE_LIMIT_ENABLED) was customized.
            serverEnv.removeAll { $0.hasPrefix("\(key)=") || $0.hasPrefix("\(key)_FILE=") }
            if useSecretFilesVolume && isSensitiveExtraServerEnvKey(key) {
                serverEnv.append("\(key)_FILE=/run/secrets/\(extraServerEnvSecretFileName(for: key))")
                extraSaltParts.append("\(key)=\(secretDigest(rawValue))")
            } else {
                serverEnv.append("\(key)=\(rawValue)")
                extraSaltParts.append("\(key)=\(rawValue)")
            }
        }

        let serverHostConfig: [String: Any] = [
            "NetworkMode": backendNetwork,
            "RestartPolicy": ["Name": "unless-stopped"],
            "CapDrop": ["ALL"],
            "CapAdd": [String](),
            "SecurityOpt": ["no-new-privileges:true"],
            "Privileged": false,
            "IpcMode": "private",
            "ReadonlyRootfs": true,
            "Tmpfs": ["/tmp": "rw,nosuid,nodev,size=128m", "/run": "rw,nosuid,nodev,size=16m"],
            "PidsLimit": 1024,
            "LogConfig": coreLogConfig,
            "Binds": serverBinds,
        ]
        let serverSecretsSalt = secretDigest(
            "\(secrets.dbPassword)|\(secrets.redisPassword)|\(secrets.jwtSecret)|\(secrets.encryptionKey)|\(secrets.euroofficeJwtSecret)|\(secrets.aioHmacSecret)|\(extraSaltParts.joined(separator: "|"))"
        )
        let serverPlan = makeCorePlan(
            id: "server",
            name: "FynnCloud Server",
            description: "Backend API and sync engine",
            core: true,
            enabled: true,
            containerName: "fynncloud-server",
            image: serverImage,
            primaryNetwork: backendNetwork,
            additionalNetworks: [frontendNetwork, appsNetwork],
            estimatedMemoryMB: 512,
            env: serverEnv,
            cmd: nil,
            hostConfig: serverHostConfig,
            healthcheck: [
                "CMD",
                "python3",
                "-c",
                "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/api/info',timeout=3).status==200 else 1)",
            ],
            extraHashSalt: serverSecretsSalt
        )

        // FynnCloud Web (frontend network only)
        let webImage = img("web")
        let webMemBytes: Int64 = 1024 * 1024 * 1024
        let webEnv = [
            "NODE_ENV=production",
            "HOST=0.0.0.0",
            "PORT=3000",
            "ORIGIN=\(stack.publicFrontendURL)",
            "INTERNAL_API_BASE=http://fynncloud-server:8080",
            "PUBLIC_API_BASE=\(stack.publicFrontendURL)",
            "PUBLIC_SITE_URL=\(stack.publicFrontendURL)",
            "PUBLIC_MAINTENANCE_MODE=\(stack.maintenanceMode ? "true" : "false")",
            "NITRO_HOST=0.0.0.0",
            "NITRO_PORT=3000",
            "NUXT_PUBLIC_API_BASE=\(stack.publicFrontendURL)",
            "NUXT_PUBLIC_MAINTENANCE_MODE=\(stack.maintenanceMode ? "true" : "false")",
        ]
        let webHostConfig: [String: Any] = [
            "NetworkMode": frontendNetwork,
            "RestartPolicy": ["Name": "unless-stopped"],
            "CapDrop": ["ALL"],
            "CapAdd": [String](),
            "SecurityOpt": ["no-new-privileges:true"],
            "Privileged": false,
            "IpcMode": "private",
            "ReadonlyRootfs": true,
            "Tmpfs": ["/tmp": "rw,nosuid,nodev,size=64m"],
            "PidsLimit": 512,
            "Memory": webMemBytes,
            "MemorySwap": webMemBytes,
            "LogConfig": coreLogConfig,
        ]
        let webPlan = makeCorePlan(
            id: "web",
            name: "FynnCloud Web",
            description: "SvelteKit web UI",
            core: true,
            enabled: true,
            containerName: "fynncloud-web",
            image: webImage,
            primaryNetwork: frontendNetwork,
            additionalNetworks: [],
            estimatedMemoryMB: 256,
            env: webEnv,
            cmd: nil,
            hostConfig: webHostConfig,
            healthcheck: [
                "CMD",
                "node",
                "-e",
                "fetch('http://127.0.0.1:3000/',{redirect:'manual'}).then(r=>process.exit(r.status<500?0:1)).catch(()=>process.exit(1))",
            ],
            extraHashSalt: ""
        )

        // Caddy edge proxy
        let proxyImage = img("proxy")
        let proxyMemBytes: Int64 = 256 * 1024 * 1024
        var proxyPortBindings: [String: Any] = [:]
        var proxyExposedPorts: [String: Any] = [:]
        var proxyCapAdd: [String] = []

        if stack.ingress.mode == .caddy {
            proxyCapAdd = ["NET_BIND_SERVICE"]
            proxyExposedPorts = [
                "80/tcp": [String: String](),
                "443/tcp": [String: String](),
                "443/udp": [String: String](),
            ]
            proxyPortBindings = [
                "80/tcp": [["HostIp": stack.ingress.bindAddress, "HostPort": "\(stack.ingress.httpPort)"]],
                "443/tcp": [["HostIp": stack.ingress.bindAddress, "HostPort": "\(stack.ingress.httpsPort)"]],
                "443/udp": [["HostIp": stack.ingress.bindAddress, "HostPort": "\(stack.ingress.httpsPort)"]],
            ]
        } else {
            proxyExposedPorts = ["8080/tcp": [String: String]()]
            proxyPortBindings = [
                "8080/tcp": [["HostIp": stack.ingress.bindAddress, "HostPort": "\(stack.ingress.httpPort)"]]
            ]
        }

        let proxyHostConfig: [String: Any] = [
            "NetworkMode": frontendNetwork,
            "RestartPolicy": ["Name": "unless-stopped"],
            "CapDrop": ["ALL"],
            "CapAdd": proxyCapAdd,
            "SecurityOpt": ["no-new-privileges:true"],
            "Privileged": false,
            "IpcMode": "private",
            "ReadonlyRootfs": true,
            "Tmpfs": ["/tmp": "rw,nosuid,nodev,size=32m"],
            "PidsLimit": 512,
            "Memory": proxyMemBytes,
            "MemorySwap": proxyMemBytes,
            "LogConfig": coreLogConfig,
            "Binds": [
                "\(caddyEtcVolume):/etc/caddy:ro",
                "\(caddyDataVolume):/data",
                "\(caddyConfigVolume):/config",
            ],
            "PortBindings": proxyPortBindings,
        ]
        let proxyHealthURL = stack.ingress.mode == .caddy ? "http://127.0.0.1:2019/healthz" : "http://127.0.0.1:8080/api/info"
        let proxyPlan = makeCorePlan(
            id: "proxy",
            name: stack.ingress.mode == .caddy ? "Caddy Proxy" : "Edge Router",
            description: stack.ingress.mode == .caddy
                ? "HTTPS & reverse proxy"
                : "HTTP upstream on \(stack.ingress.bindAddress):\(stack.ingress.httpPort)",
            core: true,
            enabled: true,
            containerName: "fynncloud-proxy",
            image: proxyImage,
            primaryNetwork: frontendNetwork,
            additionalNetworks: [],
            estimatedMemoryMB: 64,
            env: [],
            cmd: ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"],
            exposedPorts: proxyExposedPorts,
            hostConfig: proxyHostConfig,
            healthcheck: ["CMD", "wget", "--quiet", "--tries=1", "--spider", proxyHealthURL],
            extraHashSalt: caddyfileHash
        )

        // EuroOffice (optional, frontend network only)
        let officeImage = img("eurooffice")
        let officeEnv = [
            "WOPI_ENABLED=true",
            "JWT_ENABLED=true",
            "JWT_SECRET=\(secrets.euroofficeJwtSecret)",
            "EXAMPLE_ENABLED=false",
            "ADMINPANEL_ENABLED=false",
        ]
        let officeHostConfig: [String: Any] = [
            "NetworkMode": frontendNetwork,
            "RestartPolicy": ["Name": "unless-stopped"],
            "CapDrop": ["ALL"],
            "CapAdd": ["CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID", "KILL"],
            "SecurityOpt": ["no-new-privileges:true"],
            "Privileged": false,
            "IpcMode": "private",
            "PidsLimit": 1024,
            "LogConfig": coreLogConfig,
            "Binds": [
                "\(stack.resolvedEuroOfficeDataVolume):/var/www/onlyoffice/Data",
                "\(stack.resolvedEuroOfficeLogVolume):/var/log/onlyoffice",
                "\(stack.resolvedEuroOfficeLibVolume):/var/lib/onlyoffice",
            ],
        ]
        let officePlan = makeCorePlan(
            id: "eurooffice",
            name: "EuroOffice",
            description: "Document editor",
            core: false,
            enabled: stack.components.eurooffice.enabled,
            containerName: "fynncloud-eurooffice",
            image: officeImage,
            primaryNetwork: frontendNetwork,
            additionalNetworks: [],
            estimatedMemoryMB: 1536,
            env: officeEnv,
            cmd: nil,
            hostConfig: officeHostConfig,
            healthcheck: ["CMD", "curl", "-f", "http://127.0.0.1/hosting/discovery"],
            extraHashSalt: ""
        )

        // LiveKit SFU (optional, frontend network only)
        let livekitImage = img("livekit")
        let livekitMemBytes: Int64 = 1024 * 1024 * 1024
        let lkSpec = stack.components.livekit
        let (_, livekitConfigHash) = generateLiveKitConfig(
            stack: stack,
            apiKey: secrets.livekitApiKey,
            apiSecret: secrets.livekitApiSecret
        )
        let lkBindHost = isLocalDomain(stack.domain) ? "127.0.0.1" : "0.0.0.0"
        var livekitExposedPorts: [String: Any] = [
            "\(lkSpec.udpPort)/udp": [String: String](),
            "\(lkSpec.tcpPort)/tcp": [String: String](),
        ]
        var livekitPortBindings: [String: Any] = [
            "\(lkSpec.udpPort)/udp": [["HostIp": lkBindHost, "HostPort": "\(lkSpec.udpPort)"]],
            "\(lkSpec.tcpPort)/tcp": [["HostIp": lkBindHost, "HostPort": "\(lkSpec.tcpPort)"]],
        ]
        if lkSpec.turnEnabled && !isLocalDomain(stack.domain) {
            livekitExposedPorts["\(lkSpec.turnUdpPort)/udp"] = [String: String]()
            livekitPortBindings["\(lkSpec.turnUdpPort)/udp"] = [["HostIp": lkBindHost, "HostPort": "\(lkSpec.turnUdpPort)"]]
        }
        let livekitHostConfig: [String: Any] = [
            "NetworkMode": frontendNetwork,
            "RestartPolicy": ["Name": "unless-stopped"],
            "CapDrop": ["ALL"],
            "CapAdd": [String](),
            "SecurityOpt": ["no-new-privileges:true"],
            "Privileged": false,
            "IpcMode": "private",
            "ReadonlyRootfs": true,
            "Tmpfs": ["/tmp": "rw,nosuid,nodev,size=16m"],
            "PidsLimit": 512,
            "Memory": livekitMemBytes,
            "MemorySwap": livekitMemBytes,
            "LogConfig": coreLogConfig,
            "Binds": [
                "\(livekitEtcVolume):/etc/livekit:ro",
            ],
            "PortBindings": livekitPortBindings,
        ]
        let livekitPlan = makeCorePlan(
            id: "livekit",
            name: "LiveKit RTC",
            description: "WebRTC SFU for audio, video, and screen sharing",
            core: false,
            enabled: lkSpec.enabled,
            containerName: "fynncloud-livekit",
            image: livekitImage,
            primaryNetwork: frontendNetwork,
            additionalNetworks: [],
            estimatedMemoryMB: 256,
            env: [],
            cmd: ["--config", "/etc/livekit/livekit.yaml"],
            exposedPorts: livekitExposedPorts,
            hostConfig: livekitHostConfig,
            healthcheck: ["CMD-SHELL", "wget -q -O - http://127.0.0.1:7880/ >/dev/null 2>&1 || nc -z 127.0.0.1 7880"],
            extraHashSalt: livekitConfigHash
        )

        return [dbPlan, redisPlan, serverPlan, webPlan, proxyPlan, livekitPlan, officePlan]
    }

    private static func makeCorePlan(
        id: String,
        name: String,
        description: String,
        core: Bool,
        enabled: Bool,
        containerName: String,
        image: String,
        primaryNetwork: String,
        additionalNetworks: [String],
        estimatedMemoryMB: Int,
        env: [String],
        cmd: [String]?,
        exposedPorts: [String: Any]? = nil,
        hostConfig: [String: Any],
        healthcheck: [String],
        extraHashSalt: String
    ) -> CoreContainerPlan {
        let hashInput = "\(id)|\(image)|\(primaryNetwork)|\(additionalNetworks.joined(separator: ","))|\(env.joined(separator: ";"))|\(cmd?.joined(separator: " ") ?? "")|\(extraHashSalt)"
        let specHash = SHA256.hash(data: Data(hashInput.utf8)).map { String(format: "%02x", $0) }.joined()

        var payload: [String: Any] = [
            "Image": image,
            "Env": env,
            "Labels": [
                "ch.fynncloud.aio.managed": "true",
                "ch.fynncloud.aio.component": id,
                "ch.fynncloud.aio.spec-hash": specHash,
            ],
            "Healthcheck": [
                "Test": healthcheck,
                "Interval": 15_000_000_000,
                "Timeout": 5_000_000_000,
                "StartPeriod": 45_000_000_000,
                "Retries": 3,
            ],
            "HostConfig": hostConfig,
        ]
        if let cmd {
            payload["Cmd"] = cmd
        }
        if let exposedPorts, !exposedPorts.isEmpty {
            payload["ExposedPorts"] = exposedPorts
        }

        let payloadData = (try? JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])) ?? Data()

        return CoreContainerPlan(
            id: id,
            name: name,
            description: description,
            core: core,
            enabled: enabled,
            containerName: containerName,
            image: image,
            primaryNetwork: primaryNetwork,
            additionalNetworks: additionalNetworks,
            estimatedMemoryMB: estimatedMemoryMB,
            specHash: specHash,
            createPayloadData: payloadData
        )
    }
}
