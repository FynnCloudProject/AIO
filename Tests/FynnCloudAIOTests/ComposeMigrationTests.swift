import Foundation
import Testing
@testable import FynnCloudAIOCore

@Suite("Compose Migration")
struct ComposeMigrationTests {
    @Test("Parses .env files with quotes, export prefixes, comments, and base64 '=' padding")
    func parsesDotEnvAccurately() {
        let raw = """
        # Comment line
        DB_PASSWORD=abc/def+ghi==
        export AUTH_JWT_SECRET="quoted=secret=="
        SECURITY_ENCRYPTION_KEY='single+quoted/key='
        APP_FRONTEND_URL=https://cloud.example.com # trailing comment
        EMPTY_VAL=
        """
        let parsed = ComposeMigrator.parseDotEnv(raw)
        #expect(parsed["DB_PASSWORD"] == "abc/def+ghi==")
        #expect(parsed["AUTH_JWT_SECRET"] == "quoted=secret==")
        #expect(parsed["SECURITY_ENCRYPTION_KEY"] == "single+quoted/key=")
        #expect(parsed["APP_FRONTEND_URL"] == "https://cloud.example.com")
        #expect(parsed["EMPTY_VAL"] == "")
    }

    @Test("Discovers live Compose containers, secrets, prefixed volumes, and S3/SSO/AI env overrides")
    func discoversRunningComposeStack() throws {
        let db = DockerContainerDetails(
            id: "db1",
            name: "fynncloud-db",
            configImage: "pgvector/pgvector:0.8.0-pg16",
            running: true,
            env: [
                "POSTGRES_DB=fynncloud",
                "POSTGRES_USER=fynncloud",
                "POSTGRES_PASSWORD=pg/pass+with=chars==",
            ],
            cmd: [],
            labels: ["com.docker.compose.project": "fynncloud-infrastructure"],
            mounts: [
                DockerMountInfo(
                    type: "volume",
                    name: "fynncloud-infrastructure_postgres_data",
                    source: "/var/lib/docker/volumes/fynncloud-infrastructure_postgres_data/_data",
                    destination: "/var/lib/postgresql/data"
                )
            ],
            portBindings: [:]
        )

        let redis = DockerContainerDetails(
            id: "redis1",
            name: "fynncloud-redis",
            configImage: "redis:7.4-alpine",
            running: true,
            env: [],
            cmd: ["redis-server", "--appendonly", "yes", "--requirepass", "bad/redis+pass="],
            labels: ["com.docker.compose.project": "fynncloud-infrastructure"],
            mounts: [
                DockerMountInfo(
                    type: "volume",
                    name: "fynncloud-infrastructure_redis_data",
                    source: "/var/lib/docker/volumes/fynncloud-infrastructure_redis_data/_data",
                    destination: "/data"
                )
            ],
            portBindings: [:]
        )

        let server = DockerContainerDetails(
            id: "srv1",
            name: "fynncloud-server",
            configImage: "ghcr.io/fynncloudproject/server:stable",
            running: true,
            env: [
                "DATABASE_URL=postgresql://fynncloud:pg/pass+with=chars==@db:5432/fynncloud",
                "AUTH_JWT_SECRET=jwt-secret-value-at-least-32-bytes-long",
                "SECURITY_ENCRYPTION_KEY=enc-key-value-at-least-32-bytes-long",
                "DOCS_JWT_SECRET=office-jwt-secret",
                "APP_FRONTEND_URL=https://cloud.example.com",
                "MAX_BODY_SIZE=250mb",
                "APPS_ALLOWED_REGISTRIES=ghcr.io,docker.io",
                "STORAGE_S3_BUCKET=my-bucket",
                "STORAGE_AWS_ACCESS_KEY_ID=AKIA12345",
                "STORAGE_AWS_SECRET_ACCESS_KEY=super-secret-s3-key",
                "BRANDING_APP_NAME=My Custom Cloud",
                "BRANDING_PRIMARY_COLOR=blue", // stock default -> filtered out
                "LD_PRELOAD=/evil.so",          // forbidden -> filtered out
            ],
            cmd: [],
            labels: ["com.docker.compose.project": "fynncloud-infrastructure"],
            mounts: [
                DockerMountInfo(
                    type: "volume",
                    name: "fynncloud-infrastructure_server_storage",
                    source: "/var/lib/docker/volumes/fynncloud-infrastructure_server_storage/_data",
                    destination: "/app/Storage"
                )
            ],
            portBindings: [:]
        )

        let web = DockerContainerDetails(
            id: "web1",
            name: "fynncloud-web",
            configImage: "ghcr.io/fynncloudproject/web:stable",
            running: true,
            env: [],
            cmd: [],
            labels: ["com.docker.compose.project": "fynncloud-infrastructure"],
            mounts: [],
            portBindings: [:]
        )

        let proxy = DockerContainerDetails(
            id: "proxy1",
            name: "fynncloud-proxy",
            configImage: "nginx:1.27-alpine",
            running: true,
            env: [],
            cmd: [],
            labels: ["com.docker.compose.project": "fynncloud-infrastructure"],
            mounts: [],
            portBindings: ["80/tcp": [DockerPortBinding(hostIP: "127.0.0.1", hostPort: "8088")]]
        )

        let state = try ComposeMigrator.resolveDiscoveredState(
            containers: [
                "db": db,
                "redis": redis,
                "server": server,
                "web": web,
                "proxy": proxy,
            ],
            dotEnv: [:],
            composeProjectOverride: nil
        )

        #expect(state.composeProject == "fynncloud-infrastructure")
        #expect(state.dbPassword == "pg/pass+with=chars==")
        // URL-unsafe base64 Redis password must be rotated to a hex secret instead of breaking RedisConfiguration(url:)
        #expect(state.redisPassword == nil)
        #expect(state.jwtSecret == "jwt-secret-value-at-least-32-bytes-long")
        #expect(state.encryptionKey == "enc-key-value-at-least-32-bytes-long")
        #expect(state.euroofficeJwtSecret == "office-jwt-secret")
        #expect(state.domain == "cloud.example.com")
        #expect(state.inferredBehindProxy == true)
        #expect(state.detectedProxyPort == 8088)
        #expect(state.detectedProxyBindAddress == "127.0.0.1")
        #expect(state.maxBodySizeMB == 250)
        #expect(state.appsAllowedRegistries == ["ghcr.io", "docker.io"])
        #expect(state.postgresSource == "fynncloud-infrastructure_postgres_data")
        #expect(state.serverStorageSource == "fynncloud-infrastructure_server_storage")
        #expect(state.redisSource == "fynncloud-infrastructure_redis_data")
        #expect(state.preservedImages["server"] == "ghcr.io/fynncloudproject/server:stable")
        #expect(state.preservedImages["web"] == "ghcr.io/fynncloudproject/web:stable")
        #expect(state.preservedImages["db"] == "pgvector/pgvector:0.8.0-pg16")
        // Proxy always switches to AIO Caddy, not Compose nginx
        #expect(state.preservedImages["proxy"] == StackSpec.defaultImages["proxy"])
        #expect(state.extraServerEnv["STORAGE_S3_BUCKET"] == "my-bucket")
        #expect(state.extraServerEnv["STORAGE_AWS_SECRET_ACCESS_KEY"] == "super-secret-s3-key")
        #expect(state.extraServerEnv["BRANDING_APP_NAME"] == "My Custom Cloud")
        #expect(state.extraServerEnv["BRANDING_PRIMARY_COLOR"] == nil)
        #expect(state.extraServerEnv["LD_PRELOAD"] == nil)
    }

    @Test("Refuses to migrate containers already managed by AIO or non-default Postgres user")
    func rejectsAlreadyManagedOrUnsupportedDB() {
        let managedServer = DockerContainerDetails(
            id: "s1",
            name: "fynncloud-server",
            configImage: "ghcr.io/fynncloudproject/server:stable",
            running: true,
            env: [],
            cmd: [],
            labels: ["ch.fynncloud.aio.managed": "true"],
            mounts: [],
            portBindings: [:]
        )
        #expect(throws: ComposeMigrator.MigrationError.alreadyManagedByAIO) {
            _ = try ComposeMigrator.resolveDiscoveredState(
                containers: ["server": managedServer],
                dotEnv: [:],
                composeProjectOverride: nil
            )
        }

        let customDB = DockerContainerDetails(
            id: "db1",
            name: "fynncloud-db",
            configImage: "pgvector/pgvector:0.8.0-pg16",
            running: true,
            env: ["POSTGRES_USER=customuser", "POSTGRES_DB=fynncloud", "POSTGRES_PASSWORD=secret"],
            cmd: [],
            labels: [:],
            mounts: [],
            portBindings: [:]
        )
        #expect(throws: ComposeMigrator.MigrationError.self) {
            _ = try ComposeMigrator.resolveDiscoveredState(
                containers: ["db": customDB],
                dotEnv: [:],
                composeProjectOverride: nil
            )
        }
    }

    @Test("URL-encodes base64 DB passwords and routes sensitive extra server env to secret files")
    func encodesDatabaseURLAndExtraEnvFiles() throws {
        let base64Pass = "ab/cd+ef=gh@ij:kl"
        let encoded = ContainerPolicyEngine.encodeURLCredential(base64Pass)
        let urlString = "postgresql://fynncloud:\(encoded)@fynncloud-db:5432/fynncloud"
        let parsed = try #require(URLComponents(string: urlString))
        #expect(parsed.host == "fynncloud-db")
        #expect(parsed.port == 5432)
        #expect(parsed.user == "fynncloud")
        #expect(parsed.password == base64Pass)

        let stack = StackSpec(
            domain: "cloud.example.com",
            volumes: StackVolumesSpec(
                postgres: "fynncloud-infrastructure_postgres_data",
                serverStorage: "fynncloud-infrastructure_server_storage"
            )
        )
        try stack.validate()

        // YAML round-trip preserves volume overrides
        let yaml = StackYamlCodec.encode(stack)
        let decoded = try StackYamlCodec.decode(yaml)
        #expect(decoded.volumes == stack.volumes)

        let secrets = ContainerPolicyEngine.CoreSecretsSnapshot(
            dbPassword: base64Pass,
            redisPassword: "hexredispassword",
            jwtSecret: "jwt-secret",
            encryptionKey: "enc-key",
            euroofficeJwtSecret: "office-jwt",
            livekitApiKey: "API123",
            livekitApiSecret: "lk-secret",
            aioHmacSecret: "hmac-secret"
        )

        let plans = ContainerPolicyEngine.buildCoreStackPlans(
            stack: stack,
            secrets: secrets,
            caddyfileHash: "h1",
            useSecretFilesVolume: true,
            extraServerEnv: [
                "STORAGE_S3_BUCKET": "bucket-1",
                "STORAGE_AWS_SECRET_ACCESS_KEY": "super-secret",
                "LD_PRELOAD": "/tmp/evil.so",
                "DATABASE_URL": "postgresql://attacker/db",
            ]
        )

        let dbPlan = try #require(plans.first { $0.id == "db" })
        let dbHostCfg = try #require((try dbPlan.decodedPayload())["HostConfig"] as? [String: Any])
        let dbBinds = try #require(dbHostCfg["Binds"] as? [String])
        #expect(dbBinds.contains("fynncloud-infrastructure_postgres_data:/var/lib/postgresql/data"))

        let srvPlan = try #require(plans.first { $0.id == "server" })
        let srvPayload = try srvPlan.decodedPayload()
        let srvEnv = try #require(srvPayload["Env"] as? [String])
        let srvHostCfg = try #require(srvPayload["HostConfig"] as? [String: Any])
        let srvBinds = try #require(srvHostCfg["Binds"] as? [String])

        #expect(srvBinds.contains("fynncloud-infrastructure_server_storage:/app/Storage"))
        #expect(srvEnv.contains("STORAGE_S3_BUCKET=bucket-1"))
        #expect(srvEnv.contains("STORAGE_AWS_SECRET_ACCESS_KEY_FILE=/run/secrets/extra_storage_aws_secret_access_key"))
        #expect(!srvEnv.contains(where: { $0.contains("super-secret") }))
        #expect(!srvEnv.contains(where: { $0.hasPrefix("LD_PRELOAD=") }))
        #expect(!srvEnv.contains(where: { $0.hasPrefix("DATABASE_URL=") }))
    }

    @Test("SecretsManager marks migrated setup as claimed and persists extra server env with 0600 permissions")
    func secretsManagerMigrationHelpers() async throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("fynncloud-migrate-test-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let secrets = SecretsManager(dataDirectory: tmpDir.path)
        try await secrets.markSetupClaimed()
        #expect(await secrets.isSetupClaimed() == true)
        #expect(await secrets.isSetupTokenRequired() == false)

        try await secrets.writeServerExtraEnv(["STORAGE_S3_BUCKET": "my-bucket"])
        #expect(await secrets.readServerExtraEnv() == ["STORAGE_S3_BUCKET": "my-bucket"])

        let audit = await secrets.auditPermissions()
        #expect(audit.allSecure == true)
    }

    @Test("Rotates weak (<32-byte) AUTH_JWT_SECRET during migration instead of causing server boot crash")
    func rotatesWeakJwtSecretDuringMigration() throws {
        let state = try ComposeMigrator.resolveDiscoveredState(
            containers: [:],
            dotEnv: [
                "DB_PASSWORD": "db-password-value",
                "SECURITY_ENCRYPTION_KEY": "encryption-key-at-least-32-bytes-long-value",
                "JWT_SECRET": "short-dev-key",
            ],
            composeProjectOverride: "fynncloud-infrastructure"
        )
        #expect(state.jwtSecret == nil)
        #expect(state.warnings.contains(where: { $0.contains("AUTH_JWT_SECRET") }))
    }

    @Test("Extracts PostgreSQL major version from pgvector and postgres image tags")
    func extractsPostgresMajorVersion() {
        #expect(ComposeMigrator.extractPostgresMajorVersion(from: "pgvector/pgvector:0.8.0-pg16") == 16)
        #expect(ComposeMigrator.extractPostgresMajorVersion(from: "pgvector/pgvector:0.8.0-pg16@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef") == 16)
        #expect(ComposeMigrator.extractPostgresMajorVersion(from: "pgvector/pgvector:pg17") == 17)
        #expect(ComposeMigrator.extractPostgresMajorVersion(from: "postgres:15-alpine") == 15)
        #expect(ComposeMigrator.extractPostgresMajorVersion(from: "postgres:16.4-bookworm") == 16)
        #expect(ComposeMigrator.extractPostgresMajorVersion(from: "postgres:latest") == nil)
        #expect(ComposeMigrator.extractPostgresMajorVersion(from: "pgvector/pgvector:0.8.0") == nil)
    }

    @Test("Updates migrated containers to verified AIO release by default while protecting incompatible DB major versions")
    func resolvesTargetImagesFromVerifiedRelease() throws {
        let digest = String(repeating: "a", count: 64)
        let manifest = AIOReleaseManifest(
            version: "2026.12.03",
            channel: .stable,
            publishedAt: "2026-12-03T00:00:00Z",
            releaseNotes: "Latest release",
            images: [
                "aio": "ghcr.io/fynncloudproject/aio:1.1.0@sha256:\(digest)",
                "server": "ghcr.io/fynncloudproject/server:1.1.0@sha256:\(digest)",
                "web": "ghcr.io/fynncloudproject/web:1.1.0@sha256:\(digest)",
                "proxy": "caddy:2.11.9-alpine@sha256:\(digest)",
                "db": "pgvector/pgvector:0.8.0-pg16@sha256:\(digest)",
                "redis": "redis:7.4.1-alpine@sha256:\(digest)",
                "eurooffice": "ghcr.io/euro-office/documentserver:v9.3.8@sha256:\(digest)",
            ]
        )

        func makeState(dbImage: String) throws -> ComposeMigrator.DiscoveredState {
            let db = DockerContainerDetails(
                id: "db1",
                name: "fynncloud-db",
                configImage: dbImage,
                running: true,
                env: ["POSTGRES_DB=fynncloud", "POSTGRES_USER=fynncloud", "POSTGRES_PASSWORD=db-password"],
                cmd: [],
                labels: ["com.docker.compose.project": "fynncloud"],
                mounts: [
                    DockerMountInfo(type: "volume", name: "fynncloud_postgres_data", source: "/var/lib/docker/volumes/fynncloud_postgres_data/_data", destination: "/var/lib/postgresql/data")
                ],
                portBindings: [:]
            )
            let server = DockerContainerDetails(
                id: "srv1",
                name: "fynncloud-server",
                configImage: "ghcr.io/fynncloudproject/server:0.9.0",
                running: true,
                env: [
                    "SECURITY_ENCRYPTION_KEY=enc-key-value-at-least-32-bytes-long",
                    "AUTH_JWT_SECRET=jwt-secret-value-at-least-32-bytes-long",
                    "APP_FRONTEND_URL=https://cloud.example.com",
                ],
                cmd: [],
                labels: ["com.docker.compose.project": "fynncloud"],
                mounts: [],
                portBindings: [:]
            )
            let web = DockerContainerDetails(
                id: "web1",
                name: "fynncloud-web",
                configImage: "ghcr.io/fynncloudproject/web:0.9.0",
                running: true,
                env: [],
                cmd: [],
                labels: ["com.docker.compose.project": "fynncloud"],
                mounts: [],
                portBindings: [:]
            )
            return try ComposeMigrator.resolveDiscoveredState(
                containers: ["db": db, "server": server, "web": web],
                dotEnv: [:],
                composeProjectOverride: nil
            )
        }

        // Standard PG16 stack updates all components (including db & aio) to the signed release.
        let pg16State = try makeState(dbImage: "pgvector/pgvector:0.8.0-pg16")
        let upgraded = ComposeMigrator.resolveTargetImages(
            discovered: pg16State,
            releaseManifest: manifest,
            keepExistingImages: false
        )
        #expect(upgraded.version == "2026.12.03")
        #expect(upgraded.images["server"] == manifest.images["server"])
        #expect(upgraded.images["web"] == manifest.images["web"])
        #expect(upgraded.images["db"] == manifest.images["db"])
        #expect(upgraded.images["aio"] == manifest.images["aio"])
        #expect(upgraded.warnings.isEmpty)

        // Incompatible PG15 stack still updates server/web/redis/proxy, but keeps existing PG15 DB image with a warning.
        let pg15State = try makeState(dbImage: "pgvector/pgvector:0.8.0-pg15")
        let guarded = ComposeMigrator.resolveTargetImages(
            discovered: pg15State,
            releaseManifest: manifest,
            keepExistingImages: false
        )
        #expect(guarded.version == "2026.12.03")
        #expect(guarded.images["server"] == manifest.images["server"])
        #expect(guarded.images["web"] == manifest.images["web"])
        #expect(guarded.images["db"] == "pgvector/pgvector:0.8.0-pg15")
        #expect(guarded.warnings.contains(where: { $0.contains("PostgreSQL 15") }))

        // --keep-images keeps old Compose tags without adopting manifest images.
        let kept = ComposeMigrator.resolveTargetImages(
            discovered: pg16State,
            releaseManifest: manifest,
            keepExistingImages: true
        )
        #expect(kept.version == StackSpec().version)
        #expect(kept.images["server"] == "ghcr.io/fynncloudproject/server:0.9.0")
        #expect(kept.images["web"] == "ghcr.io/fynncloudproject/web:0.9.0")
        #expect(kept.images["db"] == "pgvector/pgvector:0.8.0-pg16")
    }
}
