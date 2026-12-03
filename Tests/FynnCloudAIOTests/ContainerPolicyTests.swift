import Foundation
import Testing
import Vapor
@testable import FynnCloudAIOCore

@Suite("Container Policy")
struct ContainerPolicyTests {
    @Test("Rejects unpinned images, disallowed registries, root UID, and invalid internal URLs")
    func rejectsUnsafeAppSpecs() {
        let cases: [(AIOAppDeployRequest, [String])] = [
            (
                AIOAppDeployRequest(
                    spec: .init(id: "talk", version: "1.0.0", image: "ghcr.io/org/talk:latest"),
                    appSecret: "secret",
                    databaseConnectionURI: nil,
                    internalAPIURL: "http://fynncloud-server:8080"
                ),
                []
            ),
            (
                AIOAppDeployRequest(
                    spec: .init(id: "talk", version: "1.0.0", image: "evil.example.com/org/talk:1.0.0"),
                    appSecret: "secret",
                    databaseConnectionURI: nil,
                    internalAPIURL: "http://fynncloud-server:8080"
                ),
                ["ghcr.io"]
            ),
            (
                AIOAppDeployRequest(
                    spec: .init(id: "talk", version: "1.0.0", image: "ghcr.io/org/talk:1.0.0", user: "0:0"),
                    appSecret: "secret",
                    databaseConnectionURI: nil,
                    internalAPIURL: "http://fynncloud-server:8080"
                ),
                []
            ),
            (
                AIOAppDeployRequest(
                    spec: .init(id: "talk", version: "1.0.0", image: "ghcr.io/org/talk:1.0.0"),
                    appSecret: "secret",
                    databaseConnectionURI: nil,
                    internalAPIURL: "http://169.254.169.254/latest/meta-data"
                ),
                []
            ),
        ]

        for (req, registries) in cases {
            #expect(throws: Abort.self) {
                _ = try ContainerPolicyEngine.buildAppContainerSpec(request: req, allowedRegistries: registries)
            }
        }
    }

    @Test("Enforces app sandbox defaults, mount prefix blocking, resource clamping, and shared apps network")
    func enforcesAppSandboxInvariants() throws {
        #expect(ContainerPolicyEngine.sanitizedMountPath("/etc/cron.d") == "/data")
        #expect(ContainerPolicyEngine.sanitizedMountPath("/usr/local/bin") == "/data")
        #expect(ContainerPolicyEngine.sanitizedMountPath("/var/run/secrets") == "/data")
        #expect(ContainerPolicyEngine.sanitizedMountPath("///etc//passwd") == "/data")
        #expect(ContainerPolicyEngine.sanitizedMountPath("/app/uploads") == "/app/uploads")
        #expect(ContainerPolicyEngine.parseMemoryBytes("999999999999999GiB") == ContainerPolicyEngine.maxAppMemoryBytes)

        let extremeReq = AIOAppDeployRequest(
            spec: .init(
                id: "talk",
                version: "1.0.0",
                image: "ghcr.io/org/talk:1.0.0",
                readOnlyRootfs: false,
                resources: .init(memory: "9999999999999GiB", cpu: .infinity)
            ),
            appSecret: "secret",
            databaseConnectionURI: nil,
            internalAPIURL: "http://fynncloud-server:8080",
            bindLoopbackForHostDev: true
        )
        let builtExtreme = try ContainerPolicyEngine.buildAppContainerSpec(request: extremeReq, allowedRegistries: [])
        let extremePayload = try builtExtreme.decodedPayload()
        let extremeHost = (extremePayload["HostConfig"] as? [String: Any]) ?? [:]
        #expect((extremePayload["User"] as? String) == ContainerPolicyEngine.defaultAppUser)
        #expect((extremeHost["ReadonlyRootfs"] as? Bool) == true)
        #expect(extremeHost["PortBindings"] == nil)
        #expect((extremeHost["Memory"] as? Int64) == ContainerPolicyEngine.maxAppMemoryBytes)
        #expect((extremeHost["MemorySwap"] as? Int64) == ContainerPolicyEngine.maxAppMemoryBytes)

        let validReq = AIOAppDeployRequest(
            spec: .init(
                id: "talk",
                version: "1.2.0",
                image: "ghcr.io/fynncloudproject/app-talk:1.2.0",
                port: 3090,
                env: [
                    "LD_PRELOAD": "/tmp/evil.so",
                    "FYNNCLOUD_APP_SECRET": "spoofed",
                    "FYNNCLOUD_CUSTOM_SPOOF": "nope",
                    "HTTP_PROXY": "http://attacker:8080",
                    "PATH": "/tmp/evil",
                    "CUSTOM_FEATURE": "enabled",
                ],
                user: "1000:1000",
                readOnlyRootfs: true,
                resources: .init(memory: "999GiB", cpu: 32.0),
                storage: .init(volumeRequired: true, mountPath: "/etc/cron.d"),
                hasWebhookSubscriptions: true
            ),
            appSecret: "real-secret",
            databaseConnectionURI: "postgresql://app_talk_user:pw@fynncloud-db:5432/fynncloud",
            internalAPIURL: "http://fynncloud-server:8080"
        )

        let built = try ContainerPolicyEngine.buildAppContainerSpec(request: validReq, allowedRegistries: ["ghcr.io"])
        #expect(built.containerName == "fynncloud-app-talk")
        #expect(built.volumeName == "fynncloud-app-data-talk")
        #expect(built.networkName == "fynncloud-apps-network")
        #expect(built.requiresDatabase == true)
        #expect(ContainerPolicyEngine.isLegacyPerAppNetwork("fynncloud-app-net-talk") == true)
        #expect(ContainerPolicyEngine.isLegacyPerAppNetwork("fynncloud-apps-network-talk") == true)
        #expect(ContainerPolicyEngine.isLegacyPerAppNetwork("fynncloud-apps-network") == false)

        let decodedPayload = try built.decodedPayload()
        let env = (decodedPayload["Env"] as? [String]) ?? []
        #expect(!env.contains(where: { $0.hasPrefix("LD_PRELOAD=") }))
        #expect(!env.contains(where: { $0.hasPrefix("FYNNCLOUD_CUSTOM_SPOOF=") }))
        #expect(!env.contains(where: { $0.hasPrefix("HTTP_PROXY=") }))
        #expect(!env.contains(where: { $0.hasPrefix("PATH=") }))
        #expect(env.contains("FYNNCLOUD_APP_SECRET=real-secret"))
        #expect(!env.contains(where: { $0.hasPrefix("WEBHOOK_SECRET=") }))
        #expect(env.contains("CUSTOM_FEATURE=enabled"))
        #expect(env.contains("STORAGE_PATH=/data"))

        let hostConfig = (decodedPayload["HostConfig"] as? [String: Any]) ?? [:]
        #expect((hostConfig["CapDrop"] as? [String]) == ["ALL"])
        #expect((hostConfig["CapAdd"] as? [String]) == [])
        #expect((hostConfig["Privileged"] as? Bool) == false)
        #expect((hostConfig["SecurityOpt"] as? [String]) == ["no-new-privileges:true"])
        #expect((hostConfig["ReadonlyRootfs"] as? Bool) == true)
        #expect((hostConfig["Memory"] as? Int64) == ContainerPolicyEngine.maxAppMemoryBytes)
        #expect((hostConfig["MemorySwap"] as? Int64) == ContainerPolicyEngine.maxAppMemoryBytes)
        #expect((hostConfig["NanoCPUs"] as? Int64) == ContainerPolicyEngine.maxAppNanoCPUs)
        #expect((hostConfig["Binds"] as? [String]) == ["fynncloud-app-data-talk:/data"])
        #expect(hostConfig["LogConfig"] != nil)
    }

    @Test("Core stack isolates DB and Redis on backend network and passes secrets via files")
    func coreNetworkSegmentationAndSecretFiles() {
        let stack = StackSpec(
            domain: "cloud.example.com",
            ingress: .behindExistingProxy(httpPort: 11000),
            components: .init(eurooffice: .init(enabled: true), livekit: .init(enabled: true))
        )
        let secrets = ContainerPolicyEngine.CoreSecretsSnapshot(
            dbPassword: "dbp",
            redisPassword: "rp",
            jwtSecret: "jwt",
            encryptionKey: "enc",
            euroofficeJwtSecret: "doc",
            livekitApiKey: "APIkey123",
            livekitApiSecret: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            aioHmacSecret: "hmac"
        )
        let (caddyfile, caddyHash) = CaddyfileGenerator.generate(for: stack)
        #expect(caddyfile.contains("admin off"))
        #expect(caddyfile.contains("@unknown_host not host"))

        let plans = ContainerPolicyEngine.buildCoreStackPlans(stack: stack, secrets: secrets, caddyfileHash: caddyHash)
        let byId = Dictionary(uniqueKeysWithValues: plans.map { ($0.id, $0) })

        #expect(byId["redis"]?.primaryNetwork == "fynncloud-backend")
        #expect(byId["redis"]?.additionalNetworks == [])
        let redisCmd = ((try? byId["redis"]?.decodedPayload())?["Cmd"] as? [String]) ?? []
        #expect(!redisCmd.contains("rp"))
        #expect(redisCmd == ["redis-server", "/etc/redis/redis.conf"])

        #expect(byId["db"]?.primaryNetwork == "fynncloud-backend")
        #expect(byId["db"]?.additionalNetworks == ["fynncloud-apps-network"])
        let dbEnv = ((try? byId["db"]?.decodedPayload())?["Env"] as? [String]) ?? []
        #expect(dbEnv.contains("POSTGRES_PASSWORD_FILE=/run/secrets/db_password"))
        #expect(!dbEnv.contains(where: { $0.hasPrefix("POSTGRES_PASSWORD=") }))

        #expect(byId["server"]?.primaryNetwork == "fynncloud-backend")
        #expect(byId["server"]?.additionalNetworks == ["fynncloud-frontend", "fynncloud-apps-network"])

        #expect(byId["web"]?.primaryNetwork == "fynncloud-frontend")
        #expect(byId["web"]?.additionalNetworks == [])
        #expect(byId["proxy"]?.primaryNetwork == "fynncloud-frontend")
        #expect(byId["eurooffice"]?.primaryNetwork == "fynncloud-frontend")
        #expect(byId["livekit"]?.primaryNetwork == "fynncloud-frontend")
        #expect(byId["livekit"]?.additionalNetworks == [])

        let proxyHostCfg = (try? byId["proxy"]?.decodedPayload())?["HostConfig"] as? [String: Any]
        #expect((proxyHostCfg?["CapDrop"] as? [String]) == ["ALL"])
        #expect((proxyHostCfg?["CapAdd"] as? [String]) == [])

        let serverEnv = ((try? byId["server"]?.decodedPayload())?["Env"] as? [String]) ?? []
        #expect(!serverEnv.contains(where: { $0.hasPrefix("LIVEKIT_") }))
        #expect(serverEnv.contains("DATABASE_URL_FILE=/run/secrets/database_url"))
        #expect(serverEnv.contains("REDIS_URL_FILE=/run/secrets/redis_url"))
        #expect(!serverEnv.contains(where: { $0.hasPrefix("DATABASE_URL=") }))
        #expect(!serverEnv.contains(where: { $0.hasPrefix("REDIS_URL=") }))
    }
}
