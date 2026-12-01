import Foundation
import Testing
import Vapor
@testable import FynnCloudAIOCore

@Suite("Stack Configuration")
struct StackConfigTests {
    @Test("YAML codec round-trips behind_proxy, components, and pinned digests")
    func yamlRoundTrip() throws {
        let original = StackSpec(
            version: "1.4.2",
            channel: .beta,
            domain: "cloud.example.com",
            ingress: .behindExistingProxy(
                bindAddress: "127.0.0.1",
                httpPort: 11000,
                trustedProxies: ["127.0.0.1/32", "172.18.0.0/16"]
            ),
            components: .init(
                eurooffice: .init(enabled: true, domain: "office.example.com"),
                livekit: .init(
                    enabled: true,
                    domain: "rtc.example.com",
                    udpPort: 7882,
                    tcpPort: 7881,
                    turnEnabled: true,
                    turnUdpPort: 3478,
                    externalIP: "203.0.113.10"
                )
            ),
            maintenanceMode: true,
            maxBodySizeMB: 250,
            appsAllowedRegistries: ["ghcr.io", "registry.fynncloud.ch"],
            backup: .init(
                enabled: true,
                schedule: "15 2 * * *",
                targetType: .s3,
                repository: "s3:https://s3.eu-central-1.amazonaws.com/fc-backups",
                retention: .init(keepDaily: 14, keepWeekly: 8, keepMonthly: 12)
            ),
            pinnedImages: [
                "server": "ghcr.io/fynncloudproject/server:1.4.2@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "web": "ghcr.io/fynncloudproject/web:1.4.2@sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
            ]
        )

        let yaml = StackYamlCodec.encode(original)
        let decoded = try StackYamlCodec.decode(yaml)
        #expect(decoded == original)
        #expect(StackSpec().version == "0.0.0")
        #expect(UpdateManager.compareVersions("2026.12.01", StackSpec().version) == 1)
    }

    @Test("LiveKit routes on /livekit subpath by default and dedicated host when overridden")
    func liveKitRouting() {
        let defaultStack = StackSpec(
            domain: "cloud.example.com",
            components: .init(livekit: .init(enabled: true, domain: nil))
        )
        #expect(defaultStack.liveKitCustomDomain == nil)
        #expect(defaultStack.resolvedLiveKitURL == "wss://cloud.example.com/livekit")
        let (defaultCaddy, _) = CaddyfileGenerator.generate(for: defaultStack)
        #expect(defaultCaddy.contains("handle_path /livekit*"))
        #expect(defaultCaddy.contains("reverse_proxy fynncloud-livekit:7880"))

        let (lkYaml, _) = ContainerPolicyEngine.generateLiveKitConfig(
            stack: defaultStack,
            apiKey: "APIabc123",
            apiSecret: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        )
        #expect(lkYaml.contains("udp_port: 7882"))
        #expect(lkYaml.contains("tcp_port: 7881"))
        #expect(lkYaml.contains("use_external_ip: true"))
        #expect(!lkYaml.contains("force_tcp: true"))
        #expect(lkYaml.contains("udp_port: 3478"))
        #expect(lkYaml.contains("domain: \"cloud.example.com\""))
        #expect(lkYaml.contains("APIabc123:"))
        #expect(StackSpec.defaultImages["livekit"] == "livekit/livekit-server:v1.13.11")

        let localStack = StackSpec(
            domain: "localhost",
            components: .init(livekit: .init(enabled: true, domain: nil))
        )
        let (localLkYaml, _) = ContainerPolicyEngine.generateLiveKitConfig(
            stack: localStack,
            apiKey: "APIabc123",
            apiSecret: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        )
        #expect(localLkYaml.contains("force_tcp: true"))
        #expect(localLkYaml.contains("node_ip: \"127.0.0.1\""))

        let customStack = StackSpec(
            domain: "cloud.example.com",
            components: .init(livekit: .init(enabled: true, domain: "rtc.example.com"))
        )
        #expect(customStack.liveKitCustomDomain == "rtc.example.com")
        #expect(customStack.resolvedLiveKitURL == "wss://rtc.example.com")
        let (customCaddy, _) = CaddyfileGenerator.generate(for: customStack)
        #expect(customCaddy.contains("rtc.example.com {"))
        #expect(!customCaddy.contains("handle_path /livekit*"))
    }

    @Test("EuroOffice routes on /eurooffice subpath by default and dedicated host when overridden")
    func euroOfficeRouting() {
        let defaultStack = StackSpec(
            domain: "cloud.example.com",
            components: .init(eurooffice: .init(enabled: true, domain: nil))
        )
        #expect(defaultStack.euroOfficeCustomDomain == nil)
        #expect(defaultStack.resolvedEuroOfficeURL == "https://cloud.example.com/eurooffice")
        let (defaultCaddy, _) = CaddyfileGenerator.generate(for: defaultStack)
        #expect(defaultCaddy.contains("handle_path /eurooffice*"))
        #expect(defaultCaddy.contains("header_up X-Forwarded-Prefix /eurooffice"))
        #expect(!defaultCaddy.contains("office.cloud.example.com"))

        let customStack = StackSpec(
            domain: "cloud.example.com",
            components: .init(eurooffice: .init(enabled: true, domain: "docs.example.com"))
        )
        #expect(customStack.euroOfficeCustomDomain == "docs.example.com")
        #expect(customStack.resolvedEuroOfficeURL == "https://docs.example.com")
        let (customCaddy, _) = CaddyfileGenerator.generate(for: customStack)
        #expect(customCaddy.contains("docs.example.com {"))
        #expect(!customCaddy.contains("handle_path /eurooffice*"))
    }

    @Test("YAML, Caddyfile, and LiveKit config injection payloads are rejected or neutralized")
    func configInjectionDefenses() throws {
        let malicious = StackSpec(
            domain: "cloud.example.com",
            components: .init(
                eurooffice: .init(enabled: true, domain: "office.example.com\ndomain: evil.com\n#")
            )
        )
        let encoded = StackYamlCodec.encode(malicious)
        let decoded = try StackYamlCodec.decode(encoded)
        #expect(decoded.domain == "cloud.example.com")
        #expect(decoded.components.eurooffice.domain == "office.example.com\ndomain: evil.com\n#")

        #expect(throws: Abort.self) {
            try malicious.validate()
        }

        let wildcardSpec = StackSpec(
            domain: "cloud.example.com",
            components: .init(eurooffice: .init(enabled: true, domain: "* evil.com"))
        )
        #expect(throws: Abort.self) {
            try wildcardSpec.validate()
        }

        let (caddy, _) = CaddyfileGenerator.generate(for: malicious)
        #expect(caddy.contains("admin off"))
        #expect(!caddy.contains("admin localhost:2019"))
        #expect(!caddy.contains("evil.com"))

        let badIPStack = StackSpec(
            domain: "cloud.example.com",
            components: .init(livekit: .init(enabled: true, externalIP: "1.2.3.4\"\nkeys:\n  evil: \"secret"))
        )
        let (lkYaml, _) = ContainerPolicyEngine.generateLiveKitConfig(
            stack: badIPStack,
            apiKey: "APIvalid",
            apiSecret: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        )
        #expect(!lkYaml.contains("evil:"))
        #expect(lkYaml.contains("use_external_ip: true"))
    }
}
