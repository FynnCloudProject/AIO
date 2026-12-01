#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
import Foundation
import Vapor

public struct AIOSetupCommand: AsyncCommand {
    public struct Signature: CommandSignature {
        @Option(name: "domain", short: "d", help: "Public domain name (e.g. cloud.example.com or localhost)")
        var domain: String?

        @Flag(name: "behind-proxy", help: "Skip built-in Caddy TLS and expose HTTP on a local port for an existing reverse proxy")
        var behindProxy: Bool

        @Option(name: "http-port", help: "Host HTTP port (default 80 in Caddy mode, 11000 in --behind-proxy mode)")
        var httpPort: Int?

        @Option(name: "bind-address", help: "Host bind IP (default 127.0.0.1 in --behind-proxy mode, 0.0.0.0 in Caddy mode)")
        var bindAddress: String?

        @Option(name: "channel", help: "Release channel: stable or beta (default: stable)")
        var channel: String?

        @Flag(name: "enable-office", help: "Enable EuroOffice in-browser document editing (~1.5 GB RAM)")
        var enableOffice: Bool

        @Flag(name: "enable-livekit", help: "Enable LiveKit SFU for group calls & screen sharing (~256 MB RAM)")
        var enableLiveKit: Bool

        @Flag(name: "non-interactive", help: "Run without interactive terminal prompts")
        var nonInteractive: Bool

        public init() {}
    }

    public var help: String {
        "Run pre-flight checks, start the FynnCloud stack, and print the one-time setup URL."
    }

    private let store: StackStore
    private let secrets: SecretsManager
    private let docker: DockerEngineClient
    private let reconciler: StackReconciler
    private let updateManager: UpdateManager
    private let diagnostics: DiagnosticsService

    public init(
        store: StackStore,
        secrets: SecretsManager,
        docker: DockerEngineClient,
        reconciler: StackReconciler,
        updateManager: UpdateManager,
        diagnostics: DiagnosticsService
    ) {
        self.store = store
        self.secrets = secrets
        self.docker = docker
        self.reconciler = reconciler
        self.updateManager = updateManager
        self.diagnostics = diagnostics
    }

    public func run(using context: CommandContext, signature: Signature) async throws {
        let console = context.console
        let hasTTY = isatty(STDIN_FILENO) != 0
        let nonInteractive = signature.nonInteractive
            || (Environment.get("FYNNCLOUD_NON_INTERACTIVE") ?? "").lowercased() == "true"
            || !hasTTY

        console.print("")
        console.output("FynnCloud AIO Setup", style: .init(color: .cyan, isBold: true))

        if !hasTTY && !signature.nonInteractive && (Environment.get("FYNNCLOUD_NON_INTERACTIVE") ?? "").lowercased() != "true" {
            console.output("Non-interactive mode: using defaults.", style: .init(color: .brightBlack))
        }

        var chosenDomain = signature.domain ?? Environment.get("FYNNCLOUD_DOMAIN") ?? ""
        if chosenDomain.isEmpty {
            if nonInteractive {
                chosenDomain = "localhost"
            } else {
                console.output("Domain [localhost]: ", style: .init(color: .white, isBold: true), newLine: false)
                let input = console.input().trimmingCharacters(in: .whitespacesAndNewlines)
                chosenDomain = input.isEmpty ? "localhost" : input
            }
        }

        var useBehindProxy = signature.behindProxy
            || (Environment.get("FYNNCLOUD_BEHIND_PROXY") ?? "").lowercased() == "true"
        if !useBehindProxy && !nonInteractive {
            console.output("Behind an existing reverse proxy? [y/N]: ", style: .init(color: .white), newLine: false)
            let ans = console.input().trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            useBehindProxy = (ans == "y" || ans == "yes")
        }

        var chosenPort = signature.httpPort
            ?? Environment.get("FYNNCLOUD_HTTP_PORT").flatMap(Int.init)
            ?? (useBehindProxy ? 11000 : 80)

        if useBehindProxy && signature.httpPort == nil && !nonInteractive {
            console.output("Upstream HTTP port [11000]: ", style: .init(color: .white), newLine: false)
            let pInput = console.input().trimmingCharacters(in: .whitespacesAndNewlines)
            if let parsed = Int(pInput), (1...65535).contains(parsed) {
                chosenPort = parsed
            }
        }

        let wantOffice = signature.enableOffice
            || (Environment.get("FYNNCLOUD_ENABLE_OFFICE") ?? "").lowercased() == "true"
        let wantLiveKit = signature.enableLiveKit
            || (Environment.get("FYNNCLOUD_ENABLE_LIVEKIT") ?? "").lowercased() == "true"

        let bindAddr = signature.bindAddress ?? (useBehindProxy ? "127.0.0.1" : "0.0.0.0")
        guard StackInputValidator.isValidHostname(chosenDomain) else {
            console.output("  [x] Invalid domain '\(chosenDomain)'. Provide a valid hostname or IP address.", style: .init(color: .red))
            context.application.storage[AIOSetupAbortedKey.self] = true
            return
        }
        guard StackInputValidator.isValidBindAddress(bindAddr) else {
            console.output("  [x] Invalid bind address '\(bindAddr)'. Provide a valid IPv4 or IPv6 address.", style: .init(color: .red))
            context.application.storage[AIOSetupAbortedKey.self] = true
            return
        }
        guard (1...65535).contains(chosenPort) else {
            console.output("  [x] Invalid HTTP port '\(chosenPort)'. Must be between 1 and 65535.", style: .init(color: .red))
            context.application.storage[AIOSetupAbortedKey.self] = true
            return
        }

        let ingress: IngressSpec = useBehindProxy
            ? .behindExistingProxy(bindAddress: bindAddr, httpPort: chosenPort)
            : IngressSpec(mode: .caddy, bindAddress: bindAddr, httpPort: chosenPort, httpsPort: 443)

        var stack = try await store.loadOrDefault()
        let rawChannel = (signature.channel ?? Environment.get("FYNNCLOUD_CHANNEL"))?
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        let chosenChannel: ReleaseChannel
        if let rawChannel, !rawChannel.isEmpty {
            guard let parsed = ReleaseChannel(rawValue: rawChannel) else {
                console.output("  [x] Invalid release channel '\(rawChannel)'. Use 'stable' or 'beta'.", style: .init(color: .red))
                context.application.storage[AIOSetupAbortedKey.self] = true
                return
            }
            chosenChannel = parsed
        } else {
            chosenChannel = stack.channel
        }

        stack.channel = chosenChannel
        do {
            let manifest = try await updateManager.fetchVerifiedRelease(channel: chosenChannel)
            if UpdateManager.compareVersions(manifest.version, stack.version) >= 0 {
                stack.version = manifest.version
                for (comp, ref) in manifest.images {
                    stack.pinnedImages[comp] = ref
                }
                console.output("  ✓ Verified signed release \(manifest.version) (\(chosenChannel.rawValue))", style: .init(color: .green))
            }
        } catch let verifyError as ReleaseVerifier.VerificationError {
            console.output("  [✗] Release manifest verification failed: \(verifyError)", style: .init(color: .red))
            console.output("Setup aborted: refusing to install an unverified or tampered release manifest.", style: .init(color: .red, isBold: true))
            context.application.storage[AIOSetupAbortedKey.self] = true
            return
        } catch {
            console.output("  ! Could not fetch signed release feed (\(chosenChannel.rawValue)); using built-in default images.", style: .init(color: .yellow))
        }

        stack.domain = chosenDomain
        stack.ingress = ingress
        stack.components.eurooffice.enabled = wantOffice
        stack.components.livekit.enabled = wantLiveKit
        try await store.save(stack, reason: "initial-setup")
        try await secrets.ensureInitialized()

        console.print("")
        let report = try await diagnostics.runDiagnostics()
        let preflightChecks = report.checks.filter { $0.id != "container_health" && $0.id != "backup_health" }
        let issues = preflightChecks.filter { $0.status != "pass" }
        let hasFailure = issues.contains { $0.status == "fail" }
        if issues.isEmpty {
            console.output("  ✓ Pre-flight checks passed (\(preflightChecks.count)/\(preflightChecks.count))", style: .init(color: .green))
        } else {
            let passedCount = preflightChecks.count - issues.count
            console.output("  ✓ \(passedCount)/\(preflightChecks.count) pre-flight checks passed", style: .init(color: .brightBlack))
            for check in issues {
                let symbol = check.status == "warn" ? "!" : "✗"
                let color: ConsoleColor = check.status == "warn" ? .yellow : .red
                console.output("  [\(symbol)] \(check.title): \(check.summary)", style: .init(color: color))
                if let fix = check.remediation {
                    console.output("      Fix: \(fix)", style: .init(color: .yellow))
                }
            }
        }

        guard !hasFailure, await docker.ping() else {
            if !hasFailure {
                console.output("  [✗] Docker Engine is unreachable.", style: .init(color: .red))
            }
            console.print("")
            console.output("Setup aborted: fix the error(s) above and re-run setup.", style: .init(color: .red, isBold: true))
            console.print("")
            context.application.storage[AIOSetupAbortedKey.self] = true
            return
        }

        console.output("Starting stack...", style: .init(color: .cyan))
        _ = try await reconciler.reconcile { message in
            console.output("  • \(message)", style: .init(color: .brightBlack))
        }
        console.output("  • Waiting for core services to become healthy...", style: .init(color: .brightBlack))
        do {
            try await reconciler.waitForCoreHealthy(timeoutSeconds: 60)
            console.output("  ✓ Core stack running and healthy", style: .init(color: .green))
        } catch {
            console.output("  ! Core stack started, still warming up (check 'docker logs fynncloud-server' if /setup isn't ready in a few seconds)", style: .init(color: .yellow))
        }

        let supervisorDefaultImage = stack.pinnedImages["aio"] ?? UpdateManager.defaultSupervisorImage(for: stack.channel)
        let supervisorOutcome = try await reconciler.ensureSupervisorContainerRunning(defaultImage: supervisorDefaultImage)
        switch supervisorOutcome {
        case .alreadyRunning:
            console.output("  ✓ Supervisor 'fynncloud-aio' running", style: .init(color: .green))
        case .startedExisting:
            console.output("  ✓ Supervisor 'fynncloud-aio' started", style: .init(color: .green))
        case let .replacedAndStarted(image):
            console.output("  ✓ Supervisor 'fynncloud-aio' updated (\(image))", style: .init(color: .green))
        case let .handoffScheduled(image):
            console.output("  ✓ Supervisor 'fynncloud-aio' handoff scheduled (\(image))", style: .init(color: .green))
        case let .createdAndStarted(image, hadPersistentDataMount):
            console.output("  ✓ Supervisor 'fynncloud-aio' started (\(image))", style: .init(color: .green))
            if !hadPersistentDataMount {
                console.output("  ! Warning: /data not mounted; mount '-v fynncloud_aio_data:/data' to persist state.", style: .init(color: .yellow))
            }
        case .currentContainerIsPID1Supervisor:
            console.output("  ! Container will exit after setup (--name fynncloud-aio set); omit it to keep supervisor running.", style: .init(color: .yellow))
        }

        if useBehindProxy {
            let snippets = CaddyfileGenerator.generateExternalProxySnippets(for: stack)
            console.print("")
            console.output("Caddy reverse proxy config:", style: .init(color: .magenta, isBold: true))
            console.print(snippets.caddy)
        }

        let token = try await secrets.issueSetupToken(ttlSeconds: 1800)
        let setupURL = "\(stack.publicFrontendURL)/setup#token=\(token)"

        console.print("")
        console.output("Setup URL (valid 30m, single-use):", style: .init(color: .green, isBold: true))
        console.output("  \(setupURL)", style: .init(color: .white, isBold: true))
        if let qr = TerminalQRCode.renderUnicode(setupURL) {
            console.print("")
            console.print(qr)
        }
        console.print("")
    }
}
