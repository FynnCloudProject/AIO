#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
import Foundation
import Vapor

public struct AIOMigrateCommand: AsyncCommand {
    public struct Signature: CommandSignature {
        @Option(name: "env-file", help: "Optional path to Compose .env file (auto-reads /migrate/.env if mounted)")
        var envFile: String?

        @Option(name: "compose-project", help: "Compose project name used to prefix volumes (auto-detected from containers)")
        var composeProject: String?

        @Option(name: "domain", short: "d", help: "Public domain override (auto-detected from APP_FRONTEND_URL)")
        var domain: String?

        @Flag(name: "caddy", help: "Switch to AIO's built-in Caddy HTTPS (ports 80/443)")
        var caddy: Bool

        @Flag(name: "behind-proxy", help: "Keep using an existing external reverse proxy in front of AIO")
        var behindProxy: Bool

        @Option(name: "http-port", help: "Host HTTP port (defaults to detected Compose PROXY_PORT in --behind-proxy mode, or 80 in Caddy mode)")
        var httpPort: Int?

        @Option(name: "bind-address", help: "Host bind IP (defaults to detected bind address or 127.0.0.1 in --behind-proxy mode)")
        var bindAddress: String?

        @Option(name: "channel", help: "Release channel: stable or beta (default: stable)")
        var channel: String?

        @Flag(name: "reuse-volumes", help: "Mount existing Compose volumes directly in-place instead of copying data (zero extra disk space)")
        var reuseVolumes: Bool

        @Flag(name: "keep-images", help: "Keep existing Compose container image tags instead of updating to the latest AIO release")
        var keepImages: Bool

        @Flag(name: "use-default-images", help: "Deprecated (now default): update containers to the latest AIO release images")
        var useDefaultImages: Bool

        @Flag(name: "dry-run", help: "Inspect and print the migration plan without stopping containers or modifying anything")
        var dryRun: Bool

        @Flag(name: "yes", short: "y", help: "Skip interactive confirmation prompts")
        var yes: Bool

        @Flag(name: "force", help: "Overwrite an existing AIO configuration or non-empty target volumes")
        var force: Bool

        public init() {}
    }

    public var help: String {
        "Migrate an existing FynnCloud-Infrastructure Docker Compose installation to FynnCloud AIO."
    }

    private let store: StackStore
    private let secrets: SecretsManager
    private let docker: DockerEngineClient
    private let reconciler: StackReconciler
    private let updateManager: UpdateManager

    public init(
        store: StackStore,
        secrets: SecretsManager,
        docker: DockerEngineClient,
        reconciler: StackReconciler,
        updateManager: UpdateManager
    ) {
        self.store = store
        self.secrets = secrets
        self.docker = docker
        self.reconciler = reconciler
        self.updateManager = updateManager
    }

    public func run(using context: CommandContext, signature: Signature) async throws {
        let console = context.console
        let hasTTY = isatty(STDIN_FILENO) != 0
        let nonInteractive = signature.yes
            || (Environment.get("FYNNCLOUD_NON_INTERACTIVE") ?? "").lowercased() == "true"
            || !hasTTY

        console.print("")
        console.output("FynnCloud Compose -> AIO Migration", style: .init(color: .cyan, isBold: true))

        if signature.caddy && signature.behindProxy {
            abortMigration("Cannot pass both --caddy and --behind-proxy.", context: context, console: console)
            return
        }
        if signature.keepImages && signature.useDefaultImages {
            abortMigration("Cannot pass both --keep-images and --use-default-images.", context: context, console: console)
            return
        }

        let rawChannel = (signature.channel ?? Environment.get("FYNNCLOUD_CHANNEL"))?
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        let chosenChannel: ReleaseChannel
        if let rawChannel, !rawChannel.isEmpty {
            guard let parsed = ReleaseChannel(rawValue: rawChannel) else {
                abortMigration("Invalid release channel '\(rawChannel)'. Use 'stable' or 'beta'.", context: context, console: console)
                return
            }
            chosenChannel = parsed
        } else {
            chosenChannel = .stable
        }

        // 1. Prevent accidental overwrite of an already-initialized AIO stack.
        if !signature.force, await store.exists, await secrets.isSetupClaimed() {
            abortMigration(
                "An existing FynnCloud AIO stack is already configured in \(store.dataDirectory). Pass --force to overwrite.",
                context: context,
                console: console
            )
            return
        }

        // 2. Read-only discovery phase (live Compose stack remains completely untouched).
        let discovered: ComposeMigrator.DiscoveredState
        do {
            discovered = try await ComposeMigrator.discoverFromDocker(
                docker: docker,
                envFilePath: signature.envFile,
                composeProjectOverride: signature.composeProject,
                force: signature.force
            )
        } catch {
            abortMigration("\(error)", context: context, console: console)
            return
        }

        // 2b. Resolve target AIO release manifest & latest container images (unless --keep-images is set).
        var verifiedRelease: AIOReleaseManifest? = nil
        var releaseWarnings: [String] = []
        if !signature.keepImages {
            do {
                let manifest = try await updateManager.fetchVerifiedRelease(channel: chosenChannel)
                verifiedRelease = manifest
                console.output("  ✓ Verified signed release \(manifest.version) (\(chosenChannel.rawValue))", style: .init(color: .green))
            } catch let verifyError as ReleaseVerifier.VerificationError {
                abortMigration("Release manifest verification failed: \(verifyError)", context: context, console: console)
                return
            } catch {
                releaseWarnings.append("Could not fetch signed release feed (\(chosenChannel.rawValue)); falling back to built-in default images.")
            }
        }

        // 3. Resolve domain & ingress mode.
        var chosenDomain = signature.domain?.trimmingCharacters(in: .whitespacesAndNewlines) ?? discovered.domain
        if signature.domain == nil && !nonInteractive && !signature.dryRun {
            console.output("Domain [\(chosenDomain)]: ", style: .init(color: .white, isBold: true), newLine: false)
            let input = console.input().trimmingCharacters(in: .whitespacesAndNewlines)
            if !input.isEmpty {
                chosenDomain = input
            }
        }
        guard StackInputValidator.isValidHostname(chosenDomain) else {
            abortMigration("Invalid domain '\(chosenDomain)'. Provide a valid hostname or IP address.", context: context, console: console)
            return
        }

        var useBehindProxy: Bool
        if signature.behindProxy {
            useBehindProxy = true
        } else if signature.caddy {
            useBehindProxy = false
        } else if !nonInteractive && !signature.dryRun {
            let defaultLabel = discovered.inferredBehindProxy ? "Y/n" : "y/N"
            console.output(
                "Keep existing external reverse proxy (--behind-proxy)? [\(defaultLabel)]: ",
                style: .init(color: .white),
                newLine: false
            )
            let ans = console.input().trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if ans.isEmpty {
                useBehindProxy = discovered.inferredBehindProxy
            } else {
                useBehindProxy = (ans == "y" || ans == "yes")
            }
        } else {
            useBehindProxy = discovered.inferredBehindProxy
        }

        var chosenPort = signature.httpPort
            ?? (useBehindProxy ? discovered.detectedProxyPort : 80)
        if useBehindProxy && signature.httpPort == nil && !nonInteractive && !signature.dryRun {
            console.output("Upstream HTTP port [\(chosenPort)]: ", style: .init(color: .white), newLine: false)
            let pInput = console.input().trimmingCharacters(in: .whitespacesAndNewlines)
            if let parsed = Int(pInput), (1...65535).contains(parsed) {
                chosenPort = parsed
            }
        }
        guard (1...65535).contains(chosenPort) else {
            abortMigration("Invalid HTTP port '\(chosenPort)'. Must be between 1 and 65535.", context: context, console: console)
            return
        }

        let bindAddr: String
        if let overrideBind = signature.bindAddress?.trimmingCharacters(in: .whitespacesAndNewlines), !overrideBind.isEmpty {
            bindAddr = overrideBind
        } else if useBehindProxy {
            bindAddr = discovered.detectedProxyBindAddress
        } else {
            bindAddr = "0.0.0.0"
        }
        guard StackInputValidator.isValidBindAddress(bindAddr) else {
            abortMigration("Invalid bind address '\(bindAddr)'.", context: context, console: console)
            return
        }

        let ingress: IngressSpec = useBehindProxy
            ? .behindExistingProxy(bindAddress: bindAddr, httpPort: chosenPort)
            : IngressSpec(mode: .caddy, bindAddress: bindAddr, httpPort: chosenPort, httpsPort: 443)

        let resolvedImages = ComposeMigrator.resolveTargetImages(
            discovered: discovered,
            releaseManifest: verifiedRelease,
            keepExistingImages: signature.keepImages
        )
        let pinnedImages = resolvedImages.images
        let targetVolumes = signature.reuseVolumes ? discovered.reusedVolumesSpec() : nil

        let targetStack = StackSpec(
            version: resolvedImages.version,
            channel: chosenChannel,
            domain: chosenDomain,
            ingress: ingress,
            components: ComponentsSpec(
                eurooffice: EuroOfficeComponentSpec(
                    enabled: discovered.euroofficeEnabled,
                    domain: discovered.euroofficeDomain
                ),
                livekit: LiveKitComponentSpec(enabled: false)
            ),
            maintenanceMode: false,
            maxBodySizeMB: discovered.maxBodySizeMB,
            appsAllowedRegistries: discovered.appsAllowedRegistries,
            backup: BackupSpec(),
            pinnedImages: pinnedImages,
            volumes: targetVolumes
        )
        do {
            try targetStack.validate()
        } catch {
            abortMigration("Generated stack configuration is invalid: \(error)", context: context, console: console)
            return
        }

        // 4. Print clear migration plan summary before making any changes.
        let runningComposeNames = ComposeMigrator.stopOrderContainerNames.filter { name in
            discovered.containers.values.contains { $0.name == name && $0.running }
        }
        let allComposeNamesPresent = ComposeMigrator.stopOrderContainerNames.filter { name in
            discovered.containers.values.contains { $0.name == name }
        }

        console.print("")
        console.output("Migration plan:", style: .init(color: .white, isBold: true))
        console.output("  • Compose project: \(discovered.composeProject ?? "(unprefixed / custom)")", style: .init(color: .brightBlack))
        console.output("  • Containers found: \(allComposeNamesPresent.isEmpty ? "none (.env only)" : allComposeNamesPresent.joined(separator: ", "))", style: .init(color: .brightBlack))
        console.output("  • Domain: \(targetStack.domain) (\(targetStack.publicFrontendURL))", style: .init(color: .brightBlack))
        if useBehindProxy {
            console.output("  • Ingress: behind_proxy on \(bindAddr):\(chosenPort)", style: .init(color: .brightBlack))
        } else {
            console.output("  • Ingress: built-in Caddy HTTPS on \(bindAddr):80 & 443", style: .init(color: .brightBlack))
        }
        console.output("  • EuroOffice: \(discovered.euroofficeEnabled ? "enabled" : "disabled")", style: .init(color: .brightBlack))
        var preservedSecrets = ["DB_PASSWORD", "SECURITY_ENCRYPTION_KEY"]
        if discovered.jwtSecret != nil { preservedSecrets.append("AUTH_JWT_SECRET") }
        if discovered.redisPassword != nil { preservedSecrets.append("REDIS_PASSWORD") }
        if discovered.euroofficeJwtSecret != nil { preservedSecrets.append("DOCS_JWT_SECRET") }
        console.output("  • Secrets preserved: \(preservedSecrets.joined(separator: ", "))", style: .init(color: .brightBlack))
        if !discovered.extraServerEnv.isEmpty {
            let keys = discovered.extraServerEnv.keys.sorted().joined(separator: ", ")
            console.output("  • Extra server env preserved: \(keys)", style: .init(color: .brightBlack))
        }
        let releaseLabel: String = {
            if signature.keepImages {
                return "keeping existing Compose images (\(chosenChannel.rawValue))"
            }
            if let manifest = verifiedRelease {
                return "\(manifest.version) (\(chosenChannel.rawValue), signed)"
            }
            return "built-in AIO defaults (\(chosenChannel.rawValue))"
        }()
        console.output("  • Release: \(releaseLabel)", style: .init(color: .brightBlack))

        var imageKeysToDisplay = ["server", "web", "db", "redis", "proxy"]
        if discovered.euroofficeEnabled {
            imageKeysToDisplay.append("eurooffice")
        }
        console.output("  • Images:", style: .init(color: .brightBlack))
        for key in imageKeysToDisplay {
            let target = pinnedImages[key] ?? ""
            let previous = discovered.containers[key]?.configImage.trimmingCharacters(in: .whitespacesAndNewlines)
            if let previous, !previous.isEmpty, previous != target {
                console.output("      - \(key): \(Self.shortImageDisplay(previous)) -> \(Self.shortImageDisplay(target))", style: .init(color: .brightBlack))
            } else {
                console.output("      - \(key): \(Self.shortImageDisplay(target))", style: .init(color: .brightBlack))
            }
        }

        let copyPairs = discovered.volumeCopyPairs.filter { $0.source != $0.target }
        if signature.reuseVolumes {
            console.output("  • Volumes: reusing existing Compose volumes in-place (zero copy)", style: .init(color: .brightBlack))
            for pair in discovered.volumeCopyPairs {
                console.output("      - \(pair.label): \(pair.source)", style: .init(color: .brightBlack))
            }
        } else if copyPairs.isEmpty {
            console.output("  • Volumes: already using AIO volume names (in-place)", style: .init(color: .brightBlack))
        } else {
            console.output("  • Volumes: copying to AIO volumes (originals kept untouched as rollback)", style: .init(color: .brightBlack))
            for pair in copyPairs {
                console.output("      - \(pair.label): \(pair.source) -> \(pair.target)", style: .init(color: .brightBlack))
            }
        }

        for warning in discovered.warnings + releaseWarnings + resolvedImages.warnings {
            console.output("  [!] \(warning)", style: .init(color: .yellow))
        }

        if signature.dryRun {
            console.print("")
            console.output("Dry run complete — no containers were stopped and no files were modified.", style: .init(color: .green, isBold: true))
            console.print("")
            return
        }

        if !nonInteractive {
            console.print("")
            console.output("Proceed with migration (brief downtime while stopping Compose and switching to AIO)? [y/N]: ", style: .init(color: .white, isBold: true), newLine: false)
            let confirm = console.input().trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard confirm == "y" || confirm == "yes" else {
                console.output("Migration cancelled.", style: .init(color: .yellow))
                return
            }
        }

        // 5. Pre-pull updated/missing images & validate target volumes BEFORE stopping the live Compose stack!
        let carrierImage = targetStack.pinnedImages["proxy"] ?? StackSpec.defaultImages["proxy"] ?? "caddy:2.11.9-alpine"
        let supervisorDefaultImage = targetStack.pinnedImages["aio"] ?? UpdateManager.defaultSupervisorImage(for: chosenChannel)
        console.print("")
        console.output("Preparing images while Compose stack is still running...", style: .init(color: .cyan))
        do {
            var imagesToEnsure = Set<String>([carrierImage])
            for key in ["db", "redis", "server", "web"] {
                if let img = targetStack.pinnedImages[key], !img.isEmpty {
                    imagesToEnsure.insert(img)
                }
            }
            if targetStack.components.eurooffice.enabled, let img = targetStack.pinnedImages["eurooffice"], !img.isEmpty {
                imagesToEnsure.insert(img)
            }
            if !signature.keepImages && !supervisorDefaultImage.isEmpty {
                imagesToEnsure.insert(supervisorDefaultImage)
            }
            for img in imagesToEnsure.sorted() {
                let existsLocally = await docker.imageExists(reference: img)
                // Force-pull mutable tags when updating so stale local copies (e.g. cached ':1.0.0' or ':stable')
                // are refreshed from the registry; immutable @sha256 digests only need pulling when absent locally.
                let shouldForcePull = !signature.keepImages && !img.contains("@sha256:")
                if shouldForcePull || !existsLocally {
                    console.output("  • Pulling \(Self.shortImageDisplay(img))...", style: .init(color: .brightBlack))
                    do {
                        try await docker.ensureImage(reference: img, forcePull: shouldForcePull)
                    } catch {
                        if shouldForcePull && existsLocally {
                            console.output("  [!] Could not refresh '\(img)' from registry (\(error)); using local image.", style: .init(color: .yellow))
                        } else {
                            throw error
                        }
                    }
                }
            }

            if !signature.reuseVolumes && !signature.force {
                for pair in copyPairs {
                    if !pair.target.hasPrefix("/"), await docker.volumeExists(name: pair.target) {
                        if try await docker.volumeHasData(source: pair.target, carrierImage: carrierImage) {
                            abortMigration(
                                "\(ComposeMigrator.MigrationError.destinationVolumeNotEmpty(pair.target))",
                                context: context,
                                console: console
                            )
                            return
                        }
                    }
                }
            }
        } catch {
            abortMigration("Pre-migration preparation failed (your Compose stack is still running untouched): \(error)", context: context, console: console)
            return
        }

        // 6. Gracefully stop running Compose containers so PostgreSQL flushes cleanly.
        var stoppedContainers: [String] = []
        do {
            if !runningComposeNames.isEmpty {
                console.output("Stopping Compose containers cleanly...", style: .init(color: .cyan))
                for name in runningComposeNames {
                    console.output("  • Stopping \(name)...", style: .init(color: .brightBlack))
                    try await docker.stopContainer(name: name, timeoutSeconds: 30)
                    stoppedContainers.append(name)
                }
            }

            // 7. Copy volumes (if not --reuse-volumes).
            if !signature.reuseVolumes && !copyPairs.isEmpty {
                console.output("Copying data volumes (originals left untouched)...", style: .init(color: .cyan))
                for pair in copyPairs {
                    console.output("  • Copying \(pair.label): \(pair.source) -> \(pair.target)...", style: .init(color: .brightBlack))
                    try await docker.copyVolumeData(
                        fromSource: pair.source,
                        toVolume: pair.target,
                        carrierImage: carrierImage,
                        clearDestination: signature.force
                    )
                }
            }

            // 8. Persist secrets, extra env, claimed setup marker, and stack.yaml.
            console.output("Writing AIO secrets and stack.yaml...", style: .init(color: .cyan))
            try await secrets.ensureInitialized()
            try await secrets.write(.dbPassword, value: discovered.dbPassword)
            if let redisPass = discovered.redisPassword {
                try await secrets.write(.redisPassword, value: redisPass)
            }
            if let jwt = discovered.jwtSecret {
                try await secrets.write(.jwtSecret, value: jwt)
            }
            try await secrets.write(.encryptionKey, value: discovered.encryptionKey)
            if let officeJwt = discovered.euroofficeJwtSecret {
                try await secrets.write(.euroofficeJwtSecret, value: officeJwt)
            }
            try await secrets.writeServerExtraEnv(discovered.extraServerEnv)
            try await secrets.markSetupClaimed()
            try await store.save(targetStack, reason: "compose-migration")
        } catch {
            console.output("  [✗] Migration failed before cutover: \(error)", style: .init(color: .red))
            if !stoppedContainers.isEmpty {
                console.output("  • Rolling back: restarting previous Compose containers...", style: .init(color: .yellow))
                for name in ComposeMigrator.rollbackStartOrderContainerNames where stoppedContainers.contains(name) {
                    try? await docker.startContainer(name: name)
                }
                console.output("  ✓ Previous Compose containers restarted.", style: .init(color: .green))
            }
            context.application.storage[AIOSetupAbortedKey.self] = true
            return
        }

        // 9. Cutover: remove old Compose containers (volumes untouched) and reconcile AIO stack.
        console.output("Starting AIO-managed stack...", style: .init(color: .cyan))
        for name in allComposeNamesPresent {
            try? await docker.removeContainerIfPresent(name: name)
        }
        _ = try await reconciler.reconcile { message in
            console.output("  • \(message)", style: .init(color: .brightBlack))
        }
        console.output("  • Waiting for core services to become healthy...", style: .init(color: .brightBlack))
        do {
            try await reconciler.waitForCoreHealthy(timeoutSeconds: 60)
            console.output("  ✓ Core stack running and healthy under AIO", style: .init(color: .green))
        } catch {
            console.output("  ! Core stack started, still warming up (check 'docker logs fynncloud-server' if it isn't ready in a few seconds)", style: .init(color: .yellow))
        }

        let supervisorOutcome = try await reconciler.ensureSupervisorContainerRunning(
            defaultImage: supervisorDefaultImage,
            replaceIfImageChanged: !signature.keepImages
        )
        switch supervisorOutcome {
        case .alreadyRunning, .startedExisting:
            console.output("  ✓ Supervisor 'fynncloud-aio' running", style: .init(color: .green))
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
            console.output("  ! Container will exit after migrate (--name fynncloud-aio set); omit it to keep supervisor running.", style: .init(color: .yellow))
        }

        if useBehindProxy {
            let snippets = CaddyfileGenerator.generateExternalProxySnippets(for: targetStack)
            console.print("")
            console.output("External reverse proxy upstream: http://\(bindAddr):\(chosenPort)", style: .init(color: .magenta, isBold: true))
            console.output("Reference Caddy snippet:", style: .init(color: .brightBlack))
            console.print(snippets.caddy)
        }

        console.print("")
        console.output("Migration complete!", style: .init(color: .green, isBold: true))
        console.output("  • URL: \(targetStack.publicFrontendURL)", style: .init(color: .white))
        console.output("  • Existing users, files, and 2FA secrets were preserved (setup marked claimed).", style: .init(color: .brightBlack))
        console.output("  • Do not run `docker compose up` in the old FynnCloud-Infrastructure folder (AIO now manages these containers).", style: .init(color: .yellow))
        if !signature.reuseVolumes && !copyPairs.isEmpty {
            let namedOldVolumes = copyPairs.map(\.source).filter { !$0.hasPrefix("/") }
            if !namedOldVolumes.isEmpty {
                console.output("  • Original Compose volumes were kept untouched as a rollback backup. Once you've verified everything works, remove them with:", style: .init(color: .brightBlack))
                console.output("      docker volume rm \(namedOldVolumes.joined(separator: " "))", style: .init(color: .white))
            }
        }
        console.print("")
    }

    private static func shortImageDisplay(_ ref: String) -> String {
        guard let atIdx = ref.range(of: "@sha256:") else { return ref }
        let prefix = ref[..<atIdx.lowerBound]
        let digestHex = ref[atIdx.upperBound...]
        return "\(prefix)@sha256:\(digestHex.prefix(12))…"
    }

    private func abortMigration(_ message: String, context: CommandContext, console: any Console) {
        console.output("  [✗] \(message)", style: .init(color: .red))
        console.print("")
        context.application.storage[AIOSetupAbortedKey.self] = true
    }
}
