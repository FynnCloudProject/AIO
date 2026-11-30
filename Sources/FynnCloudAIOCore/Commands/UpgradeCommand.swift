import Foundation
import Vapor

public struct AIOUpgradeCommand: AsyncCommand {
    public struct Signature: CommandSignature {
        @Flag(name: "enable-office", help: "Enable EuroOffice in-browser document editing if not already enabled")
        var enableOffice: Bool

        @Flag(name: "enable-livekit", help: "Enable LiveKit SFU for group calls & screen sharing if not already enabled")
        var enableLiveKit: Bool

        @Flag(name: "no-pull", help: "Reconcile and swap using already-present local Docker images without pulling from registry")
        var noPull: Bool

        @Option(name: "handoff-delay", help: "Delay in seconds before swapping the running fynncloud-aio container")
        var handoffDelay: Int?

        public init() {}
    }

    public var help: String {
        "Upgrade fynncloud-aio and reconcile enabled stack containers in-place."
    }

    private let store: StackStore
    private let secrets: SecretsManager
    private let docker: DockerEngineClient
    private let reconciler: StackReconciler

    public init(
        store: StackStore,
        secrets: SecretsManager,
        docker: DockerEngineClient,
        reconciler: StackReconciler
    ) {
        self.store = store
        self.secrets = secrets
        self.docker = docker
        self.reconciler = reconciler
    }

    public func run(using context: CommandContext, signature: Signature) async throws {
        let console = context.console
        if let delay = signature.handoffDelay, delay > 0 {
            try await Task.sleep(nanoseconds: UInt64(delay) * 1_000_000_000)
        }

        console.print("")
        console.output("FynnCloud AIO In-Place Upgrade", style: .init(color: .cyan, isBold: true))

        guard await docker.ping() else {
            console.output("  [✗] Docker Engine is unreachable at /var/run/docker.sock.", style: .init(color: .red))
            context.application.storage[AIOSetupAbortedKey.self] = true
            return
        }

        try await secrets.ensureInitialized()
        var stack = try await store.loadOrDefault()
        var stackMutated = false
        if signature.enableOffice && !stack.components.eurooffice.enabled {
            stack.components.eurooffice.enabled = true
            stackMutated = true
        }
        if signature.enableLiveKit && !stack.components.livekit.enabled {
            stack.components.livekit.enabled = true
            stackMutated = true
        }
        if stackMutated {
            try await store.save(stack, reason: "cli-upgrade")
        }

        let selfInfo = await docker.inspectCurrentContainer()
        let existingSupervisor = try await docker.inspectContainer(name: "fynncloud-aio")
        let runningInsideSupervisor = (selfInfo != nil && existingSupervisor != nil && selfInfo?.id == existingSupervisor?.id)

        let targetSupervisorImage: String = {
            if !runningInsideSupervisor, let selfImg = selfInfo?.image, !selfImg.isEmpty {
                return selfImg
            }
            if let cfgImg = existingSupervisor?.configImage, !cfgImg.isEmpty {
                return cfgImg
            }
            return UpdateManager.defaultSupervisorImage(for: stack.channel)
        }()

        if !signature.noPull {
            console.output("  • Pulling supervisor image (\(targetSupervisorImage))...", style: .init(color: .brightBlack))
            try await docker.ensureImage(reference: targetSupervisorImage, forcePull: true)
        }

        let supervisorOutcome = try await reconciler.ensureSupervisorContainerRunning(
            defaultImage: targetSupervisorImage,
            replaceIfImageChanged: true,
            handoffDelaySeconds: 1
        )

        if case let .handoffScheduled(image) = supervisorOutcome {
            console.output("  ✓ New supervisor image pulled (\(image))", style: .init(color: .green))
            console.output("  ✓ Handing off container swap & stack reconciliation (~2s)...", style: .init(color: .cyan))
            console.print("")
            return
        }

        switch supervisorOutcome {
        case let .replacedAndStarted(image):
            console.output("  ✓ Replaced 'fynncloud-aio' supervisor (\(image))", style: .init(color: .green))
        case let .createdAndStarted(image, _):
            console.output("  ✓ Started 'fynncloud-aio' supervisor (\(image))", style: .init(color: .green))
        case .startedExisting:
            console.output("  ✓ Started existing 'fynncloud-aio' supervisor", style: .init(color: .green))
        case .alreadyRunning, .currentContainerIsPID1Supervisor, .handoffScheduled:
            console.output("  ✓ Supervisor 'fynncloud-aio' is up to date", style: .init(color: .green))
        }

        console.output("Reconciling stack containers...", style: .init(color: .cyan))
        _ = try await reconciler.reconcile(forcePull: !signature.noPull) { message in
            console.output("  • \(message)", style: .init(color: .brightBlack))
        }
        console.output("  ✓ Stack upgrade & reconciliation complete", style: .init(color: .green))
        console.print("")
    }
}
