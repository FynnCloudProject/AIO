import Foundation
import Vapor

public struct AIORecoveryKitCommand: AsyncCommand {
    public struct Signature: CommandSignature {
        public init() {}
    }

    public var help: String {
        "Print the instance recovery kit (encryption key, backup password, DB password)."
    }

    private let store: StackStore
    private let secrets: SecretsManager

    public init(store: StackStore, secrets: SecretsManager) {
        self.store = store
        self.secrets = secrets
    }

    public func run(using context: CommandContext, signature: Signature) async throws {
        let stack = try await store.loadOrDefault()
        let kit = try await secrets.exportRecoveryKit(stack: stack)
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        let data = try encoder.encode(kit)
        if let json = String(data: data, encoding: .utf8) {
            context.console.print(json)
        }
    }
}
