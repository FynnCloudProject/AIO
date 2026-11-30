#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
import FynnCloudAIOCore
import Logging
import NIOCore
import NIOPosix
import Vapor

@main
enum Entrypoint {
    static func main() async throws {
        // Lock down default file creation mode to owner-only (0600 files, 0700 dirs) process-wide.
        _ = umask(0o077)
        var env = try Environment.detect()
        try LoggingSystem.bootstrap(from: &env)

        let app = try await Application.make(env)
        let args = Array(CommandLine.arguments.dropFirst())
        let quietSubcommands: Set<String> = ["setup", "migrate", "upgrade", "recovery-kit"]
        if args.contains(where: { quietSubcommands.contains($0) }),
           !args.contains("--log"),
           Environment.get("LOG_LEVEL") == nil {
            app.logger.logLevel = .warning
        }
        do {
            try await configureAIOApplication(app)
            try await app.execute()
        } catch {
            app.logger.report(error: error)
            try? await app.asyncShutdown()
            throw error
        }
        let didAbortSetup = app.storage[AIOSetupAbortedKey.self] ?? false
        try await app.asyncShutdown()
        if didAbortSetup {
            exit(1)
        }
    }
}

