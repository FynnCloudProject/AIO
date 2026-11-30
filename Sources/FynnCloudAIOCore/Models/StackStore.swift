#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
import Foundation
import Vapor

public enum SecureFileIO {
    public static func ensurePrivateDirectory(at path: String, mode: mode_t = 0o700) throws {
        let fm = FileManager.default
        if !fm.fileExists(atPath: path) {
            try fm.createDirectory(
                atPath: path,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: Int(mode)]
            )
        }
        _ = chmod(path, mode)
    }

    public static func writePrivateFile(data: Data, to path: String, mode: mode_t = 0o600) throws {
        let dir = (path as NSString).deletingLastPathComponent
        try ensurePrivateDirectory(at: dir)
        let tmpPath = "\(path).tmp.\(UUID().uuidString)"
        let fd = open(tmpPath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode)
        guard fd >= 0 else {
            throw Abort(.internalServerError, reason: "Failed to create private file '\(path)' (errno \(errno)).")
        }

        var cleanupNeeded = true
        defer {
            if cleanupNeeded {
                _ = unlink(tmpPath)
            }
        }

        do {
            try data.withUnsafeBytes { rawBuf in
                guard let basePtr = rawBuf.baseAddress else { return }
                var written = 0
                while written < rawBuf.count {
                    let n = write(fd, basePtr.advanced(by: written), rawBuf.count - written)
                    if n < 0 {
                        if errno == EINTR { continue }
                        throw Abort(.internalServerError, reason: "Failed to write private file '\(path)' (errno \(errno)).")
                    }
                    written += n
                }
            }
            _ = fchmod(fd, mode)
            _ = fsync(fd)
            _ = close(fd)
        } catch {
            _ = close(fd)
            throw error
        }

        guard rename(tmpPath, path) == 0 else {
            throw Abort(.internalServerError, reason: "Failed to atomically commit private file '\(path)' (errno \(errno)).")
        }
        cleanupNeeded = false
    }

    public static func appendPrivateLine(_ line: String, to path: String, mode: mode_t = 0o600) throws {
        let dir = (path as NSString).deletingLastPathComponent
        try ensurePrivateDirectory(at: dir)
        let fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, mode)
        guard fd >= 0 else { return }
        defer { _ = close(fd) }
        _ = fchmod(fd, mode)
        let data = Data((line + "\n").utf8)
        data.withUnsafeBytes { rawBuf in
            guard let basePtr = rawBuf.baseAddress else { return }
            var written = 0
            while written < rawBuf.count {
                let n = write(fd, basePtr.advanced(by: written), rawBuf.count - written)
                if n < 0 {
                    if errno == EINTR { continue }
                    break
                }
                written += n
            }
        }
    }
}

public actor StackStore {
    private static let maxHistorySnapshots = 50

    public let dataDirectory: String
    private let stackPath: String
    private let historyDirectory: String
    private let runtimeStatePath: String

    public init(dataDirectory: String) {
        self.dataDirectory = dataDirectory
        self.stackPath = (dataDirectory as NSString).appendingPathComponent("stack.yaml")
        self.historyDirectory = (dataDirectory as NSString).appendingPathComponent("history")
        self.runtimeStatePath = (dataDirectory as NSString).appendingPathComponent("runtime-state.json")
    }

    public var exists: Bool {
        FileManager.default.fileExists(atPath: stackPath)
    }

    public func loadOrDefault() throws -> StackSpec {
        guard FileManager.default.fileExists(atPath: stackPath) else {
            return StackSpec()
        }
        let raw = try String(contentsOfFile: stackPath, encoding: .utf8)
        return try StackYamlCodec.decode(raw)
    }

    @discardableResult
    public func save(_ spec: StackSpec, reason: String = "update") throws -> String {
        try spec.validate()
        try SecureFileIO.ensurePrivateDirectory(at: dataDirectory)
        try SecureFileIO.ensurePrivateDirectory(at: historyDirectory)

        let encoded = StackYamlCodec.encode(spec)
        let encodedData = Data(encoded.utf8)
        try SecureFileIO.writePrivateFile(data: encodedData, to: stackPath, mode: 0o600)

        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        let stamp = formatter.string(from: Date()).replacingOccurrences(of: ":", with: "-")
        let safeReason = reason.replacingOccurrences(of: "[^A-Za-z0-9_-]", with: "-", options: .regularExpression)
        let snapshotName = "stack-\(stamp)-\(safeReason).yaml"
        let snapshotPath = (historyDirectory as NSString).appendingPathComponent(snapshotName)
        try SecureFileIO.writePrivateFile(data: encodedData, to: snapshotPath, mode: 0o600)
        pruneHistoryIfNeeded()
        return snapshotPath
    }

    public func loadRuntimeState() -> AIORuntimeState {
        guard let data = FileManager.default.contents(atPath: runtimeStatePath) else {
            return AIORuntimeState()
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return (try? decoder.decode(AIORuntimeState.self, from: data)) ?? AIORuntimeState()
    }

    public func updateRuntimeState(_ mutate: (inout AIORuntimeState) -> Void) throws {
        var current = loadRuntimeState()
        mutate(&current)
        try SecureFileIO.ensurePrivateDirectory(at: dataDirectory)
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(current)
        try SecureFileIO.writePrivateFile(data: data, to: runtimeStatePath, mode: 0o600)
    }

    private func pruneHistoryIfNeeded() {
        let fm = FileManager.default
        guard let entries = try? fm.contentsOfDirectory(atPath: historyDirectory) else { return }
        let yamlFiles = entries.filter { $0.hasPrefix("stack-") && $0.hasSuffix(".yaml") }.sorted()
        guard yamlFiles.count > Self.maxHistorySnapshots else { return }
        for stale in yamlFiles.prefix(yamlFiles.count - Self.maxHistorySnapshots) {
            let full = (historyDirectory as NSString).appendingPathComponent(stale)
            try? fm.removeItem(atPath: full)
        }
    }
}
