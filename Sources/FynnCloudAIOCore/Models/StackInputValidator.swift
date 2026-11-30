#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
import Foundation
import Vapor

public enum StackInputValidator {
    private static let hostnameRegex =
        "^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
    private static let cronFieldRegex = "^[0-9*/,-]+$"
    private static let snapshotIdRegex = "^[0-9a-fA-F]{8,64}$"
    private static let dockerVolumeNameRegex = "^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$"

    public static func isValidVolumeSource(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.count <= 255,
              !containsControlCharacters(trimmed),
              !trimmed.contains(":"),
              !trimmed.contains("..")
        else {
            return false
        }
        if trimmed.hasPrefix("/") {
            let blocked: Set<String> = ["/", "/etc", "/proc", "/sys", "/dev", "/var/run", "/var/run/docker.sock"]
            if blocked.contains(trimmed) || trimmed.hasPrefix("/proc/") || trimmed.hasPrefix("/sys/") || trimmed.hasPrefix("/dev/") {
                return false
            }
            return trimmed.rangeOfCharacter(from: .whitespacesAndNewlines) == nil
        }
        return trimmed.range(of: dockerVolumeNameRegex, options: .regularExpression) != nil
    }

    public static func containsControlCharacters(_ raw: String) -> Bool {
        raw.unicodeScalars.contains { scalar in
            scalar.value < 0x20 || scalar.value == 0x7F
        }
    }

    public static func isValidIPAddress(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !containsControlCharacters(trimmed) else { return false }
        var addr4 = in_addr()
        if trimmed.withCString({ inet_pton(AF_INET, $0, &addr4) }) == 1 {
            return true
        }
        var addr6 = in6_addr()
        if trimmed.withCString({ inet_pton(AF_INET6, $0, &addr6) }) == 1 {
            return true
        }
        return false
    }

    public static func isValidHostname(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.count <= 253, !containsControlCharacters(trimmed) else {
            return false
        }
        if isValidIPAddress(trimmed) {
            return true
        }
        return trimmed.range(of: hostnameRegex, options: .regularExpression) != nil
    }

    public static func isValidBindAddress(_ raw: String) -> Bool {
        isValidIPAddress(raw.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    public static func isValidCIDRorIP(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !containsControlCharacters(trimmed) else { return false }
        if trimmed == "private_ranges" {
            return true
        }
        if !trimmed.contains("/") {
            return isValidIPAddress(trimmed)
        }
        let parts = trimmed.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, let prefix = Int(parts[1]) else { return false }
        let ip = String(parts[0])
        var addr4 = in_addr()
        if ip.withCString({ inet_pton(AF_INET, $0, &addr4) }) == 1 {
            return (0...32).contains(prefix)
        }
        var addr6 = in6_addr()
        if ip.withCString({ inet_pton(AF_INET6, $0, &addr6) }) == 1 {
            return (0...128).contains(prefix)
        }
        return false
    }

    public static func isValidCronSchedule(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.count <= 64, !containsControlCharacters(trimmed) else {
            return false
        }
        let fields = trimmed.split(separator: " ", omittingEmptySubsequences: true)
        guard fields.count == 5 else { return false }
        return fields.allSatisfy { field in
            String(field).range(of: cronFieldRegex, options: .regularExpression) != nil
        }
    }

    public static func isValidSnapshotId(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty || trimmed == "latest" {
            return true
        }
        guard !containsControlCharacters(trimmed), !trimmed.hasPrefix("-") else { return false }
        return trimmed.range(of: snapshotIdRegex, options: .regularExpression) != nil
    }

    public static func validateBackupRepository(_ raw: String, targetType: BackupTargetType) throws -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.count <= 512,
              !containsControlCharacters(trimmed),
              trimmed.rangeOfCharacter(from: .whitespacesAndNewlines) == nil,
              !trimmed.hasPrefix("-")
        else {
            throw Abort(.unprocessableEntity, reason: "Invalid backup repository URI.")
        }

        switch targetType {
        case .local:
            guard trimmed == "/backups/restic" || trimmed.hasPrefix("/backups/") else {
                throw Abort(.unprocessableEntity, reason: "Local backup repository must reside under '/backups/'.")
            }
            guard !trimmed.contains("..") else {
                throw Abort(.unprocessableEntity, reason: "Local backup repository cannot contain '..'.")
            }
            return trimmed

        case .s3:
            guard trimmed.hasPrefix("s3:") else {
                throw Abort(.unprocessableEntity, reason: "S3 backup repository must begin with 's3:'.")
            }
            let remainder = String(trimmed.dropFirst("s3:".count))
            let urlCandidate = (remainder.hasPrefix("https://") || remainder.hasPrefix("http://"))
                ? remainder
                : "https://\(remainder)"
            guard let components = URLComponents(string: urlCandidate),
                  let host = components.host?.lowercased(),
                  !host.isEmpty
            else {
                throw Abort(.unprocessableEntity, reason: "Invalid S3 backup repository URL.")
            }
            if isBlockedRemoteHost(host) {
                throw Abort(.unprocessableEntity, reason: "Backup repository host '\(host)' is not permitted.")
            }
            return trimmed

        case .sftp:
            guard trimmed.hasPrefix("sftp:") else {
                throw Abort(.unprocessableEntity, reason: "SFTP backup repository must begin with 'sftp:'.")
            }
            guard !trimmed.contains(";"), !trimmed.contains("|"), !trimmed.contains("`"),
                  !trimmed.contains("$"), !trimmed.contains("\""), !trimmed.contains("'")
            else {
                throw Abort(.unprocessableEntity, reason: "SFTP backup repository contains forbidden characters.")
            }
            let remainder = String(trimmed.dropFirst("sftp:".count))
            let host: String
            if remainder.hasPrefix("//") {
                guard let components = URLComponents(string: "sftp:\(remainder)"),
                      let parsedHost = components.host?.lowercased(),
                      !parsedHost.isEmpty
                else {
                    throw Abort(.unprocessableEntity, reason: "Invalid SFTP backup repository URI.")
                }
                host = parsedHost
            } else {
                let hostPortPart = remainder.split(separator: ":", maxSplits: 1).first.map(String.init) ?? ""
                let withoutUser = hostPortPart.split(separator: "@", maxSplits: 1).last.map(String.init) ?? hostPortPart
                host = withoutUser.lowercased()
                guard !host.isEmpty, isValidHostname(host) else {
                    throw Abort(.unprocessableEntity, reason: "Invalid SFTP backup repository host.")
                }
            }
            if isBlockedRemoteHost(host) {
                throw Abort(.unprocessableEntity, reason: "Backup repository host '\(host)' is not permitted.")
            }
            return trimmed
        }
    }

    public static func isBlockedRemoteHost(_ host: String) -> Bool {
        let lower = host.lowercased()
        return lower == "localhost"
            || lower == "127.0.0.1"
            || lower == "::1"
            || lower == "0.0.0.0"
            || lower.hasPrefix("127.")
            || lower.hasPrefix("169.254.")
            || lower.hasPrefix("fe80:")
            || lower.hasSuffix(".localhost")
            || lower == "metadata.google.internal"
            || lower == "fynncloud-server"
            || lower == "fynncloud-db"
            || lower == "fynncloud-redis"
            || lower == "fynncloud-proxy"
            || lower == "fynncloud-web"
            || lower == "fynncloud-eurooffice"
            || lower == "fynncloud-livekit"
            || lower.hasPrefix("fynncloud-app-")
    }
}
