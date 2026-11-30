import Foundation

public enum StackYamlCodec {
    public enum CodecError: Error, CustomStringConvertible {
        case invalidSyntax(String)

        public var description: String {
            switch self {
            case .invalidSyntax(let detail): return "Invalid stack.yaml syntax: \(detail)"
            }
        }
    }

    public static func encode(_ spec: StackSpec) -> String {
        var lines: [String] = [
            "# FynnCloud AIO stack configuration",
            "version: \(quote(spec.version))",
            "channel: \(spec.channel.rawValue)",
            "domain: \(quote(spec.domain))",
            "maintenance_mode: \(spec.maintenanceMode)",
            "max_body_size_mb: \(spec.maxBodySizeMB)",
            "",
            "ingress:",
            "  mode: \(spec.ingress.mode.rawValue)",
            "  bind_address: \(quote(spec.ingress.bindAddress))",
            "  http_port: \(spec.ingress.httpPort)",
            "  https_port: \(spec.ingress.httpsPort)",
            "  trusted_proxies: \(encodeStringArray(spec.ingress.trustedProxies))",
            "",
            "components:",
            "  eurooffice:",
            "    enabled: \(spec.components.eurooffice.enabled)",
            "    domain: \(quote(spec.components.eurooffice.domain ?? ""))",
            "  livekit:",
            "    enabled: \(spec.components.livekit.enabled)",
            "    domain: \(quote(spec.components.livekit.domain ?? ""))",
            "    udp_port: \(spec.components.livekit.udpPort)",
            "    tcp_port: \(spec.components.livekit.tcpPort)",
            "    turn_enabled: \(spec.components.livekit.turnEnabled)",
            "    turn_udp_port: \(spec.components.livekit.turnUdpPort)",
            "    external_ip: \(quote(spec.components.livekit.externalIP ?? ""))",
            "",
            "apps_allowed_registries: \(encodeStringArray(spec.appsAllowedRegistries))",
            "",
            "backup:",
            "  enabled: \(spec.backup.enabled)",
            "  schedule: \(quote(spec.backup.schedule))",
            "  target_type: \(spec.backup.targetType.rawValue)",
            "  repository: \(quote(spec.backup.repository))",
            "  retention:",
            "    keep_daily: \(spec.backup.retention.keepDaily)",
            "    keep_weekly: \(spec.backup.retention.keepWeekly)",
            "    keep_monthly: \(spec.backup.retention.keepMonthly)",
            "",
            "pinned_images:",
        ]

        for key in spec.pinnedImages.keys.sorted() {
            if let val = spec.pinnedImages[key] {
                lines.append("  \(key): \(quote(val))")
            }
        }

        if let volumes = spec.volumes, !volumes.isDefault {
            lines.append("")
            lines.append("volumes:")
            if let v = volumes.postgres, !v.isEmpty { lines.append("  postgres: \(quote(v))") }
            if let v = volumes.redis, !v.isEmpty { lines.append("  redis: \(quote(v))") }
            if let v = volumes.serverStorage, !v.isEmpty { lines.append("  server_storage: \(quote(v))") }
            if let v = volumes.euroofficeData, !v.isEmpty { lines.append("  eurooffice_data: \(quote(v))") }
            if let v = volumes.euroofficeLog, !v.isEmpty { lines.append("  eurooffice_log: \(quote(v))") }
            if let v = volumes.euroofficeLib, !v.isEmpty { lines.append("  eurooffice_lib: \(quote(v))") }
        }

        lines.append("")
        return lines.joined(separator: "\n")
    }

    public static func decode(_ raw: String) throws -> StackSpec {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("{") {
            return try JSONDecoder().decode(StackSpec.self, from: Data(trimmed.utf8))
        }

        var spec = StackSpec()
        var path: [(indent: Int, key: String)] = []

        for (lineNum, rawLine) in raw.components(separatedBy: .newlines).enumerated() {
            let withoutComment = stripInlineComment(rawLine)
            if withoutComment.trimmingCharacters(in: .whitespaces).isEmpty {
                continue
            }

            let indent = withoutComment.prefix(while: { $0 == " " }).count
            let content = withoutComment.trimmingCharacters(in: .whitespaces)
            guard let colonIndex = content.firstIndex(of: ":") else {
                throw CodecError.invalidSyntax("Line \(lineNum + 1): missing ':'")
            }

            let key = String(content[..<colonIndex]).trimmingCharacters(in: .whitespaces)
            let rawValue = String(content[content.index(after: colonIndex)...]).trimmingCharacters(in: .whitespaces)

            while let last = path.last, last.indent >= indent {
                path.removeLast()
            }

            if rawValue.isEmpty {
                let sectionKey = (path.map(\.key) + [key]).joined(separator: ".")
                if sectionKey == "pinned_images" {
                    spec.pinnedImages = [:]
                }
                path.append((indent: indent, key: key))
                continue
            }

            let fullKey = (path.map(\.key) + [key]).joined(separator: ".")
            let unquoted = unquote(rawValue)

            switch fullKey {
            case "version":
                spec.version = unquoted
            case "channel":
                if let ch = ReleaseChannel(rawValue: unquoted) { spec.channel = ch }
            case "domain":
                spec.domain = unquoted
            case "maintenance_mode":
                spec.maintenanceMode = parseBool(unquoted, default: false)
            case "max_body_size_mb":
                spec.maxBodySizeMB = Int(unquoted) ?? 100
            case "ingress.mode":
                if let m = IngressMode(rawValue: unquoted) { spec.ingress.mode = m }
            case "ingress.bind_address":
                spec.ingress.bindAddress = unquoted
            case "ingress.http_port":
                spec.ingress.httpPort = Int(unquoted) ?? spec.ingress.httpPort
            case "ingress.https_port":
                spec.ingress.httpsPort = Int(unquoted) ?? spec.ingress.httpsPort
            case "ingress.trusted_proxies":
                spec.ingress.trustedProxies = parseStringArray(rawValue)
            case "components.eurooffice.enabled":
                spec.components.eurooffice.enabled = parseBool(unquoted, default: false)
            case "components.eurooffice.domain":
                spec.components.eurooffice.domain = unquoted.isEmpty ? nil : unquoted
            case "components.livekit.enabled":
                spec.components.livekit.enabled = parseBool(unquoted, default: false)
            case "components.livekit.domain":
                spec.components.livekit.domain = unquoted.isEmpty ? nil : unquoted
            case "components.livekit.udp_port":
                spec.components.livekit.udpPort = Int(unquoted) ?? spec.components.livekit.udpPort
            case "components.livekit.tcp_port":
                spec.components.livekit.tcpPort = Int(unquoted) ?? spec.components.livekit.tcpPort
            case "components.livekit.turn_enabled":
                spec.components.livekit.turnEnabled = parseBool(unquoted, default: true)
            case "components.livekit.turn_udp_port":
                spec.components.livekit.turnUdpPort = Int(unquoted) ?? spec.components.livekit.turnUdpPort
            case "components.livekit.external_ip":
                spec.components.livekit.externalIP = unquoted.isEmpty ? nil : unquoted
            case "apps_allowed_registries":
                spec.appsAllowedRegistries = parseStringArray(rawValue)
            case "backup.enabled":
                spec.backup.enabled = parseBool(unquoted, default: false)
            case "backup.schedule":
                spec.backup.schedule = unquoted
            case "backup.target_type":
                if let t = BackupTargetType(rawValue: unquoted) { spec.backup.targetType = t }
            case "backup.repository":
                spec.backup.repository = unquoted
            case "backup.retention.keep_daily":
                spec.backup.retention.keepDaily = Int(unquoted) ?? 7
            case "backup.retention.keep_weekly":
                spec.backup.retention.keepWeekly = Int(unquoted) ?? 4
            case "backup.retention.keep_monthly":
                spec.backup.retention.keepMonthly = Int(unquoted) ?? 6
            case "volumes.postgres":
                var v = spec.volumes ?? StackVolumesSpec()
                v.postgres = unquoted.isEmpty ? nil : unquoted
                spec.volumes = v
            case "volumes.redis":
                var v = spec.volumes ?? StackVolumesSpec()
                v.redis = unquoted.isEmpty ? nil : unquoted
                spec.volumes = v
            case "volumes.server_storage":
                var v = spec.volumes ?? StackVolumesSpec()
                v.serverStorage = unquoted.isEmpty ? nil : unquoted
                spec.volumes = v
            case "volumes.eurooffice_data":
                var v = spec.volumes ?? StackVolumesSpec()
                v.euroofficeData = unquoted.isEmpty ? nil : unquoted
                spec.volumes = v
            case "volumes.eurooffice_log":
                var v = spec.volumes ?? StackVolumesSpec()
                v.euroofficeLog = unquoted.isEmpty ? nil : unquoted
                spec.volumes = v
            case "volumes.eurooffice_lib":
                var v = spec.volumes ?? StackVolumesSpec()
                v.euroofficeLib = unquoted.isEmpty ? nil : unquoted
                spec.volumes = v
            default:
                if fullKey.hasPrefix("pinned_images.") {
                    let imgKey = String(fullKey.dropFirst("pinned_images.".count))
                    spec.pinnedImages[imgKey] = unquoted
                }
            }
        }

        return spec
    }

    private static func quote(_ value: String) -> String {
        var out = "\""
        out.reserveCapacity(value.count + 2)
        for ch in value {
            switch ch {
            case "\\": out.append("\\\\")
            case "\"": out.append("\\\"")
            case "\n": out.append("\\n")
            case "\r": out.append("\\r")
            case "\t": out.append("\\t")
            case "\0": continue
            default: out.append(ch)
            }
        }
        out.append("\"")
        return out
    }

    private static func unquote(_ raw: String) -> String {
        guard raw.count >= 2 else { return raw }
        if raw.hasPrefix("'") && raw.hasSuffix("'") {
            return String(raw.dropFirst().dropLast()).replacingOccurrences(of: "''", with: "'")
        }
        guard raw.hasPrefix("\"") && raw.hasSuffix("\"") else { return raw }
        let inner = raw.dropFirst().dropLast()
        var out = ""
        out.reserveCapacity(inner.count)
        var escaped = false
        for ch in inner {
            if escaped {
                switch ch {
                case "n": out.append("\n")
                case "r": out.append("\r")
                case "t": out.append("\t")
                case "\"": out.append("\"")
                case "\\": out.append("\\")
                default:
                    out.append("\\")
                    out.append(ch)
                }
                escaped = false
            } else if ch == "\\" {
                escaped = true
            } else {
                out.append(ch)
            }
        }
        if escaped { out.append("\\") }
        return out
    }

    private static func encodeStringArray(_ items: [String]) -> String {
        if items.isEmpty { return "[]" }
        return "[" + items.map(quote).joined(separator: ", ") + "]"
    }

    private static func parseStringArray(_ raw: String) -> [String] {
        let trimmed = raw.trimmingCharacters(in: .whitespaces)
        guard trimmed.hasPrefix("[") && trimmed.hasSuffix("]") else { return [] }
        let inner = String(trimmed.dropFirst().dropLast()).trimmingCharacters(in: .whitespaces)
        if inner.isEmpty { return [] }

        var results: [String] = []
        var current = ""
        var inQuotes = false
        var quoteChar: Character = "\""
        var escaped = false

        for ch in inner {
            if escaped {
                current.append(ch)
                escaped = false
                continue
            }
            if ch == "\\" && inQuotes {
                escaped = true
                current.append(ch)
                continue
            }
            if ch == "\"" || ch == "'" {
                if !inQuotes {
                    inQuotes = true
                    quoteChar = ch
                } else if ch == quoteChar {
                    inQuotes = false
                }
                current.append(ch)
                continue
            }
            if ch == "," && !inQuotes {
                let val = unquote(current.trimmingCharacters(in: .whitespaces))
                if !val.isEmpty { results.append(val) }
                current = ""
            } else {
                current.append(ch)
            }
        }
        let tail = unquote(current.trimmingCharacters(in: .whitespaces))
        if !tail.isEmpty { results.append(tail) }
        return results
    }

    private static func parseBool(_ raw: String, default fallback: Bool) -> Bool {
        switch raw.lowercased() {
        case "true", "yes", "1": return true
        case "false", "no", "0": return false
        default: return fallback
        }
    }

    private static func stripInlineComment(_ line: String) -> String {
        var inQuotes = false
        var quoteChar: Character = "\""
        var escaped = false
        var idx = line.startIndex
        while idx < line.endIndex {
            let ch = line[idx]
            if escaped {
                escaped = false
                idx = line.index(after: idx)
                continue
            }
            if ch == "\\" && inQuotes {
                escaped = true
                idx = line.index(after: idx)
                continue
            }
            if ch == "\"" || ch == "'" {
                if !inQuotes {
                    inQuotes = true
                    quoteChar = ch
                } else if ch == quoteChar {
                    inQuotes = false
                }
            } else if ch == "#" && !inQuotes {
                return String(line[..<idx])
            }
            idx = line.index(after: idx)
        }
        return line
    }
}
