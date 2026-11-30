import Foundation
import Vapor

#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Runs plain-language pre-flight and day-2 diagnostic checks, computes disk space, and builds redacted support bundles.
public struct DiagnosticsService: Sendable {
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

    public static func queryDiskUsage(at path: String) -> AIODiskUsage? {
        var stats = statvfs()
        guard statvfs(path, &stats) == 0 else { return nil }
        let blockSize = Int64(stats.f_frsize > 0 ? stats.f_frsize : stats.f_bsize)
        let total = Int64(stats.f_blocks) * blockSize
        let avail = Int64(stats.f_bavail) * blockSize
        let used = max(0, total - avail)
        return AIODiskUsage(totalBytes: total, availableBytes: avail, usedBytes: used)
    }

    public static func resolveDNSAddresses(for hostname: String) -> [String] {
        let clean = hostname.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty, clean != "localhost" else { return ["127.0.0.1"] }

        var hints = addrinfo()
#if canImport(Glibc)
        hints.ai_socktype = Int32(SOCK_STREAM.rawValue)
#else
        hints.ai_socktype = Int32(SOCK_STREAM)
#endif
        hints.ai_family = AF_UNSPEC

        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(clean, nil, &hints, &res) == 0, let first = res else {
            return []
        }
        defer { freeaddrinfo(first) }

        var addresses = Set<String>()
        var ptr: UnsafeMutablePointer<addrinfo>? = first
        while let info = ptr {
            var hostBuffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(
                info.pointee.ai_addr,
                info.pointee.ai_addrlen,
                &hostBuffer,
                socklen_t(hostBuffer.count),
                nil,
                0,
                NI_NUMERICHOST
            ) == 0 {
                let bytes = hostBuffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
                let ip = String(decoding: bytes, as: UTF8.self)
                if !ip.isEmpty { addresses.insert(ip) }
            }
            ptr = info.pointee.ai_next
        }
        return addresses.sorted()
    }

    /// Runs blocking C `getaddrinfo` on a dedicated GCD utility thread so hung DNS resolution
    /// can never block Swift's cooperative concurrency thread pool.
    public static func resolveDNSAddressesAsync(for hostname: String) async -> [String] {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .utility).async {
                continuation.resume(returning: resolveDNSAddresses(for: hostname))
            }
        }
    }

    public func runDiagnostics() async throws -> AIODiagnosticsResponse {
        let stack = try await store.loadOrDefault()
        let runtime = await store.loadRuntimeState()
        var checks: [AIODiagnosticCheck] = []

        // 1. Docker Engine Socket
        let dockerReachable = await docker.ping()
        let arch = dockerReachable ? (await docker.daemonArchitecture() ?? "unknown") : "unreachable"
        checks.append(
            AIODiagnosticCheck(
                id: "docker_engine",
                title: "Docker Engine",
                status: dockerReachable ? "pass" : "fail",
                summary: dockerReachable
                    ? "Connected to Docker Engine (\(arch)). Only fynncloud-aio holds /var/run/docker.sock."
                    : "Cannot connect to Docker Engine over /var/run/docker.sock.",
                remediation: dockerReachable
                    ? nil
                    : "Verify Docker is running and mount `-v /var/run/docker.sock:/var/run/docker.sock` on the `fynncloud-aio` container."
            )
        )

        // 2. Disk Space
        if let disk = Self.queryDiskUsage(at: store.dataDirectory) {
            let freeGB = Double(disk.availableBytes) / (1024 * 1024 * 1024)
            let status: String = freeGB < 2.0 ? "fail" : (freeGB < 10.0 ? "warn" : "pass")
            checks.append(
                AIODiagnosticCheck(
                    id: "disk_space",
                    title: "Disk space",
                    status: status,
                    summary: String(format: "%.1f GB available of %.1f GB total.", freeGB, Double(disk.totalBytes) / (1024 * 1024 * 1024)),
                    remediation: status == "pass"
                        ? nil
                        : "Free up host disk space (`docker image prune`) or expand the volume backing `/data` and PostgreSQL before running updates."
                )
            )
        }

        // 3. DNS & Ingress Configuration
        let dnsIPs = await Self.resolveDNSAddressesAsync(for: stack.domain)
        if stack.domain == "localhost" || stack.domain.hasPrefix("127.") {
            checks.append(
                AIODiagnosticCheck(
                    id: "dns_ingress",
                    title: "Domain & ingress",
                    status: "pass",
                    summary: "Local domain '\(stack.domain)' active (\(stack.ingress.mode == .caddy ? "Caddy local CA" : "behind reverse proxy on port \(stack.ingress.httpPort)")).",
                    remediation: nil
                )
            )
        } else if dnsIPs.isEmpty {
            checks.append(
                AIODiagnosticCheck(
                    id: "dns_ingress",
                    title: "DNS resolution",
                    status: "fail",
                    summary: "Domain '\(stack.domain)' did not resolve to any IPv4 or IPv6 address.",
                    remediation: "Create a DNS A (and optional AAAA) record for '\(stack.domain)' pointing to your server's public IP."
                )
            )
        } else {
            checks.append(
                AIODiagnosticCheck(
                    id: "dns_ingress",
                    title: "Domain & ingress",
                    status: "pass",
                    summary: "'\(stack.domain)' resolves to \(dnsIPs.joined(separator: ", ")) (mode: \(stack.ingress.mode.rawValue)).",
                    remediation: nil
                )
            )
        }

        if stack.components.eurooffice.enabled,
           let officeDomain = stack.euroOfficeCustomDomain,
           officeDomain != "localhost" {
            let officeIPs = await Self.resolveDNSAddressesAsync(for: officeDomain)
            checks.append(
                AIODiagnosticCheck(
                    id: "eurooffice_dns",
                    title: "Custom EuroOffice DNS",
                    status: officeIPs.isEmpty ? "fail" : "pass",
                    summary: officeIPs.isEmpty
                        ? "Custom EuroOffice host '\(officeDomain)' has no DNS record."
                        : "Custom EuroOffice host '\(officeDomain)' resolves to \(officeIPs.joined(separator: ", ")).",
                    remediation: officeIPs.isEmpty
                        ? "Point '\(officeDomain)' to this server or leave the custom domain empty to serve at /eurooffice."
                        : nil
                )
            )
        }

        if stack.components.livekit.enabled {
            if let lkDomain = stack.liveKitCustomDomain, lkDomain != "localhost" {
                let lkIPs = await Self.resolveDNSAddressesAsync(for: lkDomain)
                checks.append(
                    AIODiagnosticCheck(
                        id: "livekit_dns",
                        title: "Custom LiveKit DNS",
                        status: lkIPs.isEmpty ? "fail" : "pass",
                        summary: lkIPs.isEmpty
                            ? "Custom LiveKit host '\(lkDomain)' has no DNS record."
                            : "Custom LiveKit host '\(lkDomain)' resolves to \(lkIPs.joined(separator: ", ")).",
                        remediation: lkIPs.isEmpty
                            ? "Point '\(lkDomain)' to this server or leave the custom domain empty to serve at /livekit."
                            : nil
                    )
                )
            }
            let lk = stack.components.livekit
            let turnSummary = lk.turnEnabled ? " and \(lk.turnUdpPort)/UDP (TURN)" : ""
            checks.append(
                AIODiagnosticCheck(
                    id: "livekit_ports",
                    title: "LiveKit media ports",
                    status: "pass",
                    summary: "Signaling via \(stack.resolvedLiveKitURL); media ports \(lk.udpPort)/UDP, \(lk.tcpPort)/TCP\(turnSummary).",
                    remediation: "Ensure inbound \(lk.udpPort)/UDP, \(lk.tcpPort)/TCP\(turnSummary) are allowed in your cloud/host firewall."
                )
            )
        }

        // 4. Secret File Permissions (`0600`)
        let permAudit = await secrets.auditPermissions()
        checks.append(
            AIODiagnosticCheck(
                id: "secret_permissions",
                title: "Secret file permissions",
                status: permAudit.allSecure ? "pass" : "warn",
                summary: permAudit.allSecure
                    ? "All secret files in /data/secrets are locked to owner-only (0600)."
                    : "Found looser permissions on: \(permAudit.insecureFiles.joined(separator: ", ")).",
                remediation: permAudit.allSecure
                    ? nil
                    : "Run `chmod 0600 /data/secrets/*` inside `fynncloud-aio` or trigger stack reconciliation."
            )
        )

        // 5. Core & Optional Container Health
        if dockerReachable {
            let statuses = try await reconciler.inspectComponentStatuses(stack: stack)
            let unhealthy = statuses.filter { $0.enabled && $0.state != "running" }
            checks.append(
                AIODiagnosticCheck(
                    id: "container_health",
                    title: "Container health",
                    status: unhealthy.isEmpty ? "pass" : "fail",
                    summary: unhealthy.isEmpty
                        ? "All \(statuses.filter(\.enabled).count) enabled containers are healthy."
                        : "Degraded containers: \(unhealthy.map { "\($0.containerName) (\($0.state))" }.joined(separator: ", ")).",
                    remediation: unhealthy.isEmpty
                        ? nil
                        : "Inspect container logs (`docker logs <container>`) or run Sync containers in System -> Diagnostics."
                )
            )
        }

        // 6. Backup & Restore Drill Freshness
        if !stack.backup.enabled {
            checks.append(
                AIODiagnosticCheck(
                    id: "backup_health",
                    title: "Backups",
                    status: "warn",
                    summary: "Scheduled backups are disabled.",
                    remediation: "Enable scheduled backups in System -> Backups."
                )
            )
        } else {
            let drillPassed = runtime.lastRestoreDrillPassed ?? false
            let hasRecentBackup = runtime.lastBackupAt.map { Date().timeIntervalSince($0) < 48 * 3600 } ?? false
            let status: String = (hasRecentBackup && drillPassed) ? "pass" : "warn"
            checks.append(
                AIODiagnosticCheck(
                    id: "backup_health",
                    title: "Backups",
                    status: status,
                    summary: hasRecentBackup
                        ? (drillPassed
                            ? "Recent backup verified."
                            : "Backup exists, but restore check hasn't run yet.")
                        : "Backups enabled, no snapshot in the last 48 hours.",
                    remediation: status == "pass"
                        ? nil
                        : "Run a backup and click Verify backup in System -> Backups."
                )
            )
        }

        let overall: String
        if checks.contains(where: { $0.status == "fail" }) {
            overall = "fail"
        } else if checks.contains(where: { $0.status == "warn" }) {
            overall = "warn"
        } else {
            overall = "pass"
        }

        return AIODiagnosticsResponse(checkedAt: Date(), overallStatus: overall, checks: checks)
    }

    /// Generates a support bundle with all secrets, tokens, and credentials redacted.
    public func buildRedactedSupportBundle() async throws -> AIOSupportBundleResponse {
        let stack = try await store.loadOrDefault()
        let runtime = await store.loadRuntimeState()
        let diagnostics = try await runDiagnostics()
        let components = (try? await reconciler.inspectComponentStatuses(stack: stack)) ?? []

        // Redact any embedded credentials in backup repository URIs (e.g. sftp://user:pass@host)
        let safeStack: StackSpec = {
            var copy = stack
            copy.backup.repository = Self.redactURI(copy.backup.repository)
            return copy
        }()

        var lines: [String] = [
            "# FynnCloud AIO Support Bundle (Secrets Redacted)",
            "Generated: \(ISO8601DateFormatter().string(from: Date()))",
            "Overall Health: \(diagnostics.overallStatus.uppercased())",
            "",
            "## Stack Desired State (`stack.yaml`)",
            "```yaml",
            StackYamlCodec.encode(safeStack).trimmingCharacters(in: .whitespacesAndNewlines),
            "```",
            "",
            "## Component Runtime Status",
        ]

        for comp in components {
            lines.append("- **\(comp.id)** (`\(comp.containerName)`): state=`\(comp.state)`, enabled=`\(comp.enabled)`, image=`\(comp.image)`")
        }

        lines.append("")
        lines.append("## Diagnostic Checks")
        for check in diagnostics.checks {
            lines.append("- [\(check.status.uppercased())] **\(check.title)**: \(check.summary)")
            if let rem = check.remediation {
                lines.append("  - Fix: \(rem)")
            }
        }

        lines.append("")
        lines.append("## Operational Telemetry")
        lines.append("- Last Reconciled: \(runtime.lastReconciledAt.map { ISO8601DateFormatter().string(from: $0) } ?? "never")")
        lines.append("- Last Backup: \(runtime.lastBackupAt.map { ISO8601DateFormatter().string(from: $0) } ?? "never") (snapshot: \(runtime.lastBackupSnapshotId ?? "none"))")
        lines.append("- Last Restore Drill Passed: \(runtime.lastRestoreDrillPassed.map(String.init) ?? "untested")")
        if let err = runtime.lastUpdateError {
            lines.append("- Last Update Note: \(Self.redactSecretsInText(err))")
        }

        return AIOSupportBundleResponse(markdown: lines.joined(separator: "\n") + "\n")
    }

    public static func redactURI(_ raw: String) -> String {
        guard let atIdx = raw.firstIndex(of: "@"),
              let schemeRange = raw.range(of: "://"),
              schemeRange.upperBound < atIdx
        else {
            return raw
        }
        return String(raw[..<schemeRange.upperBound]) + "[REDACTED]@" + String(raw[raw.index(after: atIdx)...])
    }

    public static func redactSecretsInText(_ text: String) -> String {
        var result = text
        let patterns: [(String, String)] = [
            ("(?i)(password|secret|token|key|pgpassword|restic_password|aws_secret_access_key)\\s*=\\s*([^\\s&\"',;]+)", "$1=[REDACTED]"),
            ("(?i)(\"(?:password|secret|token|key|apiSecret|backupPassword|databasePassword|encryptionKey)\"\\s*:\\s*\")([^\"]+)(\")", "$1[REDACTED]$3"),
            ("([a-zA-Z][a-zA-Z0-9+.-]*://)([^\\s/@]+)@", "$1[REDACTED]@"),
            ("(?i)(Bearer\\s+)([A-Za-z0-9._~+/=-]+)", "$1[REDACTED]"),
        ]
        for (pattern, replacement) in patterns {
            result = result.replacingOccurrences(of: pattern, with: replacement, options: .regularExpression)
        }
        return result
    }
}

