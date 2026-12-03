import AsyncHTTPClient
import Foundation
import NIOCore
import NIOHTTP1
import Vapor

public struct DockerMountInfo: Sendable, Equatable {
    public let type: String
    public let name: String?
    public let source: String
    public let destination: String

    public init(type: String, name: String?, source: String, destination: String) {
        self.type = type
        self.name = name
        self.source = source
        self.destination = destination
    }

    /// Docker bind-spec source: volume name for named volumes, or host path for bind mounts.
    public var bindSource: String {
        if type == "volume", let name, !name.isEmpty {
            return name
        }
        return source
    }
}

public struct DockerPortBinding: Sendable, Equatable {
    public let hostIP: String
    public let hostPort: String

    public init(hostIP: String, hostPort: String) {
        self.hostIP = hostIP
        self.hostPort = hostPort
    }
}

public struct DockerContainerDetails: Sendable {
    public let id: String
    public let name: String
    public let configImage: String
    public let running: Bool
    public let env: [String]
    public let cmd: [String]
    public let labels: [String: String]
    public let mounts: [DockerMountInfo]
    public let portBindings: [String: [DockerPortBinding]]

    public init(
        id: String,
        name: String,
        configImage: String,
        running: Bool,
        env: [String],
        cmd: [String],
        labels: [String: String],
        mounts: [DockerMountInfo],
        portBindings: [String: [DockerPortBinding]]
    ) {
        self.id = id
        self.name = name
        self.configImage = configImage
        self.running = running
        self.env = env
        self.cmd = cmd
        self.labels = labels
        self.mounts = mounts
        self.portBindings = portBindings
    }

    public func mount(at destination: String) -> DockerMountInfo? {
        let normalized = destination.hasSuffix("/") && destination.count > 1
            ? String(destination.dropLast())
            : destination
        return mounts.first { mount in
            let d = mount.destination.hasSuffix("/") && mount.destination.count > 1
                ? String(mount.destination.dropLast())
                : mount.destination
            return d == normalized
        }
    }

    public var envMap: [String: String] {
        var out: [String: String] = [:]
        for entry in env {
            guard let eq = entry.firstIndex(of: "=") else { continue }
            let key = String(entry[..<eq])
            let val = String(entry[entry.index(after: eq)...])
            out[key] = val
        }
        return out
    }
}

public struct DockerContainerInspection: Sendable {
    public let id: String
    public let imageId: String
    public let configImage: String
    public let running: Bool
    public let status: String
    public let healthStatus: String? // "healthy", "unhealthy", "starting", nil
    public let labels: [String: String]
    public let networks: Set<String>
    public let publishedLoopbackPorts: [String: String]
}

public struct DockerImageInspection: Sendable {
    public let id: String
    public let repoDigests: [String]
    public let repoTags: [String]
}

public struct DockerSelfContainerInfo: Sendable {
    public let id: String
    public let name: String
    public let image: String
    public let dataMountSource: String?
    public let dockerSocketSource: String?
    public let env: [String]

    public init(
        id: String,
        name: String,
        image: String,
        dataMountSource: String?,
        dockerSocketSource: String?,
        env: [String] = []
    ) {
        self.id = id
        self.name = name
        self.image = image
        self.dataMountSource = dataMountSource
        self.dockerSocketSource = dockerSocketSource
        self.env = env
    }
}

/// Docker Engine HTTP client speaking over `/var/run/docker.sock`.
public struct DockerEngineClient: Sendable {
    private static let strictURLComponentAllowed: CharacterSet = {
        var set = CharacterSet.alphanumerics
        set.insert(charactersIn: "-._~")
        return set
    }()

    public static func encodePathSegment(_ raw: String) -> String {
        raw.addingPercentEncoding(withAllowedCharacters: strictURLComponentAllowed) ?? raw
    }

    public static func encodeQueryValue(_ raw: String) -> String {
        raw.addingPercentEncoding(withAllowedCharacters: strictURLComponentAllowed) ?? raw
    }
    public let baseURL: String
    private let client: HTTPClient

    public init(socketPathOrURL: String = "/var/run/docker.sock", client: HTTPClient) {
        self.baseURL = Self.normalizeDockerEndpoint(socketPathOrURL)
        self.client = client
    }

    public static func normalizeDockerEndpoint(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let noSlash = trimmed.hasSuffix("/") ? String(trimmed.dropLast()) : trimmed
        if noSlash.hasPrefix("http://") || noSlash.hasPrefix("https://") || noSlash.hasPrefix("http+unix://") {
            return noSlash
        }
        let socketPath = noSlash.hasPrefix("unix://") ? String(noSlash.dropFirst("unix://".count)) : noSlash
        let encoded = socketPath.addingPercentEncoding(withAllowedCharacters: .urlHostAllowed) ?? socketPath
        return "http+unix://\(encoded)"
    }

    private func makeRequest(
        _ method: HTTPMethod = .GET,
        path: String,
        contentType: String? = nil,
        body: HTTPClientRequest.Body? = nil
    ) -> HTTPClientRequest {
        var req = HTTPClientRequest(url: "\(baseURL)\(path)")
        req.method = method
        if baseURL.hasPrefix("http+unix://") || baseURL.hasPrefix("https+unix://") {
            // AsyncHTTPClient leaves Host nil for unixSocket targets, which Docker Engine's HTTP/1.1 parser rejects with 400.
            req.headers.replaceOrAdd(name: "Host", value: "localhost")
            // Local AF_UNIX connects are sub-millisecond; closing after each request avoids reusing stale or
            // half-closed HTTP/1.1 keep-alive sockets against dockerd (which can stall until deadlineExceeded).
            req.headers.replaceOrAdd(name: "Connection", value: "close")
        }
        if let contentType {
            req.headers.replaceOrAdd(name: "Content-Type", value: contentType)
        }
        if let body {
            req.body = body
        }
        return req
    }

    private static func isTransientTransportError(_ error: any Error) -> Bool {
        if let httpErr = error as? HTTPClientError {
            return httpErr == .deadlineExceeded
                || httpErr == .connectTimeout
                || httpErr == .readTimeout
                || httpErr == .remoteConnectionClosed
                || httpErr == .getConnectionFromPoolTimeout
        }
        if let chErr = error as? ChannelError, chErr == .ioOnClosedChannel {
            return true
        }
        return false
    }

    private func executeIdempotentAndCollect(
        _ request: HTTPClientRequest,
        timeout: TimeAmount,
        maxBytes: Int,
        maxAttempts: Int = 3,
        operation: String
    ) async throws -> (HTTPResponseStatus, ByteBuffer) {
        let attempts = max(1, maxAttempts)
        var lastError: (any Error)?
        for attempt in 1...attempts {
            do {
                let res = try await client.execute(request, timeout: timeout)
                let buf = try await res.body.collect(upTo: maxBytes)
                return (res.status, buf)
            } catch {
                lastError = error
                guard attempt < attempts, Self.isTransientTransportError(error) else {
                    break
                }
                let backoffNs = UInt64(attempt) * 300_000_000
                try? await Task.sleep(nanoseconds: backoffNs)
            }
        }
        if let err = lastError, Self.isTransientTransportError(err) {
            throw Abort(
                .gatewayTimeout,
                reason: "Docker Engine timed out while \(operation) after \(attempts) attempt(s) (\(err)). Check Docker daemon load and retry."
            )
        }
        throw lastError!
    }

    // MARK: - Daemon Info & Ping

    public func ping() async -> Bool {
        let req = makeRequest(.GET, path: "/_ping")
        do {
            let (status, _) = try await executeIdempotentAndCollect(
                req,
                timeout: .seconds(3),
                maxBytes: 1024,
                maxAttempts: 1,
                operation: "pinging Docker Engine"
            )
            return status == .ok
        } catch {
            return false
        }
    }

    public func daemonArchitecture() async -> String? {
        let req = makeRequest(.GET, path: "/version")
        guard let (status, buf) = try? await executeIdempotentAndCollect(
            req,
            timeout: .seconds(10),
            maxBytes: 64 * 1024,
            maxAttempts: 2,
            operation: "reading Docker Engine version"
        ),
              status == .ok,
              let json = try? JSONSerialization.jsonObject(with: Data(buffer: buf)) as? [String: Any]
        else {
            return nil
        }
        return json["Arch"] as? String
    }

    // MARK: - Networks & Volumes

    public func ensureNetwork(name: String, isInternal: Bool) async throws {
        let encodedName = Self.encodePathSegment(name)
        let inspectReq = makeRequest(.GET, path: "/networks/\(encodedName)")
        let (inspectStatus, _) = try await executeIdempotentAndCollect(
            inspectReq,
            timeout: .seconds(15),
            maxBytes: 64 * 1024,
            maxAttempts: 2,
            operation: "inspecting network '\(name)'"
        )
        if inspectStatus == .ok {
            return
        }

        let payload: [String: Any] = [
            "Name": name,
            "Driver": "bridge",
            "Internal": isInternal,
            "Attachable": !isInternal,
            "CheckDuplicate": true,
            "Labels": ["ch.fynncloud.aio.managed": "true"],
        ]
        let body = try JSONSerialization.data(withJSONObject: payload)
        let createReq = makeRequest(.POST, path: "/networks/create", contentType: "application/json", body: .bytes(body))

        let createRes = try await client.execute(createReq, timeout: .seconds(15))
        let resBuf = try await createRes.body.collect(upTo: 32 * 1024)
        guard createRes.status == .created || createRes.status == .ok || createRes.status == .conflict else {
            throw Abort(.badGateway, reason: "Failed to create Docker network '\(name)': \(String(buffer: resBuf))")
        }
    }

    public func connectContainer(
        containerName: String,
        toNetwork networkName: String,
        aliases: [String] = []
    ) async throws {
        var payload: [String: Any] = ["Container": containerName]
        if !aliases.isEmpty {
            payload["EndpointConfig"] = ["Aliases": aliases]
        }
        let body = try JSONSerialization.data(withJSONObject: payload)
        let encodedNet = Self.encodePathSegment(networkName)
        let req = makeRequest(.POST, path: "/networks/\(encodedNet)/connect", contentType: "application/json", body: .bytes(body))

        let res = try await client.execute(req, timeout: .seconds(15))
        let buf = try await res.body.collect(upTo: 16 * 1024)
        // 403/409 from Docker means "endpoint already exists in network", which is idempotent.
        if res.status == .ok || res.status == .noContent || res.status == .forbidden || res.status == .conflict {
            return
        }
        throw Abort(.badGateway, reason: "Failed to connect '\(containerName)' to '\(networkName)': \(String(buffer: buf))")
    }

    public func disconnectContainer(containerName: String, fromNetwork networkName: String, force: Bool = true) async {
        let payload: [String: Any] = ["Container": containerName, "Force": force]
        guard let body = try? JSONSerialization.data(withJSONObject: payload) else { return }
        let encodedNet = Self.encodePathSegment(networkName)
        let req = makeRequest(.POST, path: "/networks/\(encodedNet)/disconnect", contentType: "application/json", body: .bytes(body))
        if let res = try? await client.execute(req, timeout: .seconds(10)) {
            _ = try? await res.body.collect(upTo: 8 * 1024)
        }
    }

    public func removeNetwork(name: String) async {
        let encodedNet = Self.encodePathSegment(name)
        let req = makeRequest(.DELETE, path: "/networks/\(encodedNet)")
        if let res = try? await client.execute(req, timeout: .seconds(10)) {
            _ = try? await res.body.collect(upTo: 8 * 1024)
        }
    }

    public func listNetworks(prefix: String) async -> [String] {
        let req = makeRequest(.GET, path: "/networks")
        guard let (status, buf) = try? await executeIdempotentAndCollect(
            req,
            timeout: .seconds(15),
            maxBytes: 2 * 1024 * 1024,
            maxAttempts: 2,
            operation: "listing networks"
        ),
              status == .ok,
              let networks = try? JSONSerialization.jsonObject(with: Data(buffer: buf)) as? [[String: Any]]
        else {
            return []
        }
        return networks
            .compactMap { $0["Name"] as? String }
            .filter { $0.hasPrefix(prefix) }
            .sorted()
    }

    public func ensureVolume(name: String, labels: [String: String] = ["ch.fynncloud.aio.managed": "true"]) async throws {
        let payload: [String: Any] = [
            "Name": name,
            "Labels": labels,
        ]
        let body = try JSONSerialization.data(withJSONObject: payload)
        let req = makeRequest(.POST, path: "/volumes/create", contentType: "application/json", body: .bytes(body))

        let res = try await client.execute(req, timeout: .seconds(15))
        let buf = try await res.body.collect(upTo: 16 * 1024)
        guard res.status == .created || res.status == .ok else {
            throw Abort(.badGateway, reason: "Failed to create volume '\(name)': \(String(buffer: buf))")
        }
    }

    public func volumeExists(name: String) async -> Bool {
        let encodedName = Self.encodePathSegment(name)
        let req = makeRequest(.GET, path: "/volumes/\(encodedName)")
        guard let (status, _) = try? await executeIdempotentAndCollect(
            req,
            timeout: .seconds(15),
            maxBytes: 16 * 1024,
            maxAttempts: 2,
            operation: "checking volume '\(name)'"
        ) else {
            return false
        }
        return status == .ok
    }

    public func listVolumes(prefix: String) async -> [String] {
        let req = makeRequest(.GET, path: "/volumes")
        guard let (status, buf) = try? await executeIdempotentAndCollect(
            req,
            timeout: .seconds(15),
            maxBytes: 2 * 1024 * 1024,
            maxAttempts: 2,
            operation: "listing volumes"
        ),
              status == .ok,
              let json = try? JSONSerialization.jsonObject(with: Data(buffer: buf)) as? [String: Any],
              let volumes = json["Volumes"] as? [[String: Any]]
        else {
            return []
        }
        return volumes
            .compactMap { $0["Name"] as? String }
            .filter { $0.hasPrefix(prefix) }
            .sorted()
    }

    public func listRunningContainers(namePrefix: String) async -> [String] {
        await listContainers(namePrefix: namePrefix, includeStopped: false)
    }

    public func listContainers(namePrefix: String, includeStopped: Bool = false) async -> [String] {
        let path = includeStopped ? "/containers/json?all=true" : "/containers/json"
        let req = makeRequest(.GET, path: path)
        guard let (status, buf) = try? await executeIdempotentAndCollect(
            req,
            timeout: .seconds(15),
            maxBytes: 2 * 1024 * 1024,
            maxAttempts: 2,
            operation: "listing containers"
        ),
              status == .ok,
              let containers = try? JSONSerialization.jsonObject(with: Data(buffer: buf)) as? [[String: Any]]
        else {
            return []
        }
        var matched: [String] = []
        for c in containers {
            guard let names = c["Names"] as? [String] else { continue }
            for rawName in names {
                let clean = rawName.hasPrefix("/") ? String(rawName.dropFirst()) : rawName
                if clean.hasPrefix(namePrefix) {
                    matched.append(clean)
                }
            }
        }
        return matched.sorted()
    }

    public func volumeHasData(source: String, carrierImage: String) async throws -> Bool {
        let (code, _) = try await runEphemeralJob(
            namePrefix: "fynncloud-volcheck",
            image: carrierImage,
            entrypoint: [],
            cmd: ["sh", "-c", "[ -n \"$(ls -A /target 2>/dev/null)\" ]"],
            env: [],
            network: "none",
            binds: ["\(source):/target:ro"],
            capAdd: ["DAC_READ_SEARCH"],
            timeoutSeconds: 60
        )
        return code == 0
    }

    public func copyVolumeData(
        fromSource: String,
        toVolume: String,
        carrierImage: String,
        clearDestination: Bool = false
    ) async throws {
        if !toVolume.hasPrefix("/") {
            try await ensureVolume(name: toVolume)
        }
        let script = clearDestination
            ? "find /dst -mindepth 1 -delete && if [ -n \"$(ls -A /src 2>/dev/null)\" ]; then cp -a /src/. /dst/; fi"
            : "if [ -n \"$(ls -A /src 2>/dev/null)\" ]; then cp -a /src/. /dst/; fi"
        let (code, output) = try await runEphemeralJob(
            namePrefix: "fynncloud-volcopy",
            image: carrierImage,
            entrypoint: [],
            cmd: ["sh", "-c", script],
            env: [],
            network: "none",
            binds: [
                "\(fromSource):/src:ro",
                "\(toVolume):/dst",
            ],
            capAdd: ["CHOWN", "FOWNER", "DAC_OVERRIDE", "DAC_READ_SEARCH"],
            timeoutSeconds: 1800
        )
        guard code == 0 else {
            throw Abort(.badGateway, reason: "Volume copy '\(fromSource)' -> '\(toVolume)' failed (exit \(code)): \(output)")
        }
    }

    public func removeVolume(name: String) async throws {
        let encodedName = Self.encodePathSegment(name)
        let req = makeRequest(.DELETE, path: "/volumes/\(encodedName)")
        let res = try await client.execute(req, timeout: .seconds(15))
        _ = try? await res.body.collect(upTo: 16 * 1024)
        guard res.status == .noContent || res.status == .ok || res.status == .notFound else {
            throw Abort(.badGateway, reason: "Failed to remove volume '\(name)': HTTP \(res.status.code)")
        }
    }

    public struct TarFileEntry: Sendable {
        public let name: String
        public let data: Data
        public let mode: Int
        public let uid: Int
        public let gid: Int

        public init(name: String, data: Data, mode: Int = 0o444, uid: Int = 0, gid: Int = 0) {
            self.name = name
            self.data = data
            self.mode = mode
            self.uid = uid
            self.gid = gid
        }
    }

    /// Populates a named Docker volume using `PUT /containers/{id}/archive` on a created (never started)
    /// container, so runtime containers can mount the volume `:ro` with zero host-path assumptions.
    public func populateVolume(
        volumeName: String,
        files: [TarFileEntry],
        carrierImage: String
    ) async throws {
        try await ensureVolume(name: volumeName)
        try await ensureImage(reference: carrierImage)

        let tempName = "fynncloud-aio-volseed-\(UUID().uuidString.prefix(12).lowercased())"
        let payload: [String: Any] = [
            "Image": carrierImage,
            "Cmd": ["true"],
            "Labels": ["ch.fynncloud.aio.job": "true"],
            "HostConfig": [
                "NetworkMode": "none",
                "CapDrop": ["ALL"],
                "SecurityOpt": ["no-new-privileges:true"],
                "Privileged": false,
                "IpcMode": "private",
                "Binds": ["\(volumeName):/target"],
            ],
        ]

        try await createContainer(name: tempName, payload: payload)
        do {
            let tarBytes = Self.buildTarArchive(files: files)
            let encodedTemp = Self.encodePathSegment(tempName)
            let req = makeRequest(.PUT, path: "/containers/\(encodedTemp)/archive?path=/target", contentType: "application/x-tar", body: .bytes(tarBytes))

            let res = try await client.execute(req, timeout: .seconds(15))
            let buf = try await res.body.collect(upTo: 16 * 1024)
            guard res.status == .ok else {
                throw Abort(.badGateway, reason: "Failed to seed volume '\(volumeName)': \(String(buffer: buf))")
            }
            try? await removeContainerIfPresent(name: tempName)
        } catch {
            try? await removeContainerIfPresent(name: tempName)
            throw error
        }
    }

    /// Builds an in-memory POSIX ustar archive for small configuration/secret files.
    public static func buildTarArchive(files: [TarFileEntry], mtime: Int = 1_700_000_000) -> Data {
        var archive = Data()

        func writeASCII(_ str: String, into buffer: inout [UInt8], offset: Int, maxLength: Int) {
            let utf8 = Array(str.utf8.prefix(maxLength))
            for (idx, b) in utf8.enumerated() {
                buffer[offset + idx] = b
            }
        }

        func writeOctal(_ value: Int, digits: Int, into buffer: inout [UInt8], offset: Int) {
            let oct = String(value, radix: 8)
            let padded = String(repeating: "0", count: max(0, digits - oct.count)) + oct
            writeASCII(padded, into: &buffer, offset: offset, maxLength: digits)
            if offset + digits < buffer.count {
                buffer[offset + digits] = 0
            }
        }

        for entry in files {
            var header = [UInt8](repeating: 0, count: 512)
            let cleanName = entry.name.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            writeASCII(cleanName, into: &header, offset: 0, maxLength: 99)
            writeOctal(entry.mode, digits: 7, into: &header, offset: 100)
            writeOctal(entry.uid, digits: 7, into: &header, offset: 108) // uid
            writeOctal(entry.gid, digits: 7, into: &header, offset: 116) // gid
            writeOctal(entry.data.count, digits: 11, into: &header, offset: 124)
            writeOctal(mtime, digits: 11, into: &header, offset: 136)

            // Checksum field (148..<156) filled with spaces during calculation
            for i in 148..<156 { header[i] = 0x20 }
            header[156] = 0x30 // '0' regular file
            writeASCII("ustar", into: &header, offset: 257, maxLength: 5)
            header[262] = 0
            writeASCII("00", into: &header, offset: 263, maxLength: 2)

            let sum = header.reduce(0) { $0 + Int($1) }
            writeOctal(sum, digits: 6, into: &header, offset: 148)
            header[154] = 0
            header[155] = 0x20

            archive.append(contentsOf: header)
            archive.append(entry.data)
            let remainder = entry.data.count % 512
            if remainder != 0 {
                archive.append(Data(repeating: 0, count: 512 - remainder))
            }
        }

        // End-of-archive marker: two 512-byte zero blocks
        archive.append(Data(repeating: 0, count: 1024))
        return archive
    }

    // MARK: - Images

    public func imageExists(reference: String) async -> Bool {
        await inspectImage(reference: reference) != nil
    }

    public func inspectImage(reference: String) async -> DockerImageInspection? {
        let encoded = Self.encodePathSegment(reference)
        let inspectReq = makeRequest(.GET, path: "/images/\(encoded)/json")
        guard let (status, buf) = try? await executeIdempotentAndCollect(
            inspectReq,
            timeout: .seconds(15),
            maxBytes: 256 * 1024,
            maxAttempts: 2,
            operation: "inspecting image '\(reference)'"
        ),
              status == .ok,
              let json = try? JSONSerialization.jsonObject(with: Data(buffer: buf)) as? [String: Any]
        else {
            return nil
        }
        let id = (json["Id"] as? String) ?? ""
        let repoDigests = (json["RepoDigests"] as? [String]) ?? []
        let repoTags = (json["RepoTags"] as? [String]) ?? []
        return DockerImageInspection(id: id, repoDigests: repoDigests, repoTags: repoTags)
    }

    public func ensureImage(reference: String, forcePull: Bool = false) async throws {
        if !forcePull, await imageExists(reference: reference) {
            return
        }

        let queryImage = Self.encodeQueryValue(reference)
        let pullReq = makeRequest(.POST, path: "/images/create?fromImage=\(queryImage)")
        let pullRes = try await client.execute(pullReq, timeout: .seconds(600))
        guard pullRes.status == .ok else {
            let errBuf = (try? await pullRes.body.collect(upTo: 256 * 1024)) ?? ByteBuffer()
            let errText = String(buffer: errBuf)
            var detail: String? = nil
            if let data = errText.data(using: .utf8),
               let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               let msg = obj["message"] as? String, !msg.isEmpty {
                detail = msg
            }
            let suffix = detail.map { " (\($0))" } ?? ""
            throw Abort(.badGateway, reason: "Failed to pull image '\(reference)': HTTP \(pullRes.status.code)\(suffix)")
        }

        // Stream NDJSON progress lines incrementally so multi-GB images (e.g. EuroOffice) never hit a memory cap.
        var pending = Data()
        func checkLine(_ lineData: Data) throws {
            guard !lineData.isEmpty else { return }
            if let obj = try? JSONSerialization.jsonObject(with: lineData) as? [String: Any],
               let errMsg = (obj["error"] as? String) ?? ((obj["errorDetail"] as? [String: Any])?["message"] as? String),
               !errMsg.isEmpty
            {
                throw Abort(.badGateway, reason: "Failed to pull image '\(reference)': \(errMsg)")
            }
        }

        for try await var chunk in pullRes.body {
            guard let bytes = chunk.readBytes(length: chunk.readableBytes) else { continue }
            pending.append(contentsOf: bytes)
            while let nlIdx = pending.firstIndex(of: 0x0A) {
                let lineData = pending.subdata(in: pending.startIndex..<nlIdx)
                pending.removeSubrange(pending.startIndex...nlIdx)
                try checkLine(lineData)
            }
            if pending.count > 1024 * 1024 {
                pending.removeAll(keepingCapacity: true)
            }
        }
        try checkLine(pending)
    }

    // MARK: - Containers

    public func inspectContainer(name: String) async throws -> DockerContainerInspection? {
        let encodedName = Self.encodePathSegment(name)
        let req = makeRequest(.GET, path: "/containers/\(encodedName)/json")
        let (httpStatus, buf) = try await executeIdempotentAndCollect(
            req,
            timeout: .seconds(20),
            maxBytes: 512 * 1024,
            maxAttempts: 3,
            operation: "inspecting container '\(name)'"
        )
        if httpStatus == .notFound {
            return nil
        }
        guard httpStatus == .ok,
              let json = try JSONSerialization.jsonObject(with: Data(buffer: buf)) as? [String: Any]
        else {
            throw Abort(.badGateway, reason: "Failed to inspect container '\(name)': HTTP \(httpStatus.code)")
        }

        let id = (json["Id"] as? String) ?? ""
        let imageId = (json["Image"] as? String) ?? ""
        let stateDict = (json["State"] as? [String: Any]) ?? [:]
        let running = (stateDict["Running"] as? Bool) ?? false
        let status = (stateDict["Status"] as? String) ?? "unknown"
        let healthStatus = (stateDict["Health"] as? [String: Any])?["Status"] as? String

        let configDict = (json["Config"] as? [String: Any]) ?? [:]
        let configImage = (configDict["Image"] as? String) ?? ""
        let labels = (configDict["Labels"] as? [String: String]) ?? [:]

        let netSettings = (json["NetworkSettings"] as? [String: Any]) ?? [:]
        let netMap = (netSettings["Networks"] as? [String: Any]) ?? [:]
        let networks = Set(netMap.keys)

        var loopbackPorts: [String: String] = [:]
        if let portsMap = netSettings["Ports"] as? [String: Any] {
            for (portKey, bindingsAny) in portsMap {
                if let bindings = bindingsAny as? [[String: Any]],
                   let first = bindings.first,
                   let hostPort = first["HostPort"] as? String,
                   !hostPort.isEmpty {
                    loopbackPorts[portKey] = hostPort
                }
            }
        }

        return DockerContainerInspection(
            id: id,
            imageId: imageId,
            configImage: configImage,
            running: running,
            status: status,
            healthStatus: healthStatus,
            labels: labels,
            networks: networks,
            publishedLoopbackPorts: loopbackPorts
        )
    }

    public func inspectContainerDetailed(name: String) async throws -> DockerContainerDetails? {
        let encodedName = Self.encodePathSegment(name)
        let req = makeRequest(.GET, path: "/containers/\(encodedName)/json")
        let (httpStatus, buf) = try await executeIdempotentAndCollect(
            req,
            timeout: .seconds(20),
            maxBytes: 512 * 1024,
            maxAttempts: 3,
            operation: "inspecting container '\(name)'"
        )
        if httpStatus == .notFound {
            return nil
        }
        guard httpStatus == .ok,
              let json = try JSONSerialization.jsonObject(with: Data(buffer: buf)) as? [String: Any]
        else {
            throw Abort(.badGateway, reason: "Failed to inspect container '\(name)': HTTP \(httpStatus.code)")
        }

        let id = (json["Id"] as? String) ?? ""
        let rawName = (json["Name"] as? String) ?? name
        let cleanName = rawName.hasPrefix("/") ? String(rawName.dropFirst()) : rawName
        let stateDict = (json["State"] as? [String: Any]) ?? [:]
        let running = (stateDict["Running"] as? Bool) ?? false

        let configDict = (json["Config"] as? [String: Any]) ?? [:]
        let configImage = (configDict["Image"] as? String) ?? ""
        let env = (configDict["Env"] as? [String]) ?? []
        let cmd = (configDict["Cmd"] as? [String]) ?? []
        let labels = (configDict["Labels"] as? [String: String]) ?? [:]

        var mounts: [DockerMountInfo] = []
        if let rawMounts = json["Mounts"] as? [[String: Any]] {
            for mount in rawMounts {
                guard let dest = mount["Destination"] as? String, !dest.isEmpty else { continue }
                let type = (mount["Type"] as? String) ?? ""
                let volName = mount["Name"] as? String
                let src = (mount["Source"] as? String) ?? ""
                mounts.append(DockerMountInfo(type: type, name: volName, source: src, destination: dest))
            }
        }

        var portBindings: [String: [DockerPortBinding]] = [:]
        if let hostConfig = json["HostConfig"] as? [String: Any],
           let rawBindings = hostConfig["PortBindings"] as? [String: Any]
        {
            for (portKey, bindingsAny) in rawBindings {
                guard let list = bindingsAny as? [[String: Any]] else { continue }
                let parsed = list.compactMap { item -> DockerPortBinding? in
                    guard let hostPort = item["HostPort"] as? String, !hostPort.isEmpty else { return nil }
                    let hostIP = (item["HostIp"] as? String) ?? ""
                    return DockerPortBinding(hostIP: hostIP, hostPort: hostPort)
                }
                if !parsed.isEmpty {
                    portBindings[portKey] = parsed
                }
            }
        }

        return DockerContainerDetails(
            id: id,
            name: cleanName,
            configImage: configImage,
            running: running,
            env: env,
            cmd: cmd,
            labels: labels,
            mounts: mounts,
            portBindings: portBindings
        )
    }

    private static func parseMountsAndEnv(from json: [String: Any]) -> (dataMountSource: String?, dockerSocketSource: String?, env: [String]) {
        let configDict = (json["Config"] as? [String: Any]) ?? [:]
        let env = (configDict["Env"] as? [String]) ?? []

        var dataMountSource: String?
        var dockerSocketSource: String?
        if let mounts = json["Mounts"] as? [[String: Any]] {
            for mount in mounts {
                let dest = mount["Destination"] as? String
                let type = mount["Type"] as? String
                if dest == "/data" {
                    if type == "volume", let volName = mount["Name"] as? String, !volName.isEmpty {
                        dataMountSource = volName
                    } else if let src = mount["Source"] as? String, !src.isEmpty {
                        dataMountSource = src
                    }
                } else if dest == "/var/run/docker.sock", let src = mount["Source"] as? String, !src.isEmpty {
                    dockerSocketSource = src
                }
            }
        }
        return (dataMountSource, dockerSocketSource, env)
    }

    public func inspectCurrentContainer() async -> DockerSelfContainerInfo? {
        let hostId = (Environment.get("HOSTNAME") ?? ProcessInfo.processInfo.hostName)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !hostId.isEmpty else { return nil }

        let encoded = Self.encodePathSegment(hostId)
        let req = makeRequest(.GET, path: "/containers/\(encoded)/json")
        guard let (status, buf) = try? await executeIdempotentAndCollect(
            req,
            timeout: .seconds(10),
            maxBytes: 512 * 1024,
            maxAttempts: 2,
            operation: "inspecting current AIO container"
        ),
              status == .ok,
              let json = try? JSONSerialization.jsonObject(with: Data(buffer: buf)) as? [String: Any]
        else {
            return nil
        }

        let id = (json["Id"] as? String) ?? hostId
        let name = (json["Name"] as? String) ?? ""
        let configDict = (json["Config"] as? [String: Any]) ?? [:]
        let image = (configDict["Image"] as? String) ?? "ghcr.io/fynncloudproject/aio:stable"
        let parsed = Self.parseMountsAndEnv(from: json)

        return DockerSelfContainerInfo(
            id: id,
            name: name,
            image: image,
            dataMountSource: parsed.dataMountSource,
            dockerSocketSource: parsed.dockerSocketSource,
            env: parsed.env
        )
    }

    public func createContainer(name: String, payload: [String: Any]) async throws {
        let body = try JSONSerialization.data(withJSONObject: payload)
        try await createContainer(name: name, payloadData: body)
    }

    public func createContainer(name: String, payloadData: Data) async throws {
        let encodedName = Self.encodeQueryValue(name)
        let req = makeRequest(.POST, path: "/containers/create?name=\(encodedName)", contentType: "application/json", body: .bytes(payloadData))

        let res = try await client.execute(req, timeout: .seconds(30))
        let buf = try await res.body.collect(upTo: 64 * 1024)
        guard res.status == .created || res.status == .ok else {
            throw Abort(.badGateway, reason: "Failed to create container '\(name)': \(String(buffer: buf))")
        }
    }

    public func startContainer(name: String) async throws {
        let encodedName = Self.encodePathSegment(name)
        let req = makeRequest(.POST, path: "/containers/\(encodedName)/start")
        let res = try await client.execute(req, timeout: .seconds(30))
        let buf = try await res.body.collect(upTo: 16 * 1024)
        if res.status == .notFound {
            throw Abort(.notFound, reason: "Container '\(name)' not found")
        }
        guard res.status == .noContent || res.status == .notModified || res.status == .ok else {
            throw Abort(.badGateway, reason: "Failed to start container '\(name)': \(String(buffer: buf))")
        }
    }

    public func stopContainer(name: String, timeoutSeconds: Int = 15) async throws {
        let encodedName = Self.encodePathSegment(name)
        let req = makeRequest(.POST, path: "/containers/\(encodedName)/stop?t=\(timeoutSeconds)")
        let res = try await client.execute(req, timeout: .seconds(Int64(timeoutSeconds + 15)))
        _ = try? await res.body.collect(upTo: 16 * 1024)
        guard res.status == .noContent || res.status == .notModified || res.status == .notFound || res.status == .ok else {
            throw Abort(.badGateway, reason: "Failed to stop container '\(name)': HTTP \(res.status.code)")
        }
    }

    public func restartContainer(name: String, timeoutSeconds: Int = 15) async throws {
        let encodedName = Self.encodePathSegment(name)
        let req = makeRequest(.POST, path: "/containers/\(encodedName)/restart?t=\(timeoutSeconds)")
        let res = try await client.execute(req, timeout: .seconds(Int64(timeoutSeconds + 20)))
        _ = try? await res.body.collect(upTo: 16 * 1024)
        if res.status == .notFound {
            throw Abort(.notFound, reason: "Container '\(name)' not found")
        }
        guard res.status == .noContent || res.status == .ok else {
            throw Abort(.badGateway, reason: "Failed to restart container '\(name)': HTTP \(res.status.code)")
        }
    }

    public func removeContainerIfPresent(name: String) async throws {
        try? await stopContainer(name: name, timeoutSeconds: 10)
        let encodedName = Self.encodePathSegment(name)
        let req = makeRequest(.DELETE, path: "/containers/\(encodedName)?force=true")
        let res = try await client.execute(req, timeout: .seconds(20))
        _ = try? await res.body.collect(upTo: 16 * 1024)
        guard res.status == .noContent || res.status == .ok || res.status == .notFound else {
            throw Abort(.badGateway, reason: "Failed to remove container '\(name)': HTTP \(res.status.code)")
        }
    }

    public func inspectContainerMounts(name: String) async -> (dataMountSource: String?, dockerSocketSource: String?, env: [String]) {
        let encoded = Self.encodePathSegment(name)
        let req = makeRequest(.GET, path: "/containers/\(encoded)/json")
        guard let (status, buf) = try? await executeIdempotentAndCollect(
            req,
            timeout: .seconds(10),
            maxBytes: 512 * 1024,
            maxAttempts: 2,
            operation: "inspecting mounts for '\(name)'"
        ),
              status == .ok,
              let json = try? JSONSerialization.jsonObject(with: Data(buffer: buf)) as? [String: Any]
        else {
            return (nil, nil, [])
        }
        return Self.parseMountsAndEnv(from: json)
    }

    /// Spawns a detached, auto-removed (`--rm`) one-shot container (used for `fynncloud-aio` self-swap handoffs).
    @discardableResult
    public func spawnDetachedEphemeralContainer(
        namePrefix: String,
        image: String,
        cmd: [String],
        env: [String],
        binds: [String]
    ) async throws -> String {
        try await ensureImage(reference: image)
        let jobName = "\(namePrefix)-\(UUID().uuidString.prefix(12).lowercased())"

        let hostConfig: [String: Any] = [
            "AutoRemove": true,
            "CapDrop": ["ALL"],
            "SecurityOpt": ["no-new-privileges:true"],
            "Privileged": false,
            "IpcMode": "private",
            "ReadonlyRootfs": true,
            "Tmpfs": ["/tmp": "rw,nosuid,nodev,noexec,size=32m"],
            "PidsLimit": 256,
            "Binds": binds,
        ]
        let payload: [String: Any] = [
            "Image": image,
            "Cmd": cmd,
            "Env": env,
            "Labels": ["ch.fynncloud.aio.job": "true"],
            "HostConfig": hostConfig,
        ]

        try await createContainer(name: jobName, payload: payload)
        try await startContainer(name: jobName)
        return jobName
    }

    // MARK: - Ephemeral Job Execution (Backups, DB Dumps, Restore Drills)

    public func runEphemeralJob(
        namePrefix: String,
        image: String,
        entrypoint: [String]? = nil,
        cmd: [String],
        env: [String],
        network: String?,
        binds: [String],
        capAdd: [String] = [],
        timeoutSeconds: Int64 = 600
    ) async throws -> (exitCode: Int, output: String) {
        try await ensureImage(reference: image)
        let jobName = "\(namePrefix)-\(UUID().uuidString.prefix(12).lowercased())"
        let memBytes: Int64 = 1024 * 1024 * 1024

        var hostConfig: [String: Any] = [
            "CapDrop": ["ALL"],
            "CapAdd": capAdd,
            "SecurityOpt": ["no-new-privileges:true"],
            "Privileged": false,
            "IpcMode": "private",
            "ReadonlyRootfs": true,
            "Tmpfs": [
                "/tmp": "rw,nosuid,nodev,size=128m",
                "/root": "rw,nosuid,nodev,size=64m",
            ],
            "PidsLimit": 256,
            "Memory": memBytes,
            "MemorySwap": memBytes,
            "Binds": binds,
        ]
        if let network {
            hostConfig["NetworkMode"] = network
        }

        var payload: [String: Any] = [
            "Image": image,
            "Cmd": cmd,
            "Env": env,
            "Labels": ["ch.fynncloud.aio.job": "true"],
            "HostConfig": hostConfig,
        ]
        if let entrypoint {
            payload["Entrypoint"] = entrypoint
        }

        try await createContainer(name: jobName, payload: payload)
        do {
            try await startContainer(name: jobName)

            let encodedJob = Self.encodePathSegment(jobName)
            let waitReq = makeRequest(.POST, path: "/containers/\(encodedJob)/wait")
            let waitRes = try await client.execute(waitReq, timeout: .seconds(timeoutSeconds))
            let waitBuf = try await waitRes.body.collect(upTo: 16 * 1024)
            let waitJson = (try? JSONSerialization.jsonObject(with: Data(buffer: waitBuf)) as? [String: Any]) ?? [:]
            let statusCode = (waitJson["StatusCode"] as? Int) ?? -1

            let logsReq = makeRequest(.GET, path: "/containers/\(encodedJob)/logs?stdout=true&stderr=true&tail=200")
            let logsRes = try await client.execute(logsReq, timeout: .seconds(15))
            let logsBuf = try await logsRes.body.collect(upTo: 512 * 1024)
            let output = Self.stripDockerLogHeaders(from: Data(buffer: logsBuf))

            // Deterministically remove the ephemeral container before returning so env secrets
            // (e.g. PGPASSWORD, RESTIC_PASSWORD, AWS_SECRET_ACCESS_KEY) are never left in inspect metadata.
            try? await removeContainerIfPresent(name: jobName)
            return (statusCode, output)
        } catch {
            try? await removeContainerIfPresent(name: jobName)
            throw error
        }
    }

    /// Strips Docker's 8-byte multiplexed stream frame headers when `Tty: false`.
    public static func stripDockerLogHeaders(from raw: Data) -> String {
        guard raw.count >= 8 else {
            return String(decoding: raw, as: UTF8.self)
        }
        var clean = Data()
        var offset = 0
        let bytes = Array(raw)
        while offset + 8 <= bytes.count {
            let streamType = bytes[offset]
            guard (streamType == 1 || streamType == 2) && bytes[offset + 1] == 0 && bytes[offset + 2] == 0 && bytes[offset + 3] == 0 else {
                return String(decoding: raw, as: UTF8.self)
            }
            let length = (Int(bytes[offset + 4]) << 24)
                | (Int(bytes[offset + 5]) << 16)
                | (Int(bytes[offset + 6]) << 8)
                | Int(bytes[offset + 7])
            offset += 8
            let end = min(offset + length, bytes.count)
            if end > offset {
                clean.append(contentsOf: bytes[offset..<end])
            }
            offset = end
        }
        return String(decoding: clean, as: UTF8.self)
    }
}
