import Crypto
import Foundation
import FynnCloudAIOCore

private func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data("Error: \(message)\n".utf8))
    exit(1)
}

private func parseOptions(_ args: [String]) -> [String: String] {
    var options: [String: String] = [:]
    var index = 0
    while index < args.count {
        let arg = args[index]
        switch arg {
        case "-h", "--help":
            print("""
            Usage: fynncloud-release-tool sign [options]

            Options:
              --version <ver>        Release bundle version (e.g. 2026.12.01)
              --channel <name>       Release channel: stable or beta (default: stable)
              --images-file <path>   Path to JSON map of component -> @sha256-pinned image
              --notes <text>         Release notes summary
              --expires-days <n>     Days until manifest expires (default: 90, max: 365)
              --key-file <path>      Path to P-256 private key PEM (else AIO_RELEASE_PRIVATE_KEY_PEM)
              --key-id <id>          Optional signing key identifier
              -o, --output <path>    Write JSON to file (defaults to stdout)
            """)
            exit(0)
        case "-o", "--output":
            guard index + 1 < args.count else { fail("Missing value for \(arg).") }
            options["output"] = args[index + 1]
            index += 2
        default:
            guard arg.hasPrefix("--") else {
                fail("Unexpected argument '\(arg)'.")
            }
            guard index + 1 < args.count else { fail("Missing value for \(arg).") }
            options[String(arg.dropFirst(2))] = args[index + 1]
            index += 2
        }
    }
    return options
}

let rawArgs = Array(CommandLine.arguments.dropFirst())
let optionArgs: [String]
if let first = rawArgs.first, first == "sign" {
    optionArgs = Array(rawArgs.dropFirst())
} else {
    optionArgs = rawArgs
}

let options = parseOptions(optionArgs)

guard let version = options["version"]?.trimmingCharacters(in: .whitespacesAndNewlines), !version.isEmpty else {
    fail("Missing required --version (e.g. --version 2026.12.01).")
}

let channelRaw = (options["channel"] ?? "stable").lowercased()
guard let channel = ReleaseChannel(rawValue: channelRaw) else {
    fail("Invalid --channel '\(channelRaw)' (expected 'stable' or 'beta').")
}

guard let imagesFile = options["images-file"],
      let imagesData = FileManager.default.contents(atPath: imagesFile),
      let images = try? JSONDecoder().decode([String: String].self, from: imagesData)
else {
    fail("Failed to read JSON image map from --images-file.")
}

let keyPEM: String
if let keyFile = options["key-file"], !keyFile.isEmpty {
    do {
        keyPEM = try String(contentsOfFile: keyFile, encoding: .utf8)
    } catch {
        fail("Failed to read --key-file '\(keyFile)': \(error)")
    }
} else if let envKey = ProcessInfo.processInfo.environment["AIO_RELEASE_PRIVATE_KEY_PEM"], !envKey.isEmpty {
    keyPEM = envKey
} else {
    fail("Provide signing private key via --key-file or AIO_RELEASE_PRIVATE_KEY_PEM.")
}

do {
    let privateKey = try P256.Signing.PrivateKey(pemRepresentation: keyPEM)
    let now = Date()
    let formatter = ISO8601DateFormatter()
    formatter.formatOptions = [.withInternetDateTime]

    let requestedDays: Int
    if let rawDays = options["expires-days"] {
        guard let parsed = Int(rawDays) else { fail("Invalid --expires-days '\(rawDays)'.") }
        requestedDays = parsed
    } else {
        requestedDays = 90
    }
    let days = max(1, min(requestedDays, 365))
    let expiresAt = formatter.string(from: now.addingTimeInterval(TimeInterval(days * 86400)))

    let manifest = AIOReleaseManifest(
        version: version,
        channel: channel,
        publishedAt: formatter.string(from: now),
        expiresAt: expiresAt,
        releaseNotes: options["notes"] ?? "FynnCloud AIO release \(version)",
        images: images
    )
    let envelope = try ReleaseVerifier.sign(manifest: manifest, privateKey: privateKey, keyId: options["key-id"])
    _ = try ReleaseVerifier.verify(
        envelope: envelope,
        publicKeyPEM: privateKey.publicKey.pemRepresentation,
        expectedChannel: channel
    )

    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
    let outData = try encoder.encode(envelope)
    guard let jsonString = String(data: outData, encoding: .utf8) else {
        fail("Failed to encode signed release JSON.")
    }

    if let outPath = options["output"], !outPath.isEmpty {
        try outData.write(to: URL(fileURLWithPath: outPath), options: .atomic)
        print("Wrote signed release manifest (\(version)/\(channel.rawValue)) to \(outPath)")
    } else {
        print(jsonString)
    }
} catch {
    fail("\(error)")
}
