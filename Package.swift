// swift-tools-version:6.0
import PackageDescription

let swiftSettings: [SwiftSetting] = [
    .enableUpcomingFeature("ExistentialAny")
]

let package = Package(
    name: "FynnCloudAIO",
    platforms: [
        .macOS(.v13)
    ],
    products: [
        .library(name: "FynnCloudAIOCore", targets: ["FynnCloudAIOCore"]),
        .executable(name: "fynncloud-aio", targets: ["FynnCloudAIOExecutable"]),
        .executable(name: "fynncloud-release-tool", targets: ["FynnCloudReleaseTool"]),
    ],
    dependencies: [
        .package(url: "https://github.com/vapor/vapor.git", from: "4.121.4"),
        .package(url: "https://github.com/apple/swift-crypto.git", from: "3.8.0"),
        .package(url: "https://github.com/apple/swift-nio.git", from: "2.65.0"),
    ],
    targets: [
        .target(
            name: "FynnCloudAIOCore",
            dependencies: [
                .product(name: "Vapor", package: "vapor"),
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "NIOCore", package: "swift-nio"),
                .product(name: "NIOPosix", package: "swift-nio"),
                .product(name: "NIOHTTP1", package: "swift-nio"),
            ],
            path: "Sources/FynnCloudAIOCore",
            swiftSettings: swiftSettings
        ),
        .executableTarget(
            name: "FynnCloudAIOExecutable",
            dependencies: [
                "FynnCloudAIOCore",
                .product(name: "Vapor", package: "vapor"),
            ],
            path: "Sources/fynncloud-aio",
            swiftSettings: swiftSettings
        ),
        .executableTarget(
            name: "FynnCloudReleaseTool",
            dependencies: [
                "FynnCloudAIOCore",
                .product(name: "Crypto", package: "swift-crypto"),
            ],
            path: "Sources/fynncloud-release-tool",
            swiftSettings: swiftSettings
        ),
        .testTarget(
            name: "FynnCloudAIOTests",
            dependencies: [
                "FynnCloudAIOCore",
                .product(name: "VaporTesting", package: "vapor"),
            ],
            path: "Tests/FynnCloudAIOTests",
            swiftSettings: swiftSettings
        ),
    ]
)

