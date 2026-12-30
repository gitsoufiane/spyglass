// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Spyglass",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(name: "SpyglassCore", targets: ["SpyglassCore"]),
        .executable(name: "spyglass", targets: ["spyglass"]),
        .executable(name: "SpyglassApp", targets: ["SpyglassApp"])
    ],
    targets: [
        .target(
            name: "CSpyglass",
            path: "Sources/CSpyglass",
            publicHeadersPath: "include",
            linkerSettings: [
                .linkedLibrary("pcap")
            ]
        ),
        .target(
            name: "SpyglassCore",
            dependencies: ["CSpyglass"],
            path: "Sources/SpyglassCore",
            linkerSettings: [
                .linkedLibrary("sqlite3")
            ]
        ),
        .executableTarget(
            name: "spyglass",
            dependencies: ["SpyglassCore"],
            path: "Sources/spyglass"
        ),
        .executableTarget(
            name: "SpyglassApp",
            dependencies: ["SpyglassCore"],
            path: "Sources/SpyglassApp"
        ),
        .testTarget(
            name: "SpyglassCoreTests",
            dependencies: ["SpyglassCore"],
            path: "Tests/SpyglassCoreTests"
        )
    ]
)
