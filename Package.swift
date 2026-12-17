// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "eNGF",
    platforms: [.macOS(.v15)],
    products: [
        .library(name: "ENGFCore", targets: ["ENGFCore"]),
        .library(name: "ENGFUI", targets: ["ENGFUI"]),
        .executable(name: "eNGF", targets: ["eNGF"]),
        .executable(name: "engfctl", targets: ["engfctl"]),
    ],
    targets: [
        .binaryTarget(name: "ENGFRust", path: "rust/build/ENGFRust.xcframework"),
        .target(
            name: "ENGFCore",
            dependencies: ["ENGFRust"],
            linkerSettings: [.linkedLibrary("sqlite3"), .linkedLibrary("bsm")]
        ),
        .target(
            name: "ENGFUI",
            dependencies: ["ENGFCore"],
            swiftSettings: [.defaultIsolation(MainActor.self)]
        ),
        .executableTarget(
            name: "eNGF",
            dependencies: ["ENGFUI", "ENGFCore"],
            swiftSettings: [.defaultIsolation(MainActor.self)]
        ),
        .executableTarget(name: "engfctl", dependencies: ["ENGFCore"]),
        .testTarget(
            name: "ENGFCoreTests",
            dependencies: ["ENGFCore"]
        ),
        .testTarget(
            name: "ENGFUITests",
            dependencies: ["ENGFUI", "ENGFCore"]
        ),
    ]
)
