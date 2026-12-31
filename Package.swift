// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "eNGF",
    defaultLocalization: "en",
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
            resources: [.process("Resources/Localizable.xcstrings"), .copy("Resources/StoredTexts.json")],
            linkerSettings: [.linkedLibrary("sqlite3"), .linkedLibrary("bsm")]
        ),
        .target(
            name: "ENGFUI",
            dependencies: ["ENGFCore"],
            resources: [.process("Resources/Localizable.xcstrings"), .copy("Resources/StoredTexts.json")],
            swiftSettings: [.defaultIsolation(MainActor.self)]
        ),
        .executableTarget(
            name: "eNGF",
            dependencies: ["ENGFUI", "ENGFCore"],
            exclude: ["Localizable.xcstrings"],
            swiftSettings: [.defaultIsolation(MainActor.self)]
        ),
        .executableTarget(name: "engfctl", dependencies: ["ENGFCore"]),
        .testTarget(
            name: "ENGFCoreTests",
            dependencies: ["ENGFCore"],
            resources: [.copy("PublishedStores")]
        ),
        .testTarget(
            name: "ENGFUITests",
            dependencies: ["ENGFUI", "ENGFCore"]
        ),
    ]
)
