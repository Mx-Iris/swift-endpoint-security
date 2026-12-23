// swift-tools-version: 6.2

import PackageDescription

let swiftSettings: [SwiftSetting] = [
    .enableUpcomingFeature("NonisolatedNonsendingByDefault"),
    .enableUpcomingFeature("InternalImportsByDefault"),
    .enableUpcomingFeature("MemberImportVisibility"),
    .enableUpcomingFeature("ExistentialAny"),
    .strictMemorySafety(),
]

// Tests build C structures by hand, where marking every line `unsafe` says
// nothing, so they leave strict memory safety out.
let testSettings = Array(swiftSettings.dropLast())

let processInformationCore: Target.Dependency = .product(name: "ProcessInformationCore", package: "swift-proc")

let package = Package(
    name: "swift-endpoint-security",
    platforms: [
        .macOS(.v13),
    ],
    products: [
        .library(name: "EndpointSecurityCore", targets: ["EndpointSecurityCore"]),
    ],
    dependencies: [
        .package(url: "https://github.com/Mx-Iris/swift-proc.git", from: "0.1.0"),
    ],
    targets: [
        .target(
            name: "EndpointSecurityCore",
            dependencies: [processInformationCore],
            swiftSettings: swiftSettings,
            linkerSettings: [.linkedLibrary("EndpointSecurity")]
        ),
        // Checks the library against the real Endpoint Security. It has to be a
        // program of its own because only a signed program can carry the
        // entitlement; see Scripts/run-virtual-machine-checks.zsh.
        .executableTarget(
            name: "endpoint-security-checks",
            dependencies: ["EndpointSecurityCore"],
            swiftSettings: testSettings
        ),
        .target(
            name: "EndpointSecurityTestSupport",
            dependencies: ["EndpointSecurityCore"],
            path: "Tests/EndpointSecurityTestSupport",
            swiftSettings: swiftSettings
        ),
        .testTarget(
            name: "EndpointSecurityCoreTests",
            dependencies: ["EndpointSecurityCore", "EndpointSecurityTestSupport"],
            swiftSettings: testSettings
        ),
    ]
)
