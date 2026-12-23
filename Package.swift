// swift-tools-version: 6.2

import PackageDescription

let swiftSettings: [SwiftSetting] = [
    .enableUpcomingFeature("NonisolatedNonsendingByDefault"),
    .enableUpcomingFeature("InternalImportsByDefault"),
    .enableUpcomingFeature("MemberImportVisibility"),
    .enableUpcomingFeature("ExistentialAny"),
    .strictMemorySafety(),
]

// Strict memory safety calls every generic type over a C structure with
// pointers unsafe. The event models and the tests consist of little else, so
// there it would mark every line and point at nothing.
let relaxedSettings = Array(swiftSettings.dropLast())

let processInformationCore: Target.Dependency = .product(name: "ProcessInformationCore", package: "swift-proc")

let package = Package(
    name: "swift-endpoint-security",
    platforms: [
        // 13.3 rather than 13.0: with an older deployment target Swift 6.3 and
        // 6.4 crash on Objective-C protocol types such as `xpc_object_t`.
        .macOS("13.3"),
    ],
    products: [
        .library(name: "EndpointSecurityCore", targets: ["EndpointSecurityCore"]),
        .library(name: "EndpointSecurityEvents", targets: ["EndpointSecurityEvents"]),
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
        .target(
            name: "EndpointSecurityEvents",
            dependencies: ["EndpointSecurityCore"],
            swiftSettings: relaxedSettings
        ),
        // Checks the library against the real Endpoint Security. It has to be a
        // program of its own because only a signed program can carry the
        // entitlement; see Scripts/run-virtual-machine-checks.zsh.
        .executableTarget(
            name: "endpoint-security-checks",
            dependencies: ["EndpointSecurityEvents"],
            swiftSettings: relaxedSettings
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
            swiftSettings: relaxedSettings
        ),
        .testTarget(
            name: "EndpointSecurityEventsTests",
            dependencies: ["EndpointSecurityEvents", "EndpointSecurityTestSupport"],
            swiftSettings: relaxedSettings
        ),
    ]
)
