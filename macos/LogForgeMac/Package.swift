// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "LogForgeMac",
    platforms: [
        .macOS(.v13)
    ],
    products: [
        .executable(name: "LogForgeMac", targets: ["LogForgeMac"])
    ],
    targets: [
        .executableTarget(
            name: "LogForgeMac",
            path: "Sources/LogForgeMac"
        )
    ]
)
