// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "crypto_vault",
    platforms: [
        .iOS("13.0")
    ],
    products: [
        .library(name: "crypto-vault", targets: ["crypto_vault"])
    ],
    dependencies: [],
    targets: [
        .target(
            name: "crypto_vault",
            dependencies: []
        )
    ]
)
