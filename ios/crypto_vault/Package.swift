// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "crypto_vault",
    platforms: [
        .iOS("16.0")
    ],
    products: [
        .library(name: "crypto-vault", targets: ["crypto_vault"])
    ],
    dependencies: [
        .package(url: "https://github.com/fadlurahmanfdev/swift_feature_crypto", exact: "0.0.1")
    ],
    targets: [
        .target(
            name: "crypto_vault",
            dependencies: [
                .product(name: "CryptoVault", package: "swift_feature_crypto")
            ]
        )
    ]
)
