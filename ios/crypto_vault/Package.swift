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
        // Proof of test: follows the branch. Switch to `from: "<tag>"` once the tag exists.
        .package(url: "https://github.com/fadlurahmanfdev/swift_feature_crypto", branch: "main")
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
