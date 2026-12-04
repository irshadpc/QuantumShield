// swift-tools-version: 6.2
import PackageDescription
let package = Package(
    name: "QuantumShield",
    platforms: [.iOS(.v26), .macOS(.v26)],
    products: [.library(name: "QuantumShield", targets: ["QuantumShield"])],
    targets: [.target(name: "QuantumShield"), .testTarget(name: "QuantumShieldTests", dependencies: ["QuantumShield"])]
)
