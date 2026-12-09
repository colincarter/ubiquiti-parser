// swift-tools-version: 6.2

import PackageDescription

// Every target: Swift 6 language mode, strict memory safety (any use of
// unsafe pointers or other unsafe constructs is diagnosed) and warnings as
// errors, so unsafe code cannot be added without the build failing.
let safety: [SwiftSetting] = [
    .swiftLanguageMode(.v6),
    .strictMemorySafety(),
    .treatAllWarnings(as: .error),
]

let package = Package(
    name: "UbiquitiParser",
    platforms: [.macOS(.v15)],
    products: [
        .library(name: "UbiquitiParser", targets: ["UbiquitiParser"]),
        .executable(name: "ubiquiti-parser", targets: ["ubiquiti-parser"]),
    ],
    targets: [
        .target(name: "UbiquitiParser", swiftSettings: safety),
        .executableTarget(
            name: "ubiquiti-parser",
            dependencies: ["UbiquitiParser"],
            swiftSettings: safety
        ),
        .testTarget(
            name: "UbiquitiParserTests",
            dependencies: ["UbiquitiParser"],
            swiftSettings: safety
        ),
    ]
)
