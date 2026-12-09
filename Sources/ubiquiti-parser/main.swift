import Foundation
import UbiquitiParser

do {
    let packet = try parse(samplePacket)
    for address in packet.addresses {
        print(address)
    }
} catch {
    FileHandle.standardError.write(Data("Failed to parse: \(error)\n".utf8))
    exit(EXIT_FAILURE)
}
