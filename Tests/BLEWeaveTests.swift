import Foundation

// swiftc -swift-version 5 NearDrop/BLEWeave.swift Tests/BLEWeaveTests.swift -o /tmp/weave-test
@main
struct BLEWeaveTests {
    static let request = Data([0x80, 0, 1, 0, 1, 1, 0xfd])
    static let intro = Data([0x1c, 0, 0, 0, 8, 1, 18, 7, 10, 3, 0xfc, 0x9f, 0x5e, 16, 2])
    static let hash = Data([0xfc, 0x9f, 0x5e])
    static let frame = Data([0, 0, 0, 1, 0x31])

    static func check(_ actual: BLEWeave.Event, _ expected: BLEWeave.Event) {
        precondition(actual == expected)
    }

    static func rejects(_ session: BLEWeave, _ invalid: Data) {
        var copy = session
        do {
            _ = try copy.receive(invalid, maximumUpdate: 509)
            fatalError("Invalid packet accepted")
        } catch is BLEWeave.Failure {} catch { fatalError("Unexpected error") }
    }

    static func main() throws {
        var session = BLEWeave()
        rejects(session, Data())
        rejects(session, request.dropLast())
        rejects(session, Data([0x80, 0, 2, 0, 3, 1, 0xfd]))
        rejects(session, Data([0x80, 0, 1, 0, 1, 0, 19]))
        rejects(session, request + Data(repeating: 0, count: 14))
        var auto = BLEWeave()
        try check(auto.receive(Data([0x80, 0, 1, 0, 2, 0, 0]), maximumUpdate: 185),
                  .confirm(Data([0x81, 0, 1, 0, 185])))
        var full = BLEWeave()
        try check(full.receive(request, maximumUpdate: 512), .confirm(Data([0x81, 0, 1, 1, 0xfd])))
        try check(session.receive(request, maximumUpdate: 20), .confirm(Data([0x81, 0, 1, 0, 20])))
        rejects(session, request)
        rejects(session, Data([0x1c]) + hash + frame)
        rejects(session, intro.dropLast())
        rejects(session, intro.dropLast() + Data([1]))
        rejects(session, Data([0x1c, 0, 0, 0, 8, 1, 18, 0x80]))
        var wrongHash = intro
        wrongHash[10] ^= 1
        rejects(session, wrongHash)
        try check(session.receive((Data([0]) + intro).dropFirst(), maximumUpdate: 20), .introduced)
        rejects(session, Data([0x2c, 1, 2, 3, 4]))
        rejects(session, Data([0x24]) + hash + frame)
        rejects(session, Data([0x3c]) + hash + frame)
        rejects(session, Data([0x2c]) + hash + Data(repeating: 1, count: 17))
        rejects(session, Data([0x2c]) + hash + Data([0, 0, 0, 0]))
        rejects(session, Data([0x2c]) + hash + Data([0, 0x50, 0, 0]))
        var fragmented = session
        try check(fragmented.receive(Data([0x28, 0xfc]), maximumUpdate: 20), .more)
        rejects(fragmented, Data([0x38, 0x9f]))
        try check(fragmented.receive(Data([0x34, 0x9f, 0x5e]) + frame, maximumUpdate: 20), .data(frame))
        var stream = session
        try check(stream.receive(Data([0x2c]) + hash + frame.prefix(2), maximumUpdate: 20), .more)
        rejects(stream, Data([0x3c]) + hash + Data([0, 0]))
        try check(stream.receive(Data([0x3c]) + hash + frame[2..<4], maximumUpdate: 20), .data(frame.prefix(4)))
        try check(stream.receive(Data([0x4c]) + hash + frame.suffix(1) + frame, maximumUpdate: 20),
                  .data(frame.suffix(1) + frame))
        try check(stream.receive(Data([0x5c, 0, 0, 0, 8, 2, 26, 5, 10, 3, 0xfc, 0x9f, 0x5e]),
                                 maximumUpdate: 20), .disconnected)
        rejects(stream, Data([0x6c]) + hash + frame)
        try check(fragmented.receive(Data([0xc2]), maximumUpdate: 20), .disconnected)

        var outbound = session
        let tiny = try outbound.send(frame.prefix(2))
        precondition(tiny.isEmpty)
        let pair = try outbound.send(frame.dropFirst(2) + frame)
        precondition(pair == [Data([0x1c]) + hash + frame, Data([0x2c]) + hash + frame])
        do {
            _ = try outbound.send(Data([255, 255, 255, 255]))
            fatalError("Outgoing oversized length accepted")
        } catch BLEWeave.Failure.frameLength {}

        // Consume one outgoing sequence number to align with the inbound introduction.
        _ = try session.send(frame)
        let block = Data([0, 0, 1, 0]) + Data(0...255)
        let pieces = try session.send(block)
        precondition(pieces.count == 14 && pieces[0].first == 0x28 && pieces[6].first == 0)
        for (index, piece) in pieces.enumerated() {
            precondition(piece.count <= 20)
            try check(session.receive(piece, maximumUpdate: 20),
                      index == pieces.count - 1 ? .data(block) : .more)
        }
        // Unfinished multi-packet message must not grow without bound.
        try check(full.receive(intro, maximumUpdate: 509), .introduced)
        let chunk = Data(repeating: 1, count: 508)
        var index = 0
        while (index + 1) * chunk.count <= 5 * 1024 * 1024 + 6 {
            let header = UInt8(((index + 2) % 8) << 4) | (index == 0 ? 8 : 0)
            try check(full.receive(Data([header]) + chunk, maximumUpdate: 509), .more)
            index += 1
        }
        rejects(full, Data([UInt8(((index + 2) % 8) << 4)]) + chunk)
        print("PASS BLEWeave handshake, controls, stream framing, fragmentation, counters and limits")
    }
}
