import Foundation

/// One peripheral-side Weave v1 session carrying the Nearby Sharing BLE socket.
/// The caller serializes access and discards this session after an error or disconnect.
struct BLEWeave {
    enum Event: Equatable {
        case more, confirm(Data), introduced, data(Data), disconnected
    }

    enum Failure: Error {
        case handshake, sequence, fragment, service, control, frameLength, limit
    }

    private enum Phase { case waiting, confirmed, ready, closed }
    private static let service = Data([0xfc, 0x9f, 0x5e]) // SHA256("NearbySharing").prefix(3)
    private static let frameLimit = 5 * 1024 * 1024 // NearbyConnection.SANE_FRAME_LENGTH, exclusive
    private static let maxStreamBlock = frameLimit - 1 + 4
    private var phase = Phase.waiting
    private var packetSize = 20
    private var inboundCounter: UInt8 = 0
    private var outboundCounter: UInt8 = 1 // confirm occupies sequence zero
    private var message = Data()
    private var inboundPrefix = Data()
    private var bodyRemaining = 0
    private var outbound = Data()

    init() {}

    // Wire format: google/nearby internal/weave/packet.cc. Each direction has
    // an independent three-bit counter, including the initial control packets.
    mutating func receive(_ packet: Data, maximumUpdate: Int) throws -> Event {
        guard phase != .closed, let header = packet.first, packet.count <= packetSize else {
            throw Failure.fragment
        }
        guard (header >> 4) & 7 == inboundCounter else { throw Failure.sequence }
        inboundCounter = (inboundCounter + 1) & 7
        if phase == .waiting {
            guard header == 0x80, packet.count >= 7 else { throw Failure.handshake }
            let request = Array(packet.prefix(7))
            let low = Int(request[1]) << 8 | Int(request[2])
            let high = Int(request[3]) << 8 | Int(request[4])
            let mtu = Int(request[5]) << 8 | Int(request[6])
            // A zero requested size lets the peripheral choose.
            let selected = min(maximumUpdate, mtu == 0 ? 509 : mtu, 509)
            guard low <= 1, high >= 1, selected >= 20 else { throw Failure.handshake }
            packetSize = selected
            phase = .confirmed
            return .confirm(Data([0x81, 0, 1, UInt8(selected >> 8), UInt8(selected & 255)]))
        }
        if header & 0x80 != 0 {
            guard header & 15 == 2 else { throw Failure.control }
            phase = .closed
            return .disconnected
        }

        let first = header & 8 != 0
        guard first == message.isEmpty, header & 3 == 0, packet.count > 1 else {
            throw Failure.fragment
        }
        guard message.count + packet.count - 1 <= Self.maxStreamBlock + 3 else { throw Failure.limit }
        message.append(packet.dropFirst())
        guard header & 4 != 0 else { return .more }
        let complete = message
        message = Data()
        guard complete.count > 3 else { throw Failure.fragment }
        if complete.starts(with: [0, 0, 0]) {
            return try control(complete.dropFirst(3))
        }
        guard phase == .ready, complete.starts(with: Self.service) else { throw Failure.service }
        return try forward(complete.dropFirst(3))
    }

    // Only the two wire types used by proto/mediums/ble_frames.proto are needed.
    // Accept fields in any order, but reject ambiguous or truncated controls.
    private struct Fields {
        var integers = [Int: Int]()
        var blocks = [Int: Data]()

        init(_ bytes: Data) throws {
            var rest = bytes
            func number() throws -> Int {
                var value = 0
                for shift in stride(from: 0, through: 28, by: 7) {
                    guard let next = rest.popFirst() else { throw Failure.control }
                    value |= Int(next & 127) << shift
                    if next < 128, value <= Int(Int32.max) { return value }
                }
                throw Failure.control
            }
            while !rest.isEmpty {
                let key = try number()
                let id = key >> 3
                guard id > 0, integers[id] == nil, blocks[id] == nil else { throw Failure.control }
                switch key & 7 {
                case 0:
                    integers[id] = try number()
                case 2:
                    let size = try number()
                    guard size <= rest.count else { throw Failure.control }
                    blocks[id] = rest.prefix(size)
                    rest = rest.dropFirst(size)
                default:
                    throw Failure.control
                }
            }
        }
    }

    private mutating func control(_ bytes: Data) throws -> Event {
        guard bytes.count <= 512 else { throw Failure.limit }
        let frame = try Fields(bytes)
        guard let type = frame.integers[1], (1...3).contains(type),
              frame.blocks.count == 1, let nested = frame.blocks[type + 1] else { throw Failure.control }
        let details = try Fields(nested)
        guard details.blocks[1] == Self.service else { throw Failure.service }
        switch type {
        case 1 where phase == .confirmed && details.integers[2] == 2:
            phase = .ready
            return .introduced
        case 2:
            phase = .closed
            return .disconnected
        case 3 where phase == .ready:
            return .more // PacketAcknowledgement has no application bytes.
        default:
            throw Failure.control
        }
    }

    private static func frameSize(_ prefix: Data) throws -> Int {
        let size = prefix.reduce(0) { ($0 << 8) | Int($1) }
        guard size > 0, size < frameLimit else { throw Failure.frameLength }
        return size
    }

    // A socket message may cover only part of a TCP frame or cross frame
    // boundaries. Never expose a length to the TCP receiver before validating it.
    private mutating func forward(_ data: Data) throws -> Event {
        var rest = data
        var output = Data()
        while !rest.isEmpty {
            if bodyRemaining == 0 {
                let count = min(4 - inboundPrefix.count, rest.count)
                inboundPrefix.append(rest.prefix(count))
                rest = rest.dropFirst(count)
                guard inboundPrefix.count == 4 else { break }
                bodyRemaining = try Self.frameSize(inboundPrefix)
                output.append(inboundPrefix)
                inboundPrefix = Data()
            }
            let count = min(bodyRemaining, rest.count)
            output.append(rest.prefix(count))
            rest = rest.dropFirst(count)
            bodyRemaining -= count
        }
        return output.isEmpty ? .more : .data(output)
    }

    /// Convert arbitrary length-prefixed TCP stream chunks to ordered notifications.
    mutating func send(_ bytes: Data) throws -> [Data] {
        guard phase == .ready else { throw Failure.handshake }
        guard bytes.count <= Self.maxStreamBlock else { throw Failure.limit }
        var packets = [Data]()
        var rest = bytes
        while !rest.isEmpty {
            if outbound.count < 4 {
                let count = min(4 - outbound.count, rest.count)
                outbound.append(rest.prefix(count))
                rest = rest.dropFirst(count)
                guard outbound.count == 4 else { break }
            }
            let size = try Self.frameSize(outbound.prefix(4)) + 4
            let count = min(size - outbound.count, rest.count)
            outbound.append(rest.prefix(count))
            rest = rest.dropFirst(count)
            guard outbound.count == size else { break }
            var body = Self.service + outbound
            outbound = Data()
            var first = true
            while !body.isEmpty {
                let count = min(packetSize - 1, body.count)
                var header = outboundCounter << 4
                if first { header |= 8 }
                if count == body.count { header |= 4 }
                var packet = Data([header])
                packet.append(body.prefix(count))
                packets.append(packet)
                outboundCounter = (outboundCounter + 1) & 7
                first = false
                body = body.dropFirst(count)
            }
        }
        return packets
    }
}
