import Foundation
import Network
import CryptoKit

// A local integration test, with no CoreBluetooth or Bonjour registration.
// Compile alongside NearbyShare sources using -D BLE_TRANSFER_TEST.
#if BLE_TRANSFER_TEST
/// Test-only sender. All upgrade callbacks share the receiver's serial queue.
/// The real Wi-Fi link is represented by a second, direct loopback socket.
final class AndroidTestSender: OutboundNearbyConnection {
    typealias Upgrade = Location_Nearby_Connections_BandwidthUpgradeNegotiationFrame
    typealias Frame = Location_Nearby_Connections_OfflineFrame
    let testKey = P256.Signing.PrivateKey()

    override func sendTransferSetupFrame(_ frame: Sharing_Nearby_Frame) throws {
        var outgoing = frame
        if frame.v1.type == .pairedKeyEncryption && CommandLine.arguments.contains("--signed") {
            let token = Data([1]) + authKey!.data()
            outgoing.v1.pairedKeyEncryption.signedData = try testKey.signature(for: token).derRepresentation
        }
        try super.sendTransferSetupFrame(outgoing)
    }

    private var candidate: NWConnection?
    private var acknowledged = false
    private var receivedLast = false
    private var sentSafe = false
    private(set) var switched = false
    private(set) var declined = false
    private(set) var offers = 0
    private var firstDecline: DispatchTime?

    private func frame(_ event: Upgrade.EventType) -> Frame {
        var result = Frame()
        result.version = .v1
        result.v1.type = .bandwidthUpgradeNegotiation
        result.v1.bandwidthUpgradeNegotiation.eventType = event
        return result
    }

    override func processBandwidthUpgrade(_ event: Upgrade) throws {
        precondition(encryptionDone && !switched)
        switch event.eventType {
        case .upgradePathAvailable:
            let path = event.upgradePathInfo
            let endpoint = path.wifiLanSocket
            precondition(candidate == nil && path.medium == .wifiLan && path.supportsClientIntroductionAck)
            precondition(!path.supportsDisablingEncryption && endpoint.ipAddress == Data([127, 0, 0, 1]))
            precondition((1...65535).contains(endpoint.wifiPort))
            offers += 1
            precondition(offers <= 2)
            let retry = CommandLine.arguments.contains("--retry")
            if offers == 2 {
                guard retry, let start = firstDecline else { fatalError("Unexpected second offer") }
                precondition(DispatchTime.now() >= start + 5)
                // A late failure for a different socket cannot cancel this offer.
                var stale = frame(.upgradeFailure)
                stale.v1.bandwidthUpgradeNegotiation.upgradePathInfo = path
                stale.v1.bandwidthUpgradeNegotiation.upgradePathInfo.wifiLanSocket.wifiPort =
                    endpoint.wifiPort == 65535 ? 65534 : endpoint.wifiPort + 1
                try encryptAndSendOfflineFrame(stale)
            }
            if CommandLine.arguments.contains("--decline") || (retry && offers == 1) {
                var response = frame(.upgradeFailure)
                response.v1.bandwidthUpgradeNegotiation.upgradePathInfo = path
                if offers == 1 { firstDecline = .now() }
                try encryptAndSendOfflineFrame(response)
                if retry { try encryptAndSendOfflineFrame(response) } // duplicate decline
                declined = true
                return
            }
            let port = NWEndpoint.Port(rawValue: UInt16(endpoint.wifiPort))!
            let direct = NWConnection(host: .ipv4(.loopback), port: port, using: .tcp)
            candidate = direct
            direct.start(queue: NearbyConnection.dispatchQueue)

            // This exchange is plaintext on the candidate. It must not consume
            // sequence numbers from the existing encrypted Nearby session.
            var intro = frame(.clientIntroduction)
            let id = String(decoding: NearbyConnectionManager.shared.endpointID, as: UTF8.self)
            intro.v1.bandwidthUpgradeNegotiation.clientIntroduction.endpointID = id
            let body = try intro.serializedData()
            var length = UInt32(body.count).bigEndian
            let packet = withUnsafeBytes(of: &length) { Data($0) } + body
            direct.send(content: packet, completion: .contentProcessed { error in
                precondition(error == nil)
            })
            direct.receive(minimumIncompleteLength: 4, maximumLength: 4) { prefix, _, _, error in
                guard error == nil, let prefix = prefix, prefix.count == 4 else { fatalError("Missing ACK length") }
                let size = prefix.reduce(0) { ($0 << 8) | Int($1) }
                precondition((1...4096).contains(size))
                direct.receive(minimumIncompleteLength: size, maximumLength: size) { data, _, _, error in
                    guard error == nil, let data = data, data.count == size else { fatalError("Missing ACK") }
                    let ack = try! Frame(serializedData: data)
                    precondition(ack.version == .v1 && ack.v1.type == .bandwidthUpgradeNegotiation)
                    precondition(ack.v1.bandwidthUpgradeNegotiation.eventType == .clientIntroductionAck)
                    self.acknowledged = true
                    try! self.drainIfReady()
                }
            }
        case .lastWriteToPriorChannel:
            precondition(candidate != nil && !receivedLast)
            receivedLast = true
            try drainIfReady()
        case .safeToClosePriorChannel:
            guard sentSafe, let direct = candidate else { fatalError("Premature SAFE") }
            let previous = connection
            switchChannel(to: direct)
            precondition(connection === direct && connection !== previous)
            switched = true
        default:
            fatalError("Unexpected upgrade event: \(event.eventType)")
        }
    }

    private func drainIfReady() throws {
        // ACK and LAST arrive on independent sockets, in either order.
        guard acknowledged && receivedLast else { return }
        precondition(!sentSafe && connection !== candidate)
        try encryptAndSendOfflineFrame(frame(.lastWriteToPriorChannel))
        try encryptAndSendOfflineFrame(frame(.safeToClosePriorChannel))
        sentSafe = true
    }
}

@main
final class BLETransferTests: InboundNearbyConnectionDelegate {
    static let mtu = 185
    static let sample = Data((0..<65536).map { UInt8(truncatingIfNeeded: $0) })
    let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    let toSender = try! BLETransferTests.listener()
    let toReceiver = try! BLETransferTests.listener()
    let retry = CommandLine.arguments.contains("--retry")
    let decline = CommandLine.arguments.contains("--decline")
    var upgrade: Bool { !decline && (retry || CommandLine.arguments.contains("--upgrade")) }
    var retryCount = 0
    var fallbackCount = 0
    var outbound: AndroidTestSender?
    var initialReceiver: NWConnection?
    var inbound: InboundNearbyConnection?
    var radio: NWConnection?
    var buffer = Data()
    var tx = 2
    var rx = 1
    var consent = false
    var sawPlaintextDisconnect = false
    var paused = false
    var resumed = false
    lazy var bridge = BLEPipe(port: { self.toReceiver.port?.rawValue }, notify: notify, report: { phase in
        if case .failed = phase { fatalError("BLE bridge failed") }
    })

    static func listener() throws -> NWListener {
        let config = NWParameters.tcp
        config.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)
        return try NWListener(using: config)
    }

    static func main() throws {
        let test = BLETransferTests()
        try test.run()
        DispatchQueue.main.asyncAfter(deadline: .now() + 15) { fatalError("Test timed out") }
        RunLoop.main.run()
    }

    func run() throws {
        _ = NotificationCenter.default.addObserver(forName: Notification.Name("NearDrop.wifiRetry"),
                                                    object: nil, queue: nil) { _ in
            precondition(Thread.isMainThread)
            self.retryCount += 1
        }
        _ = NotificationCenter.default.addObserver(forName: Notification.Name("NearDrop.wifiFallback"),
                                                    object: nil, queue: nil) { _ in
            precondition(Thread.isMainThread)
            self.fallbackCount += 1
        }
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        let source = folder.appendingPathComponent("sample.bin")
        try Self.sample.write(to: source)
        toReceiver.newConnectionHandler = { conn in
            let client = InboundNearbyConnection(connection: conn, id: "in")
            self.inbound = client
            self.initialReceiver = conn
            client.testUpgrade = self.upgrade || self.decline
            client.testDownloadDirectory = self.folder
            client.delegate = self
            client.start()
        }
        toSender.newConnectionHandler = { conn in
            self.radio = conn
            conn.start(queue: .main)
            try! self.bridge.receive(Data([0x80,0,1,0,1,1,0xfd]), maximumUpdate: Self.mtu)
            try! self.bridge.receive(Data([0x1c,0,0,0,8,1,18,7,10,3,0xfc,0x9f,0x5e,16,2]), maximumUpdate: Self.mtu)
            self.acceptBytes()
        }
        for listener in [toSender, toReceiver] {
            listener.stateUpdateHandler = { state in
                if case .failed(let error) = state { print(error); exit(2) }
                guard let port = self.toSender.port, self.toReceiver.port != nil, self.outbound == nil else { return }
                let sender = NWConnection(host: .ipv4(.loopback), port: port, using: .tcp)
                self.outbound = AndroidTestSender(connection: sender, id: "out", urlsToSend: [source])
                self.outbound?.start()
            }
            listener.start(queue: .main)
        }
    }

    func acceptBytes() {
        radio?.receive(minimumIncompleteLength: 1, maximumLength: 3021) { chunk,_,done,error in
            var data = chunk ?? Data()
            if !data.isEmpty {
                data = Data([0xfc,0x9f,0x5e]) + data
                var first = true
                while !data.isEmpty {
                    let part = data.prefix(Self.mtu - 1)
                    data = data.dropFirst(part.count)
                    let header = UInt8((self.tx % 8) * 16 + (first ? 8 : 0) + (data.isEmpty ? 4 : 0))
                    try! self.bridge.receive(Data([header]) + part, maximumUpdate: Self.mtu)
                    first = false
                    self.tx += 1
                }
            }
            if !done && error == nil { self.acceptBytes() }
        }
    }

    func notify(_ packet: Data) -> Bool {
        if packet == Data([0x81,0,1,0,UInt8(Self.mtu)]) { return true }
        if !paused {
            paused = true
            DispatchQueue.main.async { self.resumed = true; self.bridge.flush() }
            return false
        }
        let header = packet.first!
        precondition(resumed && header >> 4 == rx % 8 && packet.count <= Self.mtu)
        rx += 1
        if header & 8 != 0 { precondition(buffer.isEmpty) }
        buffer.append(packet.dropFirst())
        if header & 4 != 0 {
            precondition(buffer.starts(with: [0xfc,0x9f,0x5e]))
            // The final old-channel disconnection must bypass encryption.
            if upgrade, buffer.count > 7,
               let frame = try? AndroidTestSender.Frame(serializedData: Data(buffer.dropFirst(7))),
               frame.version == .v1, frame.v1.type == .disconnection {
                precondition(buffer[3..<7].reduce(0) { ($0 << 8) | Int($1) } == buffer.count - 7)
                sawPlaintextDisconnect = true
            }
            radio?.send(content: Data(buffer.dropFirst(3)), completion: .contentProcessed { _ in })
            buffer = Data()
        }
        return true
    }

    func obtainUserConsent(for transfer: TransferMetadata, from device: RemoteDeviceInfo, connection: InboundNearbyConnection) {
        precondition(transfer.pinCode?.count == 4 && transfer.pinCode == outbound?.pinCode)
        precondition(transfer.files.count == 1 && transfer.files[0].name == "sample.bin")
        if CommandLine.arguments.contains("--signed") {
            precondition(transfer.senderProof?.verifies(outbound!.testKey.publicKey.x963Representation) == true)
            print("PASS signed file introduction bound to current UKEY2 session")
        } else {
            precondition(transfer.senderProof == nil)
        }
        if upgrade || (retry && decline) {
            // The introduction may arrive while the prior channel is draining.
            // Postpone consent so all file bytes must travel on the new channel.
            waitForDirectChannel(connection)
        } else {
            accept(connection)
        }
    }

    func waitForDirectChannel(_ connection: InboundNearbyConnection) {
        NearbyConnection.dispatchQueue.asyncAfter(deadline: .now() + .milliseconds(10)) {
            let switched = self.outbound?.switched == true && connection.connection !== self.initialReceiver
            DispatchQueue.main.async {
                if (switched && self.sawPlaintextDisconnect) || (self.decline && self.fallbackCount == 1) { self.accept(connection) }
                else { self.waitForDirectChannel(connection) }
            }
        }
    }

    func accept(_ connection: InboundNearbyConnection) {
        precondition(!FileManager.default.fileExists(atPath: folder.appendingPathComponent("sample (1).bin").path))
        consent = true
        connection.submitUserConsent(accepted: true)
    }

    func connectionWasTerminated(connection: InboundNearbyConnection, error: Error?) {
        let received = try? Data(contentsOf: folder.appendingPathComponent("sample (1).bin"))
        precondition(consent && error == nil && received == Self.sample && resumed)
        precondition(outbound?.switched == upgrade && (connection.connection !== initialReceiver) == upgrade)
        precondition(outbound?.declined == (decline || retry))
        if retry {
            precondition(outbound?.offers == 2 && retryCount == 1)
            precondition(fallbackCount == (decline ? 1 : 0))
            print("PASS one Wi-Fi retry after 5 seconds, duplicate and stale failures ignored")
        }
        if decline { print("PASS sender declined Wi-Fi, file retained on BLE") }
        if upgrade { print("PASS encrypted BLE to Wi-Fi LAN upgrade over loopback before consent") }
        print("PASS 65536 bytes, matching PIN, consent, notification backpressure, \(tx - 2) simulated writes")
        try? FileManager.default.removeItem(at: folder)
        exit(0)
    }
}
#endif
