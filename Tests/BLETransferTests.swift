import Foundation
import Network

// A local integration test, with no CoreBluetooth or Bonjour registration.
// Compile alongside NearbyShare sources using -D BLE_TRANSFER_TEST.
#if BLE_TRANSFER_TEST
@main
final class BLETransferTests: InboundNearbyConnectionDelegate {
    static let mtu = 185
    static let sample = Data((0..<65536).map { UInt8(truncatingIfNeeded: $0) })
    let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    let toSender = try! BLETransferTests.listener()
    let toReceiver = try! BLETransferTests.listener()
    var outbound: OutboundNearbyConnection?
    var inbound: InboundNearbyConnection?
    var radio: NWConnection?
    var buffer = Data()
    var tx = 2
    var rx = 1
    var consent = false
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
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        let source = folder.appendingPathComponent("sample.bin")
        try Self.sample.write(to: source)
        toReceiver.newConnectionHandler = { conn in
            let client = InboundNearbyConnection(connection: conn, id: "in")
            self.inbound = client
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
                self.outbound = OutboundNearbyConnection(connection: sender, id: "out", urlsToSend: [source])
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
            radio?.send(content: Data(buffer.dropFirst(3)), completion: .contentProcessed { _ in })
            buffer = Data()
        }
        return true
    }

    func obtainUserConsent(for transfer: TransferMetadata, from device: RemoteDeviceInfo, connection: InboundNearbyConnection) {
        precondition(transfer.pinCode?.count == 4 && transfer.pinCode == outbound?.pinCode)
        precondition(transfer.files.count == 1 && transfer.files[0].name == "sample.bin")
        precondition(!FileManager.default.fileExists(atPath: folder.appendingPathComponent("sample (1).bin").path))
        consent = true
        connection.submitUserConsent(accepted: true)
    }

    func connectionWasTerminated(connection: InboundNearbyConnection, error: Error?) {
        let received = try? Data(contentsOf: folder.appendingPathComponent("sample (1).bin"))
        precondition(consent && error == nil && received == Self.sample && resumed)
        print("PASS 65536 bytes, matching PIN, consent, notification backpressure, \(tx - 2) simulated writes")
        try? FileManager.default.removeItem(at: folder)
        exit(0)
    }
}
#endif
