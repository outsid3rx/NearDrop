import Foundation
import Network
import os.log

typealias UpgradeEvent = Location_Nearby_Connections_BandwidthUpgradeNegotiationFrame
typealias UpgradeFrame = Location_Nearby_Connections_OfflineFrame

/// Lives on the same serial queue as the encrypted connection. Only one TCP
/// candidate may be pending. Pairing keys and sequence numbers never leave the owner.
final class WiFiUpgrade {
    private weak var owner: InboundNearbyConnection?
    private let expectedID: String
    private let address: IPv4Address
    private var listener: NWListener?
    private var candidate: NWConnection?
    private var offeredPort: Int32?
    private var retryUsed = false
    private var sentLast = false
    private var peerLast = false
    private var sentSafe = false
    private var ended = false

    static func localAddress() -> IPv4Address? {
        var first: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&first) == 0, let head = first else { return nil }
        defer { freeifaddrs(first) }
        var entries = [(String, IPv4Address)]()
        for item in sequence(first: head, next: { $0.pointee.ifa_next }) {
            let entry = item.pointee
            guard let addr = entry.ifa_addr, Int32(addr.pointee.sa_family) == AF_INET,
                  (entry.ifa_flags & UInt32(IFF_UP | IFF_RUNNING)) == UInt32(IFF_UP | IFF_RUNNING)
                  else { continue }
            let name = String(cString: entry.ifa_name)
            guard name.hasPrefix("en") else { continue }
            var value = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
            let bytes = Data(bytes: &value, count: 4)
            guard bytes[0] == 10 || (bytes[0] == 192 && bytes[1] == 168) ||
                  (bytes[0] == 172 && (16...31).contains(bytes[1])),
                  let ip = IPv4Address(bytes) else { continue }
            entries.append((name,ip))
        }
        return entries.first(where: { $0.0 == "en0" })?.1 ?? entries.first?.1
    }

    init(owner: InboundNearbyConnection, expectedID: String, address: IPv4Address) {
        self.owner = owner
        self.expectedID = expectedID
        self.address = address
    }

    private static func frame(_ event: UpgradeEvent.EventType) -> UpgradeFrame {
        var frame = UpgradeFrame()
        frame.version = .v1
        frame.v1.type = .bandwidthUpgradeNegotiation
        frame.v1.bandwidthUpgradeNegotiation.eventType = event
        return frame
    }

    func begin() {
        guard !ended, listener == nil, !sentLast, !peerLast, let owner = owner,
              case .ready = owner.connection.state else { cancel(); return }
        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = .hostPort(host: .ipv4(address), port: .any)
        guard let listener = try? NWListener(using: parameters) else { fallback(); return }
        self.listener = listener
        listener.stateUpdateHandler = { [weak self, weak listener] state in
            guard let self = self, !self.ended, let listener = listener, self.listener === listener else { return }
            switch state {
            case .ready:
                guard self.offeredPort == nil, let port = listener.port, let owner = self.owner else { return }
                var offer = Self.frame(.upgradePathAvailable)
                var path = UpgradeEvent.UpgradePathInfo()
                path.medium = .wifiLan
                path.wifiLanSocket.ipAddress = self.address.rawValue
                path.wifiLanSocket.wifiPort = Int32(port.rawValue)
                path.supportsClientIntroductionAck = true
                path.supportsDisablingEncryption = false
                offer.v1.bandwidthUpgradeNegotiation.upgradePathInfo = path
                do {
                    try owner.encryptAndSendOfflineFrame(offer)
                    self.offeredPort = path.wifiLanSocket.wifiPort
                    os_log("NearDrop BLE Wi-Fi path offered", type: .default)
                } catch { self.fallback() }
            case .failed, .waiting: self.fallback()
            default: break
            }
        }
        listener.newConnectionHandler = { [weak self, weak listener] conn in
            guard let self = self, !self.ended, let listener = listener, self.listener === listener,
                  self.offeredPort != nil, self.candidate == nil else { conn.cancel(); return }
            self.candidate = conn
            conn.start(queue: NearbyConnection.dispatchQueue)
            self.readIntro(conn)
        }
        listener.start(queue: NearbyConnection.dispatchQueue)
        NearbyConnection.dispatchQueue.asyncAfter(deadline: .now() + 15) { [weak self, weak listener] in
            guard let self = self, !self.ended, let listener = listener, self.listener === listener else { return }
            os_log("NearDrop BLE No Wi-Fi connection, retaining BLE", type: .default)
            self.fallback()
        }
    }

    private func readIntro(_ conn: NWConnection) {
        conn.receive(minimumIncompleteLength: 4, maximumLength: 4) { [weak self] data,_,_,_ in
            guard let self = self, self.candidate === conn else { return }
            guard let data = data, data.count == 4 else { self.reject(conn); return }
            let size = data.reduce(0) { ($0 << 8) | Int($1) }
            guard (1...4096).contains(size) else { self.reject(conn); return }
            conn.receive(minimumIncompleteLength: size, maximumLength: size) { [weak self] bytes,_,_,_ in
                guard let self = self, self.candidate === conn else { return }
                guard let bytes = bytes, bytes.count == size,
                      let hello = try? UpgradeFrame(serializedData: bytes),
                      hello.version == .v1, hello.v1.type == .bandwidthUpgradeNegotiation,
                      hello.v1.bandwidthUpgradeNegotiation.eventType == .clientIntroduction,
                      hello.v1.bandwidthUpgradeNegotiation.clientIntroduction.endpointID == self.expectedID
                    else { self.reject(conn); return }
                self.accept(conn)
            }
        }
    }

    private func reject(_ conn: NWConnection) {
        conn.cancel()
        candidate = nil
        os_log("NearDrop BLE Invalid Wi-Fi introduction", type: .default)
    }

    private func accept(_ conn: NWConnection) {
        guard let owner = owner else { cancel(); return }
        listener?.cancel()
        listener = nil
        do {
            var ack = Self.frame(.clientIntroductionAck)
            ack.v1.bandwidthUpgradeNegotiation.clientIntroductionAck = .init()
            let body = try ack.serializedData()
            var length = UInt32(body.count).bigEndian
            let bytes = withUnsafeBytes(of: &length) { Data($0) } + body
            conn.send(content: bytes, completion: .contentProcessed { [weak self] error in
                if error != nil { self?.failDrain() }
            })
            try owner.encryptAndSendOfflineFrame(Self.frame(.lastWriteToPriorChannel))
            sentLast = true
            owner.holdForUpgrade = true
            os_log("NearDrop BLE Wi-Fi introduction verified", type: .default)
            if peerLast { try sendSafe() }
            NearbyConnection.dispatchQueue.asyncAfter(deadline: .now() + 12) { [weak self] in
                self?.failDrain()
            }
        } catch { failDrain() }
    }

    private func sendSafe() throws {
        if sentSafe { return }
        try owner?.encryptAndSendOfflineFrame(Self.frame(.safeToClosePriorChannel))
        sentSafe = true
    }

    func receive(_ event: UpgradeEvent) throws {
        // A cancelled listener's callbacks and duplicate failures must not
        // cancel the new attempt or start another one during the backoff.
        guard !ended, let owner = owner, let port = offeredPort else { return }
        switch event.eventType {
        case .upgradeFailure:
            let path = event.upgradePathInfo
            if path.hasMedium && path.medium != .wifiLan { return }
            if path.wifiLanSocket.hasWifiPort && path.wifiLanSocket.wifiPort != port { return }
            os_log("NearDrop BLE Phone declined Wi-Fi path", type: .default)
            if sentLast || peerLast { failDrain(); return }
            guard !retryUsed else { fallback(); return }
            retryUsed = true
            closeAttempt()
            os_log("NearDrop BLE Retrying Wi-Fi in 5 seconds", type: .default)
            DispatchQueue.main.async {
                NotificationCenter.default.post(name: Notification.Name("NearDrop.wifiRetry"), object: nil)
            }
            NearbyConnection.dispatchQueue.asyncAfter(deadline: .now() + 5) { [weak self] in
                self?.begin()
            }
        case .lastWriteToPriorChannel:
            peerLast = true
            if sentLast { try sendSafe() }
        case .safeToClosePriorChannel:
            guard sentSafe, let next = candidate else { return }
            var bye = UpgradeFrame()
            bye.version = .v1
            bye.v1.type = .disconnection
            bye.v1.disconnection.requestSafeToDisconnect = false
            bye.v1.disconnection.ackSafeToDisconnect = false
            owner.sendFrameAsync(try bye.serializedData())
            candidate = nil
            ended = true
            owner.switchChannel(to: next)
            try owner.resumeWrites()
            os_log("NearDrop BLE Encrypted session switched to Wi-Fi", type: .default)
            DispatchQueue.main.async {
                NotificationCenter.default.post(name: NearbyConnectionManager.didUpgradeBLE, object: nil)
            }
        default: break
        }
    }

    private func failDrain() {
        guard !ended else { return }
        cancel()
        // Once LAST is on the wire, restarting on the old channel is unsafe.
        owner?.lastError = NearbyError.protocolError("Wi-Fi negotiation interrupted")
        owner?.protocolError()
    }

    private func fallback() {
        guard !ended else { return }
        if sentLast || peerLast { failDrain(); return }
        cancel()
        DispatchQueue.main.async {
            NotificationCenter.default.post(name: Notification.Name("NearDrop.wifiFallback"), object: nil)
        }
    }

    private func closeAttempt() {
        offeredPort = nil
        listener?.cancel()
        listener = nil
        candidate?.cancel()
        candidate = nil
    }

    func cancel() {
        ended = true
        closeAttempt()
    }
}
