import Foundation
import Network

/// One subscribed central. All callbacks, including Network.framework, run on the main queue.
/// Only connect to this process's existing receiver. No remote address comes from the radio.
final class BLEPipe {
    enum Phase { case confirmed, introduced, exchanging, closed, failed }
    enum Failure: Error { case unavailable, overflow }
    private var weave = BLEWeave()
    private let port: () -> UInt16?
    private let notify: (Data) -> Bool
    private let report: (Phase) -> Void
    private var socket: NWConnection?
    private var finished = false
    private var queued = [Data]()
    private var position = 0
    private var reading = false
    private var outboundBytes = 0
    private var eof = false

    init(port: @escaping () -> UInt16?, notify: @escaping (Data) -> Bool,
         report: @escaping (Phase) -> Void) {
        self.port = port
        self.notify = notify
        self.report = report
    }

    func receive(_ packet: Data, maximumUpdate: Int) throws {
        guard !finished else { throw Failure.unavailable }
        switch try weave.receive(packet, maximumUpdate: maximumUpdate) {
        case .more: break
        case .confirm(let response):
            report(.confirmed)
            queued.append(response)
            flush()
        case .introduced:
            report(.introduced)
        case .disconnected:
            close()
        case .data(let bytes):
            guard !bytes.isEmpty else { return }
            if socket == nil {
                guard let raw = port(), raw > 0, let localPort = NWEndpoint.Port(rawValue: raw)
                    else { throw Failure.unavailable }
                let local = NWConnection(host: .ipv4(.loopback), port: localPort, using: .tcp)
                socket = local
                local.stateUpdateHandler = { [weak self] state in
                    switch state {
                    case .failed, .waiting: self?.close(failed: true)
                    case .ready: self?.report(.exchanging)
                    default: break
                    }
                }
                local.start(queue: .main)
                flush()
            }
            let size = bytes.count
            guard size <= 6 * 1024 * 1024 - outboundBytes else { throw Failure.overflow }
            outboundBytes += size
            socket?.send(content: bytes, completion: .contentProcessed { [weak self] error in
                self?.outboundBytes -= size
                if error != nil { self?.close(failed: true) }
            })
        }
    }

    // Wait for CoreBluetooth's ready callback before resuming the same unsent packet.
    func flush() {
        guard !finished else { return }
        while position < queued.count {
            guard notify(queued[position]) else { return }
            position += 1
        }
        queued.removeAll(keepingCapacity: false)
        position = 0
        if eof { close(); return }
        guard !reading, let socket = socket else { return }
        reading = true
        socket.receive(minimumIncompleteLength: 1, maximumLength: 16384) { [weak self] data, _, done, error in
            guard let self = self, !self.finished else { return }
            self.reading = false
            guard error == nil else { self.close(failed: true); return }
            self.eof = done
            do {
                if let data = data, !data.isEmpty {
                    self.queued.append(contentsOf: try self.weave.send(data))
                }
                self.flush()
            } catch { self.close(failed: true) }
        }
    }

    func close(failed: Bool = false) {
        guard !finished else { return }
        finished = true
        socket?.stateUpdateHandler = nil
        socket?.cancel()
        socket = nil
        queued.removeAll()
        report(failed ? .failed : .closed)
    }
}
