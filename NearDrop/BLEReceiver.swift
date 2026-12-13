import Foundation
import os.log
import CoreBluetooth
import NearbyShare

/// Opt-in, single-peer receiver. No Bluetooth access until the menu item is selected.
final class BLEReceiver: NSObject, CBPeripheralManagerDelegate {
    private let serviceID = CBUUID(string: "FEF3")
    private let slot = CBMutableCharacteristic(type: CBUUID(string: "00000000-0000-3000-8000-000000000000"),
                                              properties: .read, value: nil, permissions: .readable)
    private let input = CBMutableCharacteristic(type: CBUUID(string: "00000100-0004-1000-8000-001A11000101"),
                                               properties: .write, value: nil, permissions: .writeable)
    // Android requests the CCCD indication bit for the Apple Weave transport.
    private let output = CBMutableCharacteristic(type: CBUUID(string: "00000100-0004-1000-8000-001A11000102"),
                                                properties: .indicate, value: nil, permissions: [])
    private let advertisement: BLEAdvertisement
    private var manager: CBPeripheralManager?
    private var service: CBMutableService?
    private var peer: CBCentral?
    private var pipe: BLEPipe?
    private var timer: Timer?
    private var deadline: TimeInterval = 0
    private var readObserved = false
    private let windowEnd: TimeInterval
    private(set) var canRearm = false
    private let report: (String, Bool) -> Void

    init(windowEnd: TimeInterval, report: @escaping (String, Bool) -> Void) {
        self.windowEnd = windowEnd
        self.report = report
        advertisement = BLEAdvertisement(endpointID: NearbyConnectionManager.shared.endpointID,
                                         name: Host.current().localizedName ?? "Mac")
        super.init()
    }

    func start() {
        report(NSLocalizedString("BLEStarting", value: "Starting Bluetooth…", comment: ""), true)
        manager = CBPeripheralManager(delegate: self, queue: .main,
                      options: [CBPeripheralManagerOptionShowPowerAlertKey: false])
        NotificationCenter.default.addObserver(self, selector: #selector(upgraded),
            name: NearbyConnectionManager.didUpgradeBLE, object: nil)
        NotificationCenter.default.addObserver(self, selector: #selector(retrying),
            name: Notification.Name("NearDrop.wifiRetry"), object: nil)
        NotificationCenter.default.addObserver(self, selector: #selector(fallback),
            name: Notification.Name("NearDrop.wifiFallback"), object: nil)
        renewTimeout()
        let clock = Timer(timeInterval: 2, repeats: true) { [weak self] _ in
            guard let self = self, ProcessInfo.processInfo.systemUptime >= self.deadline else { return }
            if self.peer != nil {
                self.stop(NSLocalizedString("BLEIdle", value: "BLE session timed out", comment: ""))
            } else if self.readObserved {
                self.stop(NSLocalizedString("BLEReadOnly", value: "BLE stopped after a service read", comment: ""))
            } else {
                self.stop(NSLocalizedString("BLETimeout", value: "BLE stopped without a service read", comment: ""))
            }
        }
        timer = clock
        RunLoop.main.add(clock, forMode: .common)
    }

    @objc private func retrying() {
        report(NSLocalizedString("BLEWiFiRetry", value: "BLE • Retrying Wi-Fi in 5 seconds", comment: ""), true)
    }

    @objc private func fallback() {
        report(NSLocalizedString("BLEWiFiFallback", value: "Receiving via BLE • Wi-Fi unavailable", comment: ""), true)
    }

    @objc private func upgraded() {
        // Allow the plaintext close to reach the central before removing the service.
        let message = NSLocalizedString("BLEUpgraded", value: "BLE session moved to Wi-Fi", comment: "")
        report(message, true)
        upgradedStatus = message
        DispatchQueue.main.asyncAfter(deadline: .now() + 1) { [weak self] in self?.finish(message) }
    }
    private var upgradedStatus: String?

    private func renewTimeout() {
        deadline = peer == nil ? windowEnd : ProcessInfo.processInfo.systemUptime + 120
    }

    private func finish(_ message: String) {
        canRearm = true
        stop(message)
    }

    func stop(_ message: String = "") {
        guard let peripheral = manager else { return }
        NotificationCenter.default.removeObserver(self)
        manager = nil
        timer?.invalidate()
        timer = nil
        peripheral.delegate = nil
        if peripheral.state == .poweredOn {
            peripheral.stopAdvertising()
            peripheral.removeAllServices()
        }
        pipe?.close()
        pipe = nil
        peer = nil
        service = nil
        report(upgradedStatus ?? message, false)
    }

    func peripheralManagerDidUpdateState(_ peripheral: CBPeripheralManager) {
        guard peripheral === manager else { return }
        switch peripheral.state {
        case .poweredOn:
            guard service == nil else { return }
            let gatt = CBMutableService(type: serviceID, primary: true)
            gatt.characteristics = [slot, input, output]
            service = gatt
            peripheral.add(gatt)
        case .unknown: return
        case .unauthorized:
            stop(NSLocalizedString("BLEDenied", value: "Allow Bluetooth access in System Settings", comment: ""))
        case .poweredOff:
            stop(NSLocalizedString("BLEOff", value: "Bluetooth is off", comment: ""))
        default:
            stop(NSLocalizedString("BLEUnavailable", value: "Bluetooth unavailable", comment: ""))
        }
    }

    func peripheralManager(_ peripheral: CBPeripheralManager, didAdd service: CBService, error: Error?) {
        guard peripheral === manager, service.uuid == serviceID else { return }
        guard error == nil else {
            stop(NSLocalizedString("BLEServiceError", value: "Could not register BLE service", comment: ""))
            return
        }
        peripheral.startAdvertising([CBAdvertisementDataServiceUUIDsKey: [serviceID],
                                     CBAdvertisementDataLocalNameKey: advertisement.localName])
    }

    func peripheralManagerDidStartAdvertising(_ peripheral: CBPeripheralManager, error: Error?) {
        guard peripheral === manager else { return }
        guard error == nil else {
            stop(NSLocalizedString("BLEAdvertError", value: "BLE advertising failed", comment: ""))
            return
        }
        renewTimeout()
        if peer == nil && !readObserved {
            report(NSLocalizedString("BLEWaiting", value: "BLE advertising • Waiting for a read", comment: ""), true)
        }
    }

    func peripheralManager(_ peripheral: CBPeripheralManager, didReceiveRead request: CBATTRequest) {
        guard peripheral === manager, request.characteristic.uuid == slot.uuid else {
            peripheral.respond(to: request, withResult: .requestNotSupported)
            return
        }
        guard request.offset >= 0, request.offset <= advertisement.slot.count else {
            peripheral.respond(to: request, withResult: .invalidOffset)
            return
        }
        request.value = Data(advertisement.slot.dropFirst(request.offset))
        peripheral.respond(to: request, withResult: .success)
        readObserved = true
        if peer == nil {
            report(NSLocalizedString("BLERead", value: "BLE advertisement read by a device", comment: ""), true)
        }
    }

    func peripheralManager(_ peripheral: CBPeripheralManager, central: CBCentral,
                           didSubscribeTo characteristic: CBCharacteristic) {
        guard peripheral === manager, characteristic.uuid == output.uuid, peer == nil else { return }
        guard ProcessInfo.processInfo.systemUptime < windowEnd else { stop(); return }
        peer = central
        peripheral.stopAdvertising()
        renewTimeout()
        report(NSLocalizedString("BLESubscribed", value: "BLE notifications enabled", comment: ""), true)
        pipe = BLEPipe(port: { NearbyConnectionManager.shared.receiverPort }, notify: { [weak self] packet in
            guard let self = self, let peer = self.peer, let manager = self.manager else { return false }
            return manager.updateValue(packet, for: self.output, onSubscribedCentrals: [peer])
        }, report: { [weak self] phase in self?.update(phase) })
    }

    private func update(_ phase: BLEPipe.Phase) {
        guard manager != nil else { return }
        switch phase {
        case .confirmed:
            report(NSLocalizedString("BLEConfirmed", value: "BLE channel ready", comment: ""), true)
        case .introduced:
            report(NSLocalizedString("BLEIntroduced", value: "Nearby session started", comment: ""), true)
        case .exchanging:
            report(NSLocalizedString("BLEConnected", value: "BLE connected to NearDrop", comment: ""), true)
        case .closed:
            finish(NSLocalizedString("BLEEnded", value: "BLE session ended", comment: ""))
        case .failed:
            stop(NSLocalizedString("BLEFailed", value: "BLE transport error", comment: ""))
        }
    }

    func peripheralManager(_ peripheral: CBPeripheralManager, central: CBCentral,
                           didUnsubscribeFrom characteristic: CBCharacteristic) {
        guard peripheral === manager, characteristic.uuid == output.uuid,
              central.identifier == peer?.identifier else { return }
        update(.closed)
    }

    func peripheralManager(_ peripheral: CBPeripheralManager, didReceiveWrite requests: [CBATTRequest]) {
        guard let request = requests.first else { return }
        guard peripheral === manager, let peer = peer, let pipe = pipe,
              request.central.identifier == peer.identifier, request.characteristic.uuid == input.uuid else {
            os_log("NearDrop BLE Write before valid subscription", type: .default)
            peripheral.respond(to: request, withResult: .writeNotPermitted)
            return
        }
        // Weave uses individual ATT writes with response, never prepared long writes.
        guard requests.count == 1, request.offset == 0, let packet = request.value else {
            peripheral.respond(to: request, withResult: .requestNotSupported)
            return
        }
        do {
            try pipe.receive(packet, maximumUpdate: peer.maximumUpdateValueLength)
            renewTimeout()
            peripheral.respond(to: request, withResult: .success)
        } catch {
            os_log("NearDrop BLE Rejected write %{public}@, size %d, header %d", type: .default, String(describing: error), packet.count, Int(packet.first ?? 0))
            peripheral.respond(to: request, withResult: .unlikelyError)
            stop(NSLocalizedString("BLEInvalid", value: "Unsupported BLE packet", comment: ""))
        }
    }

    func peripheralManagerIsReady(toUpdateSubscribers peripheral: CBPeripheralManager) {
        if peripheral === manager { pipe?.flush() }
    }
}
