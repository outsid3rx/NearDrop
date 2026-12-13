import Foundation

// swiftc NearDrop/BLEAdvertisement.swift Tests/BLEAdvertisementTests.swift -o /tmp/ble-tests && /tmp/ble-tests
@main
struct BLEAdvertisementTests {
	static func main() {
		// Independent Java fixtures built with Guava murmur3_128().asLong(),
		// MessageDigest SHA-256, ByteBuffer and URL-safe Base64.
		let id = Array("aB12".utf8)
		let dummy = (0..<128).map { UInt8($0) }
		let suffix = (0..<16).map { UInt8($0) } + [0xab, 0xcd]
		let fixtures: [(String, [UInt8], String, String)] = [
			("Mac", dummy, "QWBAABADACADEAAz_R17",
			 "48fc9f5e0000002623fc9f5e614231321526000102030405060708090a0b0c0d0e0f034d61630000000000000000abcd"),
			("Маk 🍏", dummy.map { ~$0 }, "QSAAAFECAACDIABX2kPz",
			 "48fc9f5e0000002d23fc9f5e614231321c26000102030405060708090a0b0c0d0e0f0ad09cd0b06b20f09f8d8f0000000000000000abcd")
		]
		for (name, seed, expectedName, hex) in fixtures {
			let adv = BLEAdvertisement(endpointID: id, name: name, entropy: seed + suffix)
			precondition(adv.localName == expectedName)
			precondition(adv.slot.map { String(format: "%02x", $0) }.joined() == hex)
		}

		for count in 109...114 {
			let name = String(repeating: "A", count: count) + "🍏"
			let adv = BLEAdvertisement(endpointID: id, name: name)
			let nameLength = Int(adv.slot[34])
			let advertised = String(data: adv.slot[35..<(35 + nameLength)], encoding: .utf8)
			precondition(advertised == (count == 109 ? name : String(repeating: "A", count: min(113, count))))
			precondition(adv.slot.count == 45 + nameLength && adv.slot[16] <= 131)
			precondition(adv.localName.utf8.count == 20)
			precondition(Array(adv.slot[12..<16]) == id)
		}
		let fallback = BLEAdvertisement(endpointID: id, name: "", entropy: dummy + suffix)
		precondition(fallback.localName == fixtures[0].2)
		print("PASS: Two independent BLE vectors, UTF-8 boundary cases, empty name and endpoint ID")
	}
}
