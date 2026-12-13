import CryptoKit
import Foundation

/// A Nearby Connections v2 advertisement for the FEF3 GATT service.
/// On macOS Google encodes the 15-byte, single-slot header in the local
/// name and lets the central read the complete advertisement from slot 0.
struct BLEAdvertisement {
	let localName: String
	let slot: Data

	init(endpointID: [UInt8], name: String) {
		var rng = SystemRandomNumberGenerator()
		let random = (0..<146).map { _ in UInt8.random(in: .min ... .max, using: &rng) }
		self.init(endpointID: endpointID, name: name, entropy: random)
	}

	// Separate the entropy source so protocol fixtures can check every byte.
	init(endpointID: [UInt8], name: String, entropy: [UInt8]) {
		precondition(endpointID.count == 4 && entropy.count == 146)
		let dummy = Data(entropy.prefix(128))
		let identity = entropy[128..<144]
		let token = entropy.suffix(2)
		let serviceID = Data("NearbySharing".utf8)
		let serviceHash = SHA256.hash(data: serviceID).prefix(3)

		// 131 bytes maximum for endpoint info, of which 18 precede the name.
		// Avoid truncating a multi-byte UTF-8 scalar.
		var displayName = Data((name.isEmpty ? "Mac" : name).utf8.prefix(113))
		while String(data: displayName, encoding: .utf8) == nil {
			displayName.removeLast()
		}
		var info = Data([0x26]) // v1, visible, computer
		info.append(contentsOf: identity)
		info.append(UInt8(displayName.count))
		info.append(displayName)

		var body = Data([0x23]) // v1, point-to-point
		body.append(contentsOf: serviceHash)
		body.append(contentsOf: endpointID)
		body.append(UInt8(info.count))
		body.append(info)
		body.append(Data(repeating: 0, count: 8)) // No classic BT address, UWB or WebRTC.

		var value = Data([0x48]) // Medium v2, socket v2, regular GATT
		value.append(contentsOf: serviceHash)
		withUnsafeBytes(of: UInt32(body.count).bigEndian) { value.append(contentsOf: $0) }
		value.append(body)
		value.append(contentsOf: token)
		slot = value

		// See google/nearby, Ble::CreateAdvertisementHeader. Hash the dummy
		// service first, then chain the single GATT slot into that digest.
		var filter = Data(repeating: 0, count: 10)
		for id in [serviceID, dummy] {
			let bits = Self.murmurLow64(id)
			let a = UInt32(truncatingIfNeeded: bits)
			let b = UInt32(bits >> 32)
			for index in UInt32(1)...5 {
				let hash = a &+ (b &* index)
				let bit = Int((hash > Int32.max ? ~hash : hash) % 80)
				filter[bit / 8] |= 1 << (bit % 8)
			}
		}

		var input = Data(SHA256.hash(data: dummy).prefix(4))
		input.append(value)
		var header = Data([0x41]) // v2, legacy advertising, one slot, no PSM
		header.append(filter)
		header.append(contentsOf: SHA256.hash(data: input).prefix(4))
		localName = header.base64EncodedString()
			.replacingOccurrences(of: "+", with: "-")
			.replacingOccurrences(of: "/", with: "_")
	}

	/// Low 64 bits of MurmurHash3 x64_128, seed zero, as used by Guava's
	/// MURMUR128_MITZ_32 Bloom filter. Words are always little-endian.
	private static func murmurLow64(_ data: Data) -> UInt64 {
		func rotate(_ n: UInt64, _ count: Int) -> UInt64 {
			(n << count) | (n >> (64 - count))
		}
		func mix(_ n: UInt64) -> UInt64 {
			let a = (n ^ (n >> 33)) &* 0xff51afd7ed558ccd
			let b = (a ^ (a >> 33)) &* 0xc4ceb9fe1a85ec53
			return b ^ (b >> 33)
		}
		func word(_ slice: Data) -> UInt64 {
			slice.reversed().reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
		}

		let c1: UInt64 = 0x87c37b91114253d5
		let c2: UInt64 = 0x4cf5ad432745937f
		var h1: UInt64 = 0
		var h2: UInt64 = 0
		for offset in stride(from: 0, to: data.count, by: 16) {
			let chunk = data.dropFirst(offset).prefix(16)
			h1 ^= rotate(word(chunk.prefix(8)) &* c1, 31) &* c2
			if chunk.count == 16 {
				h1 = (rotate(h1, 27) &+ h2) &* 5 &+ 0x52dce729
			}
			h2 ^= rotate(word(chunk.dropFirst(8)) &* c2, 33) &* c1
			if chunk.count == 16 {
				h2 = (rotate(h2, 31) &+ h1) &* 5 &+ 0x38495ab5
			}
		}
		h1 ^= UInt64(data.count)
		h2 ^= UInt64(data.count)
		h1 &+= h2
		h2 &+= h1
		return mix(h1) &+ mix(h2)
	}
}
