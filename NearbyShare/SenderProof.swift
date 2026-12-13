import Foundation
import BigInt
import SwiftECC
import CryptoKit

/// Quick Share's sender signs 0x01 || UKEY2 authentication token. A public
/// certificate is usually unavailable to non-Google peers. SEC 1 §4.1.6 gives
/// possible verification keys from a signature, NOT evidence of prior trust.
/// Only an explicit PIN-confirmed enrollment may store these candidates.
public struct SenderProof {
    private let message: Data
    private let signature: P256.Signing.ECDSASignature
    public let candidates: [Data]

    init?(token: Data, signedData: Data) {
        guard token.count == 32, (8...72).contains(signedData.count),
              let signature = try? P256.Signing.ECDSASignature(derRepresentation: signedData),
              signature.derRepresentation == signedData else { return nil }
        let message = Data([1]) + token
        let d = Domain.instance(curve: .EC256r1)
        let n = d.order
        let raw = signature.rawRepresentation
        let r = BInt(magnitude: Array(raw.prefix(32)))
        let s = BInt(magnitude: Array(raw.suffix(32)))
        guard r > 0, r < n, s > 0, s < n else { return nil }
        let inverse = r.modInverse(n)
        let z = BInt(magnitude: Array(SHA256.hash(data: message)))
        guard let offset = try? d.multiplyPoint(d.g, (z * inverse).mod(n)) else { return nil }
        var keys = [Data]()
        for x in [r, r + n] where x < d.p {
            let bytes = x.asMagnitudeBytes()
            for sign: UInt8 in [2, 3] {
                let compressed = [sign] + [UInt8](repeating: 0, count: 32 - bytes.count) + bytes
                guard let point = try? d.decodePoint(compressed),
                      let scaled = try? d.multiplyPoint(point, (s * inverse).mod(n)),
                      let q = try? d.subtractPoints(scaled, offset), !q.infinity,
                      let encoded = try? d.encodePoint(q),
                      let key = try? P256.Signing.PublicKey(x963Representation: encoded),
                      key.isValidSignature(signature, for: message) else { continue }
                keys.append(key.x963Representation)
            }
        }
        guard !keys.isEmpty else { return nil }
        self.candidates = keys
        self.message = message
        self.signature = signature
    }

    /// Check a previously enrolled key against this fresh handshake.
    public func verifies(_ storedKey: Data) -> Bool {
        guard let key = try? P256.Signing.PublicKey(x963Representation: storedKey) else { return false }
        return key.isValidSignature(signature, for: message)
    }
}
