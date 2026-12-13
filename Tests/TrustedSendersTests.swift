#if TRUST_TEST
import Foundation
import CryptoKit

@main
struct TrustedSendersTests {
    static func main() throws {
        let suite = "NearDropTests." + UUID().uuidString
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let phone = P256.Signing.PrivateKey()
        let otherPhone = P256.Signing.PrivateKey()
        let first = Data(repeating: 7, count: 32)
        let next = Data(repeating: 8, count: 32)
        func sign(_ key: P256.Signing.PrivateKey, _ token: Data) throws -> Data {
            try key.signature(for: Data([1]) + token).derRepresentation
        }
        let sig = try sign(phone, first)
        let initial = SenderProof(token: first, signedData: sig)!
        let nextProof = SenderProof(token: next, signedData: try sign(phone, next))!
        let stranger = SenderProof(token: next, signedData: try sign(otherPhone, next))!
        precondition(initial.candidates.contains(phone.publicKey.x963Representation))
        precondition(SenderProof(token: first, signedData: Data(repeating: 4, count: 72)) == nil)
        precondition(SenderProof(token: Data(), signedData: sig) == nil)
        let store = TrustedSenders(defaults: defaults)
        precondition(!store.accepts(initial))
        store.remember(name: "Same name", proof: initial)
        let loaded = TrustedSenders(defaults: defaults)
        precondition(!loaded.accepts(nil) && !loaded.accepts(stranger))
        precondition(!loaded.accepts(SenderProof(token: next, signedData: sig)))
        precondition(loaded.accepts(nextProof))
        precondition(loaded.entries.first?.keys == [phone.publicKey.x963Representation])
        loaded.remember(name: "Same name", proof: stranger)
        precondition(loaded.entries.count == 2)
        loaded.forget(loaded.entries[0].id)
        precondition(!TrustedSenders(defaults: defaults).accepts(nextProof))
        print("PASS signed sessions, persistence, replay, same name, key change, missing proof and revocation")
    }
}
#endif
