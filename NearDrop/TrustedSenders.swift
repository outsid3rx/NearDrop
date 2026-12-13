import Foundation
#if !TRUST_TEST
import NearbyShare
#endif

/// Accessed only from the main queue. Names are display labels, never credentials.
final class TrustedSenders {
    struct Entry: Codable {
        let id: UUID
        let name: String
        var keys: [Data]
    }
    private let defaults: UserDefaults
    private let setting = "TrustedQuickShareKeys.v1"
    private(set) var entries: [Entry]

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        entries = defaults.data(forKey: setting).flatMap {
            try? JSONDecoder().decode([Entry].self, from: $0)
        } ?? []
    }

    func remember(name: String, proof: SenderProof) {
        guard !accepts(proof) else { return }
        entries.append(Entry(id: UUID(), name: name, keys: proof.candidates))
        save()
    }

    func accepts(_ proof: SenderProof?) -> Bool {
        guard let proof = proof else { return false }
        for index in entries.indices {
            let verified = entries[index].keys.filter(proof.verifies)
            guard verified.count == 1 else { continue }
            if entries[index].keys.count > 1 {
                entries[index].keys = verified
                save()
            }
            return true
        }
        return false
    }

    func forget(_ id: UUID) {
        entries.removeAll { $0.id == id }
        save()
    }

    private func save() {
        defaults.set(try? JSONEncoder().encode(entries), forKey: setting)
    }
}
