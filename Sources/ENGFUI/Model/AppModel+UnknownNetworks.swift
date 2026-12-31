import Foundation
import ENGFCore

public struct UnknownNetworkQuestion: Sendable, Hashable, Identifiable {
    public var signatures: Set<NetworkSignature>
    public var name: String?
    public var id: Set<NetworkSignature> { signatures }
}

nonisolated public struct KnownNetwork: Sendable, Hashable, Identifiable {
    public var signature: NetworkSignature
    public var profileID: UUID
    public var profileName: String
    public var isCurrent: Bool
    public var id: NetworkSignature { signature }
}

extension AppModel {
    public var knownNetworks: [KnownNetwork] {
        profiles.sorted { $0.sortOrder < $1.sortOrder }.flatMap { profile in
            networks(of: profile.id).sorted { $0.title < $1.title }.map {
                KnownNetwork(signature: $0, profileID: profile.id, profileName: profile.title, isCurrent: network.signatures.contains($0))
            }
        }
    }

    public func forgetNetwork(_ signature: NetworkSignature) {
        for (profileID, bound) in profileNetworks where bound.contains(signature) { unbind(signature, from: profileID) }
    }

    func askAboutUnknownNetwork(_ context: NetworkContext) {
        guard settings.askOnUnknownNetwork, settings.switchProfilesAutomatically, unknownNetworkQuestion == nil,
              context.signatures.isDisjoint(with: networksNotAskedAgain),
              ProfileSwitcher.isUnknown(context, profiles: profiles.filter { isHere($0.machineID) }, networks: profileNetworks) else { return }
        unknownNetworkQuestion = UnknownNetworkQuestion(signatures: context.signatures, name: context.ssid)
        noticeUnknownNetwork(context.ssid)
    }

    public func answerUnknownNetwork(_ profileID: UUID?) {
        guard let question = unknownNetworkQuestion else { return }
        unknownNetworkQuestion = nil
        guard let profileID else { networksNotAskedAgain.formUnion(question.signatures); return }
        guard network.signatures == question.signatures, bindCurrentNetwork(to: profileID) else { return }
        if profileID != activeProfileID { switchProfile(profileID) }
    }
}
