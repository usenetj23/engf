import SwiftUI
import ENGFCore

struct AlertChecksView: View {
    @Environment(AppModel.self) private var model
    let alert: PendingAlert

    var body: some View {
        Form { AlertChecksSections(alert: alert) }
            .formStyle(.grouped)
            .scrollContentBackground(.hidden)
            .frame(width: 380, height: 460)
    }
}

struct AlertChecksSections: View {
    @Environment(AppModel.self) private var model
    let alert: PendingAlert
    var showsProgram = true

    var body: some View {
        let (ip, host) = model.checkTargets(for: alert), features = model.features
        if showsProgram, model.offersProgramLookup(alert.app) { Section(tr("Program")) { AlertProgramLookup(alert: alert) } }
        if let ip, features.reputation {
            Section(tr("Reputation")) { reputation(ip) }
        }
        if features.virusTotal, host != nil || ip != nil {
            Section(tr("VirusTotal")) {
                ForEach([host, ip].compactMap { $0 }, id: \.self) { VirusTotalCard(text: $0, connection: nil) }
            }
        }
        if features.popularity, let host, let domain = AppModel.trancoDomain(of: host) { Section(tr("Popularity")) { TrancoCard(domain: domain) } }
        if let ip, features.shodan { Section(tr("Shodan")) { ShodanCard(ip: ip) } }
        if let ip, features.censys { Section(tr("Censys")) { CensysCard(ip: ip) } }
        if features.urlscan, let target = AppModel.urlscanTarget(host: host, ip: ip) {
            Section(tr("urlscan.io")) { UrlscanCard(target: target) }
        }
    }

    @ViewBuilder private func reputation(_ ip: String) -> some View {
        ForEach(model.reputationAnswers(forIP: ip), id: \.provider) { answer in
            LabeledContent(answer.provider.title) {
                VStack(alignment: .trailing, spacing: Theme.Spacing.xxs) {
                    TagLabel(VirusTotalVerdict.title(answer.status), tone: VirusTotalVerdict.tone(answer.status))
                    Text(shown(answer.detail)).font(.caption).foregroundStyle(.secondary).multilineTextAlignment(.trailing)
                }
            }
        }
        if model.reputationBusy.contains(ip) {
            ProgressView().controlSize(.small)
        } else {
            Button(tr("Check Reputation"), systemImage: "shield.lefthalf.filled") { model.checkReputation(ofIP: ip) }
        }
    }
}
