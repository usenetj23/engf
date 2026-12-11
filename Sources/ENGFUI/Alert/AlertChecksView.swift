import SwiftUI
import ENGFCore

struct AlertChecksView: View {
    @Environment(AppModel.self) private var model
    let alert: PendingAlert

    var body: some View {
        let (ip, host) = model.checkTargets(for: alert)
        Form {
            if let ip, !model.settings.threatIntelAccounts.isEmpty {
                Section("Reputation") { reputation(ip) }
            }
            if model.virusTotalReady {
                Section("VirusTotal") {
                    ForEach([host, ip].compactMap { $0 }, id: \.self) { VirusTotalCard(text: $0, connection: nil) }
                }
            }
            if let host, let domain = AppModel.trancoDomain(of: host) { Section("Popularity") { TrancoCard(domain: domain) } }
            if let ip, model.shodanReady { Section("Shodan") { ShodanCard(ip: ip) } }
            if let ip, model.censysReady { Section("Censys") { CensysCard(ip: ip) } }
            if model.urlscanReady, let target = AppModel.urlscanTarget(host: host, ip: ip) {
                Section("urlscan.io") { UrlscanCard(target: target) }
            }
        }
        .formStyle(.grouped)
        .scrollContentBackground(.hidden)
        .frame(width: 380, height: 460)
    }

    @ViewBuilder private func reputation(_ ip: String) -> some View {
        ForEach(model.reputationAnswers(forIP: ip), id: \.provider) { answer in
            LabeledContent(answer.provider.title) {
                VStack(alignment: .trailing, spacing: 2) {
                    TagLabel(VirusTotalVerdict.title(answer.status), tone: VirusTotalVerdict.tone(answer.status))
                    Text(answer.detail).font(.caption).foregroundStyle(.secondary).multilineTextAlignment(.trailing)
                }
            }
        }
        if model.reputationBusy.contains(ip) {
            ProgressView().controlSize(.small)
        } else {
            Button("Check Reputation", systemImage: "shield.lefthalf.filled") { model.checkReputation(ofIP: ip) }
        }
    }
}
