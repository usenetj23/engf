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
        if showsProgram, model.offersProgramLookup(alert.app) { Section("Program") { AlertProgramLookup(alert: alert) } }
        if let ip, features.reputation {
            Section("Reputation") { reputation(ip) }
        }
        if features.virusTotal, host != nil || ip != nil {
            Section("VirusTotal") {
                ForEach([host, ip].compactMap { $0 }, id: \.self) { VirusTotalCard(text: $0, connection: nil) }
            }
        }
        if features.popularity, let host, let domain = AppModel.trancoDomain(of: host) { Section("Popularity") { TrancoCard(domain: domain) } }
        if let ip, features.shodan { Section("Shodan") { ShodanCard(ip: ip) } }
        if let ip, features.censys { Section("Censys") { CensysCard(ip: ip) } }
        if features.urlscan, let target = AppModel.urlscanTarget(host: host, ip: ip) {
            Section("urlscan.io") { UrlscanCard(target: target) }
        }
    }

    @ViewBuilder private func reputation(_ ip: String) -> some View {
        ForEach(model.reputationAnswers(forIP: ip), id: \.provider) { answer in
            LabeledContent(answer.provider.title) {
                VStack(alignment: .trailing, spacing: Theme.Spacing.xxs) {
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
