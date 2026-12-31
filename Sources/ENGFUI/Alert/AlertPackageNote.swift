import SwiftUI
import ENGFCore

struct AlertPackageNote: View {
    let text: String
    var symbol = "shippingbox"

    var body: some View {
        Label(text, systemImage: symbol)
            .font(.callout)
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, Theme.Spacing.m).padding(.vertical, Theme.Spacing.s)
            .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: Theme.Radius.inset, style: .continuous))
    }

    static func text(for alert: PendingAlert, in model: AppModel) async -> String? {
        let app = alert.app
        let earlier = PackageOrigin.earlierVersions(of: app.path, among: model.rules.compactMap { $0.appRef?.path })
        let isChanged = !model.changedProgramRules(for: app).isEmpty
        guard !earlier.isEmpty || isChanged else { return nil }
        let package = await ProgramOrigin.cached(app, isRunning: alert.pid != nil, forAlert: true)?.package
        return explanation(package, earlier: earlier, isChanged: isChanged)
    }

    static func explanation(_ package: PackageOrigin?, earlier: [String], isChanged: Bool) -> String? {
        guard let package else { return nil }
        let day = package.installedAt?.formatted(date: .abbreviated, time: .omitted)
        switch package.manager {
        case .homebrew:
            if let last = earlier.last {
                let named = earlier.count == 1 ? last : tr("\(earlier.dropLast().joined(separator: ", ")) and \(last)")
                return tr("This program is in Homebrew's folder for \(package.name) \(package.version). Your rules name \(named).")
            }
            guard isChanged else { return nil }
            return day.map { tr("This program is in Homebrew's folder for \(package.name) \(package.version), with an install receipt dated \($0).") }
                ?? tr("This program is in Homebrew's folder for \(package.name) \(package.version).")
        case .macPorts:
            guard isChanged else { return nil }
            return day.map { tr("MacPorts' registry lists this file under \(package.name) \(package.version), recorded \($0).") }
                ?? tr("MacPorts' registry lists this file under \(package.name) \(package.version).")
        }
    }
}
