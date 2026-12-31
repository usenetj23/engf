import ENGFCore
import SwiftUI

struct AlertRoute: View {
    @Environment(AppModel.self) private var model
    let alert: PendingAlert
    let appName: String
    let onQuit: (_ force: Bool) -> Void
    var onDenyAndQuit: (() -> Void)?

    private static let tile: CGFloat = 46

    private var sentence: String {
        alert.direction == .incoming
            ? tr("\(alert.endpoint.serverTitle) wants to connect to \(alert.app.name)")
            : tr("\(appName) wants to connect to \(alert.endpoint.serverTitle)")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if alert.direction == .incoming { server; way; application } else { application; way; server }
        }
        .alertCard()
        .contentShape(Rectangle())
        .gesture(WindowDragGesture())
        .accessibilityElement(children: .contain)
        .accessibilityLabel(sentence)
    }

    private var application: some View {
        let signing = alert.app.signing
        return HStack(spacing: Theme.Spacing.m) {
            AppIconTile(app: alert.app, size: Self.tile)
            VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                Text(appName).font(.title3.weight(.semibold)).lineLimit(1).truncationMode(.middle).help(appName)
                HStack(spacing: Theme.Spacing.xs) {
                    Image(systemName: signing.isVerified ? "checkmark.shield.fill" : "exclamationmark.shield.fill")
                        .foregroundStyle(signing.isVerified ? Theme.allowed : Theme.attention).accessibilityHidden(true)
                    Text(alert.app.signingSummary).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                }
                .font(.callout)
            }
            Spacer(minLength: 0)
            AlertProgramMenu(app: alert.app, pid: alert.pid, onQuit: onQuit, onDenyAndQuit: onDenyAndQuit)
        }
    }

    private var way: some View {
        HStack(spacing: Theme.Spacing.m) {
            VStack(spacing: 0) {
                Capsule().fill(Theme.barGradient(direction)).frame(width: 3)
                Image(systemName: "chevron.compact.down").font(.system(size: 13, weight: .bold)).foregroundStyle(direction).padding(.top, -5)
            }
            .frame(width: Self.tile, height: 34)
            .accessibilityHidden(true)
            Text(alert.detailLine).lineLimit(1).truncationMode(.middle)
            Spacer(minLength: 0)
            if alert.attemptCount > 1 { TagLabel(tr("Tried \(alert.attemptCount) times"), tone: .neutral).fixedSize() }
        }
        .font(.callout).foregroundStyle(.secondary).tabularNumbers()
    }

    private var direction: Color { alert.direction == .incoming ? Theme.incoming : Theme.outgoing }

    private var server: some View {
        HStack(spacing: Theme.Spacing.m) {
            serverTile
            Text(alert.endpoint.serverTitle)
                .font(.title3.weight(.semibold))
                .lineLimit(2).truncationMode(.middle).textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, minHeight: 50, alignment: .leading)
                .help(alert.endpoint.serverTitle)
        }
    }

    @ViewBuilder private var serverTile: some View {
        if model.settings.showLocations, let geo = alert.endpoint.geo, !geo.isLocal, CountryFlagImage.exists(geo.countryCode, in: model) {
            CountryFlagImage(code: geo.countryCode, width: 32)
                .frame(width: Self.tile, height: Self.tile)
                .background(.quaternary.opacity(0.6), in: RoundedRectangle(cornerRadius: Self.tile * 0.28, style: .continuous))
        } else {
            SymbolTile(symbol: alert.endpoint.isOnLocalNetwork ? "house.fill" : "globe", color: direction, size: Self.tile)
        }
    }
}
