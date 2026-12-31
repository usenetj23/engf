import SwiftUI

struct MapPath: View {
    @Environment(AppModel.self) private var model
    let selection: MapSelection
    let countryName: (String) -> String
    let cityName: String?
    let onSelect: (MapSelection) -> Void
    let onFocus: (String) -> Void

    private struct Part: Identifiable {
        var id: String { title }
        let title: String
        let symbol: String?
        let action: () -> Void
    }

    var body: some View {
        let parts = parts
        if parts.count > 1 {
            HStack(spacing: Theme.Spacing.row) {
                ForEach(parts) { part in
                    if part.id != parts.first?.id {
                        Image(systemName: "chevron.right").font(.system(size: 9, weight: .semibold)).foregroundStyle(.tertiary).accessibilityHidden(true)
                    }
                    Button(action: part.action) {
                        Label(part.title, systemImage: part.symbol ?? "circle").labelStyle(PathLabel(hasSymbol: part.symbol != nil)).lineLimit(1)
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(part.id == parts.last?.id ? .primary : .secondary)
                    .allowsHitTesting(part.id != parts.last?.id)
                    .help(part.id == parts.last?.id ? part.title : tr("Go back to \(part.title)"))
                }
                if let code = selection.countryCode, model.viewScope.country?.code != code {
                    Divider().frame(height: 14)
                    Button(tr("Focus"), systemImage: "viewfinder.circle") { onFocus(code) }
                        .buttonStyle(.plain)
                        .fixedSize()
                        .foregroundStyle(Theme.accent)
                        .help(tr("Show only \(countryName(code))"))
                }
            }
            .font(.callout)
            .padding(.horizontal, Theme.Spacing.m).padding(.vertical, 7)
            .floatingGlass(cornerRadius: Theme.Radius.control)
        }
    }

    private var parts: [Part] {
        var parts = [Part(title: tr("World"), symbol: "globe") {
            model.viewScope.app = nil
            model.viewScope.country = nil
            onSelect(MapSelection())
        }]
        if let app = model.viewScope.app {
            parts.append(Part(title: app.name, symbol: "app") { model.viewScope.country = nil; onSelect(MapSelection()) })
        }
        if let code = selection.countryCode ?? model.viewScope.country?.code {
            parts.append(Part(title: countryName(code), symbol: nil) { onSelect(MapSelection(countryCode: code)) })
        }
        if selection.cityID != nil, let cityName { parts.append(Part(title: cityName, symbol: "mappin") {}) }
        return parts
    }
}

private struct PathLabel: LabelStyle {
    let hasSymbol: Bool
    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: Theme.Spacing.xs) {
            if hasSymbol { configuration.icon.imageScale(.small) }
            configuration.title
        }
    }
}
