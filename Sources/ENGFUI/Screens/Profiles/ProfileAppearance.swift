import SwiftUI
import ENGFCore

struct ProfileAppearance: Identifiable, Hashable {
    let symbol: String
    let title: String
    let tint: GroupColor
    var id: String { symbol }

    private static let table: [(String, String, GroupColor)] = [
        ("house.fill", tr("Home"), .blue), ("briefcase.fill", tr("Briefcase"), .indigo),
        ("building.2.fill", tr("Office building"), .teal), ("wifi", "Wi-Fi", .orange),
        ("chevron.left.forwardslash.chevron.right", tr("Code"), .purple), ("shield.lefthalf.filled", tr("Shield"), .green),
        ("lock.fill", tr("Lock"), .red), ("person.crop.circle", tr("Person"), .pink),
        ("laptopcomputer", tr("Laptop"), .indigo), ("airplane", tr("Travel"), .blue),
        ("tram.fill", tr("Commute"), .teal), ("cup.and.saucer.fill", tr("Café"), .orange),
        ("graduationcap.fill", tr("School"), .purple), ("gamecontroller.fill", tr("Games"), .green),
        ("hammer.fill", tr("Tools"), .red), ("globe", tr("Globe"), .pink),
        ("personalhotspot", tr("Personal hotspot"), .green), ("antenna.radiowaves.left.and.right", tr("Cellular"), .mint),
        ("iphone", tr("Phone"), .gray), ("network.badge.shield.half.filled", "VPN", .navy),
        ("car.fill", tr("Car"), .coral), ("bed.double.fill", tr("Hotel"), .lavender),
        ("cart.fill", tr("Shop"), .olive), ("cross.case.fill", tr("Health"), .maroon),
        ("moon.fill", tr("Night"), .indigo), ("sun.max.fill", tr("Day##time"), .yellow),
        ("eye.slash.fill", tr("Private"), .brown), ("server.rack", tr("Server"), .cyan),
        ("tv.fill", tr("Media"), .lime), ("figure.walk", tr("Out and about"), .sand),
    ]

    static let options = table.map { ProfileAppearance(symbol: $0.0, title: $0.1, tint: $0.2) }

    private static let bySymbol = Dictionary(options.map { ($0.symbol, $0) }, uniquingKeysWith: { first, _ in first })

    static func option(for symbol: String) -> ProfileAppearance? { bySymbol[symbol] }

    static func color(for symbol: String) -> Color { bySymbol[symbol].map { Theme.color(for: $0.tint) } ?? Theme.accent }
}

struct ProfileIconTile: View {
    let symbol: String
    var size: CGFloat = 32

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: size * Theme.Radius.tile, style: .continuous)
        Image(systemName: symbol)
            .font(.system(size: size * 0.5, weight: .semibold))
            .foregroundStyle(.white)
            .frame(width: size, height: size)
            .background(ProfileAppearance.color(for: symbol).gradient, in: shape)
            .accessibilityHidden(true)
    }
}
