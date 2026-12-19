import SwiftUI
import ENGFCore

struct ProfileAppearance: Identifiable, Hashable {
    let symbol: String
    let title: String
    let tint: GroupColor
    var id: String { symbol }

    private static let table: [(String, String, GroupColor)] = [
        ("house.fill", "Home", .blue), ("briefcase.fill", "Briefcase", .indigo),
        ("building.2.fill", "Office building", .teal), ("wifi", "Wi-Fi", .orange),
        ("chevron.left.forwardslash.chevron.right", "Code", .purple), ("shield.lefthalf.filled", "Shield", .green),
        ("lock.fill", "Lock", .red), ("person.crop.circle", "Person", .pink),
        ("laptopcomputer", "Laptop", .indigo), ("airplane", "Travel", .blue),
        ("tram.fill", "Commute", .teal), ("cup.and.saucer.fill", "Café", .orange),
        ("graduationcap.fill", "School", .purple), ("gamecontroller.fill", "Games", .green),
        ("hammer.fill", "Tools", .red), ("globe", "Globe", .pink),
        ("personalhotspot", "Personal hotspot", .green), ("antenna.radiowaves.left.and.right", "Cellular", .mint),
        ("iphone", "Phone", .gray), ("network.badge.shield.half.filled", "VPN", .navy),
        ("car.fill", "Car", .coral), ("bed.double.fill", "Hotel", .lavender),
        ("cart.fill", "Shop", .olive), ("cross.case.fill", "Health", .maroon),
        ("moon.fill", "Night", .indigo), ("sun.max.fill", "Day", .yellow),
        ("eye.slash.fill", "Private", .brown), ("server.rack", "Server", .cyan),
        ("tv.fill", "Media", .lime), ("figure.walk", "Out and about", .sand),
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
