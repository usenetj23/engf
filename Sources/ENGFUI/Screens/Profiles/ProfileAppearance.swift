import SwiftUI
import ENGFCore

enum ProfileAppearance {
    struct Option: Identifiable, Hashable {
        let symbol: String
        let title: String
        let color: GroupColor
        var id: String { symbol }
    }

    static let options: [Option] = [
        Option(symbol: "house.fill", title: "Home", color: .blue),
        Option(symbol: "briefcase.fill", title: "Briefcase", color: .indigo),
        Option(symbol: "building.2.fill", title: "Office building", color: .teal),
        Option(symbol: "wifi", title: "Wi-Fi", color: .orange),
        Option(symbol: "chevron.left.forwardslash.chevron.right", title: "Code", color: .purple),
        Option(symbol: "shield.lefthalf.filled", title: "Shield", color: .green),
        Option(symbol: "lock.fill", title: "Lock", color: .red),
        Option(symbol: "person.crop.circle", title: "Person", color: .pink),
        Option(symbol: "laptopcomputer", title: "Laptop", color: .indigo),
        Option(symbol: "airplane", title: "Travel", color: .blue),
        Option(symbol: "tram.fill", title: "Commute", color: .teal),
        Option(symbol: "cup.and.saucer.fill", title: "Café", color: .orange),
        Option(symbol: "graduationcap.fill", title: "School", color: .purple),
        Option(symbol: "gamecontroller.fill", title: "Games", color: .green),
        Option(symbol: "hammer.fill", title: "Tools", color: .red),
        Option(symbol: "globe", title: "Globe", color: .pink),
        Option(symbol: "personalhotspot", title: "Personal hotspot", color: .green),
        Option(symbol: "antenna.radiowaves.left.and.right", title: "Cellular", color: .mint),
        Option(symbol: "iphone", title: "Phone", color: .gray),
        Option(symbol: "network.badge.shield.half.filled", title: "VPN", color: .navy),
        Option(symbol: "car.fill", title: "Car", color: .coral),
        Option(symbol: "bed.double.fill", title: "Hotel", color: .lavender),
        Option(symbol: "cart.fill", title: "Shop", color: .olive),
        Option(symbol: "cross.case.fill", title: "Health", color: .maroon),
        Option(symbol: "moon.fill", title: "Night", color: .indigo),
        Option(symbol: "sun.max.fill", title: "Day", color: .yellow),
        Option(symbol: "eye.slash.fill", title: "Private", color: .brown),
        Option(symbol: "server.rack", title: "Server", color: .cyan),
        Option(symbol: "tv.fill", title: "Media", color: .lime),
        Option(symbol: "figure.walk", title: "Out and about", color: .sand),
    ]

    static func option(for symbol: String) -> Option? { options.first { $0.symbol == symbol } }

    static func color(for symbol: String) -> Color {
        option(for: symbol).map { Theme.color(for: $0.color) } ?? Theme.accent
    }
}

struct ProfileIconTile: View {
    let symbol: String
    var size: CGFloat = 32

    var body: some View {
        RoundedRectangle(cornerRadius: size * Theme.Radius.tile, style: .continuous)
            .fill(ProfileAppearance.color(for: symbol).gradient)
            .frame(width: size, height: size)
            .overlay {
                Image(systemName: symbol)
                    .font(.system(size: size * 0.5, weight: .semibold))
                    .foregroundStyle(.white)
            }
            .accessibilityHidden(true)
    }
}
