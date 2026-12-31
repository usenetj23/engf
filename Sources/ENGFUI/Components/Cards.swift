import SwiftUI

extension EnvironmentValues {
    @Entry var cardFillsHeight = false
}

extension View {
    func cardsOfOneHeight() -> some View {
        fixedSize(horizontal: false, vertical: true).environment(\.cardFillsHeight, true)
    }
}

public struct Card<Content: View>: View {
    @Environment(\.cardFillsHeight) private var fillsHeight
    let padding: CGFloat
    let content: Content

    public init(padding: CGFloat = Theme.Spacing.l, @ViewBuilder content: () -> Content) {
        self.padding = padding
        self.content = content()
    }

    public var body: some View {
        let surface = RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous)
        content
            .padding(padding)
            .frame(maxWidth: .infinity, maxHeight: fillsHeight ? .infinity : nil, alignment: fillsHeight ? .topLeading : .leading)
            .background(Theme.cardBackground, in: surface)
            .overlay { surface.strokeBorder(Theme.hairline.opacity(0.5)) }
    }
}

public struct SectionCard<Content: View, Accessory: View>: View {
    let title: String
    let symbol: String?
    let accessory: Accessory
    let content: Content
    private var foldKey: String?

    public init(_ title: String, symbol: String? = nil, @ViewBuilder accessory: () -> Accessory, @ViewBuilder content: () -> Content) {
        self.title = title
        self.symbol = symbol
        self.accessory = accessory()
        self.content = content()
    }

    public func collapsible(key: String? = nil) -> SectionCard {
        var folding = self
        folding.foldKey = "engf.collapsed.\(key ?? title)"
        return folding
    }

    public var body: some View {
        Card {
            if let foldKey {
                FoldingBody(title: title, symbol: symbol, foldKey: foldKey, accessory: accessory, content: content)
            } else {
                VStack(alignment: .leading, spacing: Theme.Spacing.m) {
                    HStack {
                        SectionTitle(title: title, symbol: symbol)
                        Spacer()
                        accessory
                    }
                    content
                }
            }
        }
    }
}

public extension SectionCard where Accessory == EmptyView {
    init(_ title: String, symbol: String? = nil, @ViewBuilder content: () -> Content) {
        self.init(title, symbol: symbol, accessory: EmptyView.init, content: content)
    }
}

private struct SectionTitle: View {
    let title: String
    let symbol: String?

    var body: some View {
        if let symbol { SymbolTile(symbol: symbol) }
        Text(title).font(.egSectionTitle)
    }
}

private struct FoldingBody<Content: View, Accessory: View>: View {
    let title: String
    let symbol: String?
    let accessory: Accessory
    let content: Content
    @AppStorage private var isFolded: Bool

    init(title: String, symbol: String?, foldKey: String, accessory: Accessory, content: Content) {
        self.title = title
        self.symbol = symbol
        self.accessory = accessory
        self.content = content
        _isFolded = AppStorage(wrappedValue: false, foldKey)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.m) {
            HStack {
                Button { isFolded.toggle() } label: {
                    HStack(spacing: Theme.Spacing.xs) {
                        Image(systemName: "chevron.right")
                            .font(.caption.weight(.semibold))
                            .rotationEffect(isFolded ? .zero : .degrees(90))
                        SectionTitle(title: title, symbol: symbol)
                    }
                }
                .buttonStyle(.plain)
                .accessibilityLabel(isFolded ? tr("\(title), collapsed") : tr("\(title), expanded"))
                Spacer()
                accessory
            }
            if !isFolded { content }
        }
    }
}
