import SwiftUI


public struct ToolbarStatusItem<Content: View>: ToolbarContent {
    let content: Content

    public init(@ViewBuilder content: () -> Content) { self.content = content() }

    public var body: some ToolbarContent {
        let item = ToolbarItem(placement: .primaryAction) { content }
        if #available(macOS 26, *) {
            item.sharedBackgroundVisibility(.hidden)
        } else {
            item
        }
    }
}

public extension View {
    func onWidthChange(_ action: @escaping (CGFloat) -> Void) -> some View {
        onGeometryChange(for: CGFloat.self, of: \.size.width, action: action)
    }
}
