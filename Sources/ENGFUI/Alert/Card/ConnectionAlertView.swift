import SwiftUI
import AppKit
import ENGFCore

struct ConnectionAlertView: View {
    static let decisionWidth: CGFloat = 420
    static let insightWidth: CGFloat = 340
    static let compactWidth: CGFloat = decisionWidth + 2 * AlertCardMetrics.margin
    static let cardWidth: CGFloat = compactWidth + AlertCardMetrics.columnGap + insightWidth
    static let backgroundOpacity = 0.86

    @Environment(AppModel.self) private var model
    var titlebar = AlertTitlebar.standard
    var onCardSize: (CGSize) -> Void = { _ in }

    var body: some View {
        if let alert = model.currentAlert {
            AlertCard(alert: alert, titlebar: titlebar, settings: model.settings, hostGroups: model.hostGroups,
                      showsInsight: model.alertShowsInsight)
                .id(alert.id)
                .ignoresSafeArea()
                .fixedSize(horizontal: false, vertical: true)
                .onGeometryChange(for: CGSize.self, of: \.size, action: onCardSize)
                .frame(maxHeight: .infinity, alignment: .top)
                .background { windowFill }
        }
    }

    private var windowFill: some View {
        Color(nsColor: .windowBackgroundColor)
            .opacity(Self.backgroundOpacity)
            .floatingGlass(cornerRadius: 0)
            .ignoresSafeArea()
    }
}

enum AlertCardMetrics {
    static let margin: CGFloat = 20
    static let columnGap: CGFloat = Theme.Spacing.l
    static let sectionGap: CGFloat = 14
    static let buttonClearance: CGFloat = 12
}

struct AlertTitlebar: Equatable {
    var height: CGFloat
    var buttonsMaxX: CGFloat

    static let standard = AlertTitlebar(height: 32, buttonsMaxX: 69)

    var headerInset: CGFloat { Swift.max(0, buttonsMaxX + AlertCardMetrics.buttonClearance - AlertCardMetrics.margin) }
}

#Preview("Alert (no pending alert renders nothing)") { ConnectionAlertView().environment(AppModel.preview).padding(40) }
