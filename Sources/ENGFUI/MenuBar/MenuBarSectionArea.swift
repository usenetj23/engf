import SwiftUI
import ENGFCore

struct MenuBarSectionArea: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let sections = model.settings.menuBarSections.enabled
        ScrollView(.vertical) {
            VStack(alignment: .leading, spacing: MenuBarMetrics.spacing) {
                if sections.isEmpty {
                    Text(tr("No sections chosen"))
                        .font(.caption).foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, minHeight: MenuBarMetrics.line)
                } else {
                    ForEach(sections) { section in
                        view(for: section)
                            .opacity(section.hidesWhenLocked && model.isContentHidden ? 0 : 1)
                            .disabled(section.hidesWhenLocked && model.isContentHidden)
                            .accessibilityHidden(section.hidesWhenLocked && model.isContentHidden)
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .topLeading)
        }
        .scrollBounceBehavior(.basedOnSize)
        .scrollIndicators(.never)
        .frame(height: MenuBarMetrics.sectionsArea, alignment: .top)
    }

    @ViewBuilder private func view(for section: MenuBarSection) -> some View {
        switch section {
        case .activity: MenuBarActivityCard()
        case .recentDenials: MenuBarRecentlyDenied()
        case .figures: MenuBarWidgetGrid()
        case .profile: MenuBarSwitches()
        case .topApps: MenuBarTopApps()
        case .findings: MenuBarFindings()
        case .link: MenuBarLink()
        case .blockedToday: MenuBarBlockedToday()
        }
    }
}

extension MenuBarSection {
    var hidesWhenLocked: Bool {
        switch self {
        case .activity, .recentDenials, .topApps, .findings, .blockedToday: true
        case .figures, .profile, .link: false
        }
    }
}
