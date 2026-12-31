import SwiftUI
import ENGFCore

struct MenuBarSectionsList: View {
    @Environment(AppModel.self) private var model

    private var layout: MenuBarSectionLayout { model.settings.menuBarSections }

    var body: some View {
        LabeledContent(tr("Panel sections")) {
            List {
                ForEach(layout.items) { item in
                    Toggle(isOn: Binding(get: { item.isEnabled }, set: { on in change { $0.setEnabled(item.section, on) } })) {
                        Label(item.section.title, systemImage: item.section.symbolName)
                    }
                }
                .onMove { source, destination in change { $0.move(from: source, to: destination) } }
            }
            .listStyle(.bordered)
            .frame(height: CGFloat(layout.items.count) * 28 + 8)
            .infoHelp(tr("Choose the sections of the menu bar panel and drag them into order."), more: tr("The menu bar panel and the detached panel show the sections that are on, in this order, between the mode switch and the buttons at the bottom. The panel keeps its size: when the sections do not fit, scroll inside the panel. The standard layout is Traffic and Apps, Recently Denied, Widgets and Profile and Hosts File."))
        }
    }

    private func change(_ edit: (inout MenuBarSectionLayout) -> Void) {
        var updated = layout
        edit(&updated)
        model.updateSettingsFromWindow { $0.menuBarSections = updated }
    }
}
