import SwiftUI
import ENGFCore

struct MenuBarWidgetEditor: View {
    @Environment(AppModel.self) private var model

    private var layout: MenuBarWidgetLayout { model.settings.menuBarWidgets }

    var body: some View {
        ScrollView(.vertical) {
            VStack(alignment: .leading, spacing: MenuBarMetrics.spacing) {
                inUse
                Divider()
                available
            }
            .padding(Self.badgeOverhang)
        }
        .scrollBounceBehavior(.basedOnSize)
        .frame(height: MenuBarMetrics.sectionsArea, alignment: .top)
    }

    private static let badgeOverhang: CGFloat = 5

    private var inUse: some View {
        Group {
            if layout.items.isEmpty {
                Text(tr("No widgets")).font(.caption).foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, minHeight: MenuBarMetrics.tile)
            } else {
                MenuBarWidgetColumns(layout: layout) { widget in used(widget) }
            }
        }
        .frame(minHeight: MenuBarMetrics.tiles, alignment: .top)
        .contentShape(Rectangle())
        .dropDestination(for: String.self) { names, _ in place(names, at: nil) }
    }

    private var available: some View {
        MenuBarWidgetColumns(layout: MenuBarWidgetLayout(layout.unused.map { MenuBarWidget($0) })) { widget in
            face(widget)
                .opacity(0.6)
                .draggable(widget.figure.rawValue)
                .overlay(alignment: .topLeading) {
                    badge("plus.circle.fill", .secondary, tr("Add \(widget.figure.title)")) { place([widget.figure.rawValue], at: nil) }
                }
        }
        .frame(maxWidth: .infinity, minHeight: MenuBarMetrics.tiles, alignment: .top)
        .contentShape(Rectangle())
        .dropDestination(for: String.self) { names, _ in
            guard let figure = names.first.flatMap(MenuBarFigure.init(rawValue:)) else { return false }
            return change(layout.removing(figure))
        }
    }

    private func used(_ widget: MenuBarWidget) -> some View {
        face(widget)
            .draggable(widget.figure.rawValue)
            .dropDestination(for: String.self) { names, _ in place(names, at: widget.figure) }
            .contextMenu {
                if widget.figure.isResizable {
                    Button(widget.size == .large ? tr("Make Small") : tr("Make Large")) { change(layout.resizing(widget.figure)) }
                }
                Button(tr("Move First")) { place([widget.figure.rawValue], at: layout.items.first?.figure) }
                    .disabled(layout.items.first == widget)
                Button(tr("Move Last")) { place([widget.figure.rawValue], at: nil) }
                    .disabled(layout.items.last == widget)
                Divider()
                Button(tr("Remove")) { change(layout.removing(widget.figure)) }
            }
            .overlay(alignment: .topLeading) {
                badge("minus.circle.fill", Theme.denied, tr("Remove \(widget.figure.title)")) { change(layout.removing(widget.figure)) }
            }
            .overlay(alignment: .bottomTrailing) {
                if widget.figure.isResizable { resizeHandle(widget) }
            }
    }

    private func face(_ widget: MenuBarWidget) -> some View {
        MenuBarWidgetFace(widget: widget, content: model.figureContent(widget.figure))
            .allowsHitTesting(false)
            .contentShape(Rectangle())
            .help(widget.figure.title)
    }

    private func resizeHandle(_ widget: MenuBarWidget) -> some View {
        let title = widget.size == .large ? tr("Make \(widget.figure.title) small") : tr("Make \(widget.figure.title) large")
        return Button { change(layout.resizing(widget.figure)) } label: {
            Image(systemName: widget.size == .large ? "arrow.down.right.and.arrow.up.left" : "arrow.up.left.and.arrow.down.right")
                .font(.system(size: 8, weight: .bold)).foregroundStyle(.secondary)
                .frame(width: 16, height: 16)
                .background(.regularMaterial, in: Circle())
        }
        .buttonStyle(.plain)
        .highPriorityGesture(DragGesture(minimumDistance: 8).onEnded { drag in
            let wanted: MenuBarWidget.Size = drag.translation.height > 0 ? .large : .small
            if wanted != widget.size { change(layout.resizing(widget.figure)) }
        })
        .offset(x: Self.badgeOverhang, y: Self.badgeOverhang)
        .help(title)
        .accessibilityLabel(title)
    }

    private func badge(_ symbol: String, _ color: Color, _ title: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Image(systemName: symbol).font(.system(size: 15)).symbolRenderingMode(.palette).foregroundStyle(.white, color)
        }
        .buttonStyle(.plain)
        .offset(x: -Self.badgeOverhang, y: -Self.badgeOverhang)
        .help(title)
        .accessibilityLabel(title)
    }

    @discardableResult private func place(_ names: [String], at target: MenuBarFigure?) -> Bool {
        guard let figure = names.first.flatMap(MenuBarFigure.init(rawValue:)) else { return false }
        return change(layout.placing(figure, at: target))
    }

    @discardableResult private func change(_ updated: MenuBarWidgetLayout) -> Bool {
        let grew = updated.items.count > layout.items.count
        return withAnimation(.snappy) {
            model.updateSettingsFromWindow {
                $0.menuBarWidgets = updated
                if grew { $0.menuBarSections.setEnabled(.figures, true) }
            }
        }
    }
}
