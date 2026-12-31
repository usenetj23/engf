import SwiftUI

extension View {
    func mapCardSurface() -> some View {
        let shape = RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous)
        return background(Theme.cardBackground, in: shape).clipShape(shape).overlay(shape.strokeBorder(Theme.hairline, lineWidth: 0.5))
    }
}

struct MapSplit<MapCard: View, Connections: View>: View {
    let showConnections: Bool
    @ViewBuilder let map: MapCard
    @ViewBuilder let connections: Connections
    @AppStorage("map.connectionsHeight") private var savedHeight: Double = 240
    @State private var heightAtDragStart: Double?

    private static var mapAtLeast: Double { 240 }
    private static var cardAtLeast: Double { 150 }

    var body: some View {
        GeometryReader { proxy in
            let room = Double(proxy.size.height) - Self.mapAtLeast - Double(Theme.Spacing.m)
            VStack(spacing: 0) {
                map.frame(maxHeight: .infinity)
                gap(room: room)
                connections.frame(height: showConnections ? CGFloat(Self.fitted(savedHeight, room: room)) : nil)
            }
        }
        .padding(Theme.Spacing.screen)
    }

    private static func fitted(_ height: Double, room: Double) -> Double { max(cardAtLeast, min(height, room)) }

    @ViewBuilder private func gap(room: Double) -> some View {
        if showConnections {
            Capsule()
                .fill(Color.secondary.opacity(heightAtDragStart == nil ? 0.35 : 0.7))
                .frame(width: 36, height: 4)
                .frame(maxWidth: .infinity, minHeight: Theme.Spacing.m, maxHeight: Theme.Spacing.m)
                .contentShape(Rectangle()).pointerStyle(.rowResize)
                .help(tr("Drag to resize the connections panel")).accessibilityHidden(true)
                .gesture(resize(room: room))
        } else {
            Color.clear.frame(height: Theme.Spacing.m)
        }
    }

    private func resize(room: Double) -> some Gesture {
        DragGesture(minimumDistance: 1, coordinateSpace: .global)
            .onChanged { drag in
                let start = heightAtDragStart ?? Self.fitted(savedHeight, room: room)
                heightAtDragStart = start
                savedHeight = Self.fitted(start - drag.translation.height, room: room)
            }
            .onEnded { _ in heightAtDragStart = nil }
    }
}
