import SwiftUI

struct ChartLegend: View {
    struct Item: Identifiable {
        var id: String
        var title: String
        var color: Color
    }

    let items: [Item]

    var body: some View {
        HStack(spacing: Theme.Spacing.m) {
            ForEach(items) { item in
                HStack(spacing: Theme.Spacing.xs) {
                    Circle().fill(item.color).frame(width: 8, height: 8)
                    Text(item.title).lineLimit(1).truncationMode(.middle)
                }
            }
            Spacer(minLength: 0)
        }
        .font(.caption).foregroundStyle(.secondary)
        .accessibilityHidden(true)
    }
}
