import SwiftUI

struct LegalNoticeSheet: View {
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.m) {
            Text(LegalNotice.title).font(.title2.weight(.semibold))
            LegalNoticeText()
            HStack {
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(Theme.Spacing.l)
        .frame(width: 520)
    }
}

struct LegalNoticeText: View {
    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.m) {
            ForEach(LegalNotice.paragraphs, id: \.self) { paragraph in
                Text(paragraph).fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}
