import SwiftUI

enum TimeSpan {
    static func interval(from: Date, to: Date) -> DateInterval {
        func minute(_ date: Date) -> Date { Date(timeIntervalSinceReferenceDate: (date.timeIntervalSinceReferenceDate / 60).rounded(.down) * 60) }
        let a = minute(from), b = minute(to)
        return DateInterval(start: min(a, b), end: max(a, b).addingTimeInterval(59))
    }

    static func from(_ start: Date) -> DateInterval { DateInterval(start: start, end: .distantFuture) }

    static func touches(_ span: DateInterval, first: Date, last: Date) -> Bool { last >= span.start && first <= span.end }

    static func text(_ span: DateInterval) -> String {
        let format = Date.FormatStyle.dateTime.day().month().hour().minute()
        if span.end == .distantFuture { return tr("since \(span.start.formatted(format))") }
        return tr("\(span.start.formatted(format)) to \(span.end.formatted(format))")
    }
}

struct TimeSpanButton: View {
    @Binding var span: DateInterval
    @State private var isOpen = false
    @State private var from = Date()
    @State private var to = Date()

    var body: some View {
        Button(TimeSpan.text(span), systemImage: "calendar") { isOpen = true }
            .labelStyle(.titleAndIcon)
            .popover(isPresented: $isOpen, arrowEdge: .bottom) {
                Form {
                    DatePicker(tr("From"), selection: $from, displayedComponents: [.date, .hourAndMinute])
                    DatePicker(tr("To"), selection: $to, displayedComponents: [.date, .hourAndMinute])
                    HStack {
                        Spacer()
                        Button(tr("Apply")) {
                            span = TimeSpan.interval(from: from, to: to)
                            isOpen = false
                        }
                        .keyboardShortcut(.defaultAction)
                    }
                }
                .padding(Theme.Spacing.m)
                .frame(width: 300)
                .onAppear { (from, to) = (span.start, min(span.end, Date())) }
            }
    }
}
