import SwiftUI
import ENGFCore

struct AskTrafficSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var question = ""
    @State private var answer: TrafficAnswer?
    @State private var problem: String?
    @State private var asking: Task<Void, Never>?

    private var isBlank: Bool { question.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.m) {
            Text("Ask About Traffic").font(.headline)
            HStack {
                TextField("Question", text: $question, prompt: Text("Which app sent the most data this week?"))
                    .labelsHidden()
                    .onSubmit(ask)
                if asking == nil {
                    Button("Ask", action: ask).disabled(isBlank || !model.aiConfigured)
                } else {
                    ProgressView().controlSize(.small)
                    Button("Stop") { asking?.cancel(); asking = nil }
                }
            }
            if let problem {
                Label(problem, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(Theme.denied)
                    .textSelection(.enabled)
            }
            if let answer { AnswerView(answer: answer) }
            Spacer(minLength: 0)
            HStack {
                if let answer, !answer.rows.isEmpty {
                    Button("Show in Network Monitor") { dismiss(); model.showInMonitor(answer) }
                }
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.cancelAction)
            }
        }
        .padding(Theme.Spacing.sheet)
        .listSheetFrame(width: Theme.Sheet.medium, idealHeight: 420)
        .onDisappear { asking?.cancel() }
    }

    private func ask() {
        guard asking == nil, !isBlank, model.aiConfigured else { return }
        (answer, problem) = (nil, nil)
        asking = Task {
            do {
                let found = try await model.answer(trafficQuestion: question)
                guard !Task.isCancelled else { return }
                answer = found
            } catch {
                guard !Task.isCancelled else { return }
                problem = error.localizedDescription
            }
            asking = nil
        }
    }
}

private struct AnswerView: View {
    let answer: TrafficAnswer

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.s) {
            Text(answer.title).font(.subheadline.weight(.semibold))
            if answer.rows.isEmpty { Text("Nothing recorded").foregroundStyle(.secondary) } else { grid }
            if answer.count > answer.rows.count { Text("\(answer.rows.count) of \(answer.count) shown").foregroundStyle(.secondary) }
            if let days = answer.keptDays { Text("History is kept for \(days) days").foregroundStyle(.secondary) }
        }
        .textSelection(.enabled)
    }

    private var grid: some View {
        Grid(alignment: .trailing, horizontalSpacing: Theme.Spacing.l, verticalSpacing: Theme.Spacing.xs) {
            GridRow {
                Text("Name").gridColumnAlignment(.leading)
                Text("Received")
                Text("Sent")
                Text("Connections")
                Text("Blocked")
            }
            .foregroundStyle(.secondary)
            Divider()
            ForEach(answer.rows) { row in
                GridRow {
                    Text(row.name).lineLimit(1).truncationMode(.middle).frame(maxWidth: .infinity, alignment: .leading)
                    Text(Formatting.bytes(row.received))
                    Text(Formatting.bytes(row.sent))
                    Text(Formatting.count(row.connections))
                    Text(Formatting.count(row.blocked))
                }
                .monospacedDigit()
            }
        }
    }
}
