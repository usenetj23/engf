import SwiftUI
import ENGFCore

struct ProfileDNSSection: View {
    @Environment(AppModel.self) private var model
    let profile: Profile
    @State private var draft: String?
    @State private var results: [Result] = []
    @State private var isTesting = false
    @FocusState private var isEditing: Bool

    struct Result: Identifiable {
        let id = UUID()
        let line: String
        let outcome: DNSProbe.Outcome
    }

    private var saved: String { (profile.dnsDomainResolvers ?? []).joined(separator: "\n") }
    private var lines: [String] { Self.lines(draft ?? saved) }

    var body: some View {
        Section {
            LabeledContent(tr("Resolver per domain (domain and resolver per line)")) {
                TextEditor(text: Binding(get: { draft ?? saved }, set: { draft = $0 }))
                    .font(.egMonoSmall)
                    .frame(height: 72)
                    .focused($isEditing)
            }
            .onChange(of: isEditing) { if !isEditing { commit() } }
            .onDisappear(perform: commit)
            HStack {
                Button(tr("Test")) { Task { await test() } }
                    .disabled(lines.isEmpty || isTesting)
                if isTesting { ProgressView().controlSize(.small) }
            }
            ForEach(results) { result in
                LabeledContent(result.line.split(whereSeparator: \.isWhitespace).first.map(String.init) ?? result.line) {
                    Text(Self.text(for: result.outcome)).foregroundStyle(Self.isGood(result.outcome) ? Color.secondary : Theme.problem)
                }
            }
        } header: {
            Text(tr("DNS"))
        }
    }

    private func commit() {
        guard let text = draft else { return }
        draft = nil
        var changed = profile
        let new = Self.lines(text)
        changed.dnsDomainResolvers = new.isEmpty ? nil : new
        if changed.dnsDomainResolvers != profile.dnsDomainResolvers { model.updateProfile(changed) }
    }

    private func test() async {
        let tested = lines
        commit()
        isTesting = true
        results = []
        let probe = DNSProbe()
        for line in tested.prefix(DNSProxySettings.maximumDomainResolvers) {
            results.append(Result(line: line, outcome: await probe.test(line: line)))
        }
        isTesting = false
    }

    static func lines(_ text: String) -> [String] {
        text.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }

    static func text(for outcome: DNSProbe.Outcome) -> String {
        switch outcome {
        case .replied(let code, let ms): code == 0 ? tr("Answered in \(ms) ms") : code == 3 ? tr("Replied, the name does not exist (\(ms) ms)") : tr("Replied with code \(code) (\(ms) ms)")
        case .noReply(let why): tr("No answer: \(why)")
        case .notALine: tr("Not a valid line")
        }
    }

    static func isGood(_ outcome: DNSProbe.Outcome) -> Bool {
        if case .replied = outcome { true } else { false }
    }
}
