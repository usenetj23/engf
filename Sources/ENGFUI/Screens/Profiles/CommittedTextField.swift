import SwiftUI

struct CommittedTextField: View {
    private let title: String
    private let value: String
    private let prompt: String?
    private let allowsEmpty: Bool
    @Binding private var requestFocus: Bool
    private let onCommit: (String) -> Void

    @State private var draft: String
    @FocusState private var isEditing: Bool

    init(_ title: String, value: String, prompt: String? = nil, allowsEmpty: Bool = false,
         requestFocus: Binding<Bool> = .constant(false), onCommit: @escaping (String) -> Void) {
        self.title = title
        self.value = value
        self.prompt = prompt
        self.allowsEmpty = allowsEmpty
        _requestFocus = requestFocus
        self.onCommit = onCommit
        _draft = State(initialValue: value)
    }

    static func commitment(of draft: String, stored: String, allowsEmpty: Bool) -> String? {
        let text = draft.trimmingCharacters(in: .whitespacesAndNewlines)
        if text == stored || (text.isEmpty && !allowsEmpty) { return nil }
        return text
    }

    var body: some View {
        TextField(title, text: $draft, prompt: prompt.map(Text.init))
            .focused($isEditing)
            .onSubmit(finish)
            .onChange(of: isEditing) { _, editing in
                if !editing { finish() }
            }
            .onChange(of: value) { _, stored in
                if !isEditing { draft = stored }
            }
            .onChange(of: requestFocus) { _, wanted in
                if wanted { takeFocus() }
            }
            .onAppear { if requestFocus { takeFocus() } }
            .onDisappear(perform: finish)
    }

    private func takeFocus() {
        isEditing = true
        requestFocus = false
    }

    private func finish() {
        guard let text = Self.commitment(of: draft, stored: value, allowsEmpty: allowsEmpty) else {
            draft = value
            return
        }
        onCommit(text)
        draft = text
    }
}
