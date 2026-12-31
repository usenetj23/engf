import SwiftUI
import UniformTypeIdentifiers
import ENGFCore

enum KeyedBackupTask: Identifiable {
    case backUp(URL)
    case open(Data)

    var id: String {
        switch self {
        case .backUp(let url): "backup:" + url.path
        case .open(let data): "open:\(data.count)"
        }
    }

    static let contentType = UTType(filenameExtension: KeyedBackupFile.fileExtension, conformingTo: .data) ?? .data
}

struct KeyedBackupSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let task: KeyedBackupTask
    let opened: (KeyedBackup) -> Void

    @State private var password = ""
    @State private var repeated = ""
    @State private var busy = false
    @State private var failure: String?

    private var isBackUp: Bool { if case .backUp = task { true } else { false } }

    private var canGo: Bool {
        guard !busy, password.count >= KeyedBackupFile.minimumPasswordLength else { return false }
        return !isBackUp || password == repeated
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.m) {
            Text(isBackUp ? tr("Back Up with Keys") : tr("Open Backup with Keys")).font(.headline)
            Form {
                SecureField(tr("Password"), text: $password)
                    .help(tr("At least \(KeyedBackupFile.minimumPasswordLength) characters. Without it the file cannot be opened, also not by eNGF."))
                if isBackUp {
                    SecureField(tr("Repeat password"), text: $repeated)
                }
            }
            .formStyle(.grouped)
            if let failure {
                Label(failure, systemImage: "exclamationmark.triangle.fill").foregroundStyle(Theme.denied).font(.callout)
            }
            HStack {
                if busy { ProgressView().controlSize(.small) }
                Spacer()
                Button(tr("Cancel"), role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button(isBackUp ? tr("Back Up") : tr("Open")) { go() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canGo)
            }
        }
        .padding(Theme.Spacing.l)
        .frame(width: Theme.Sheet.compact)
    }

    private func go() {
        busy = true
        failure = nil
        let password = password
        Task {
            defer { busy = false }
            do {
                switch task {
                case .backUp(let url):
                    let data = try await model.keyedBackupData(password: password)
                    try data.write(to: url, options: .atomic)
                    try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
                    dismiss()
                case .open(let data):
                    let keyed = try await Task.detached(priority: .userInitiated) { try KeyedBackupFile.open(data, password: password) }.value
                    dismiss()
                    opened(keyed)
                }
            } catch {
                failure = error.localizedDescription
            }
        }
    }
}
