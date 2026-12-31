import SwiftUI
import AppKit
import ENGFCore

struct AlertWarnings: View {
    let warnings: [ProgramWarning]

    var body: some View {
        if !warnings.isEmpty {
            VStack(alignment: .leading, spacing: Theme.Spacing.row) {
                ForEach(warnings, id: \.self) { warning in
                    HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.s) {
                        Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(Theme.attention).accessibilityHidden(true)
                        Text(warning.text).font(.callout).fixedSize(horizontal: false, vertical: true)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .accessibilityElement(children: .combine)
                }
            }
            .padding(.horizontal, Theme.Spacing.m).padding(.vertical, Theme.Spacing.s)
            .background(Theme.attention.opacity(0.12), in: RoundedRectangle(cornerRadius: Theme.Radius.inset, style: .continuous))
        }
    }
}

struct AlertPolicyNote: View {
    let note: PolicyNote?

    var body: some View {
        if let note {
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                Label(note.developer.map { tr("\($0) says") } ?? tr("The developer says"), systemImage: "info.circle")
                    .font(.callout.weight(.medium))
                Text(note.purpose).font(.callout).fixedSize(horizontal: false, vertical: true)
                if note.isEssential || note.denyConsequences != nil {
                    Text(note.denyConsequences ?? tr("The developer marks this connection as essential."))
                        .font(.callout).foregroundStyle(note.isEssential ? Theme.attention : Color.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, Theme.Spacing.m).padding(.vertical, Theme.Spacing.s)
            .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: Theme.Radius.inset, style: .continuous))
            .accessibilityElement(children: .combine)
        }
    }
}

struct AlertProgramMenu: View {
    @Environment(AppModel.self) private var model
    let app: AppIdentity
    let pid: Int32?
    let onQuit: (_ force: Bool) -> Void
    var onDenyAndQuit: (() -> Void)?

    var body: some View {
        Menu {
            Button(tr("Show Rules"), systemImage: "list.bullet") { model.showRules(of: app) }
            Button(tr("Show in Network Monitor"), systemImage: "network") { model.showMonitor(of: app) }
            if !app.path.isEmpty {
                Button(tr("Show in Finder"), systemImage: "folder") { FinderReveal.reveal(path: app.path) }
            }
            if let bundle = AppModel.bundleURL(of: app) {
                Button(tr("Open"), systemImage: "arrow.up.forward.app") { NSWorkspace.shared.open(bundle) }
            }
            if pid != nil {
                Divider()
                Button(tr("Quit…"), systemImage: "xmark.circle") { onQuit(false) }
                Button(tr("Force Quit…"), systemImage: "xmark.octagon") { onQuit(true) }
                if let onDenyAndQuit {
                    Button(tr("Deny and Quit…"), systemImage: "nosign") { onDenyAndQuit() }
                }
            }
        } label: {
            Image(systemName: "ellipsis")
        }
        .menuStyle(.button).glassButton().buttonBorderShape(.circle).controlSize(.small)
        .menuIndicator(.hidden)
        .fixedSize()
        .help(tr("Actions for \(app.name)"))
        .accessibilityLabel(tr("Actions for \(app.name)"))
    }
}
