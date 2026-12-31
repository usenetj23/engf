import SwiftUI
import ENGFCore

struct ImpactPreviewSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let title: String
    let load: () async -> ImpactPreview
    @State private var preview: ImpactPreview?
    @State private var shown = Shown.denied

    private enum Shown: Hashable { case denied, allowed, asked, ending }

    var body: some View {
        VStack(spacing: 0) {
            header
            Divider()
            Group {
                if let preview {
                    content(preview)
                } else {
                    ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            }
            Divider()
            HStack {
                Spacer()
                Button(tr("Close")) { dismiss() }.keyboardShortcut(.defaultAction)
            }
            .padding(Theme.Spacing.m)
        }
        .listSheetFrame(width: Theme.Sheet.wide, idealHeight: 560)
        .task {
            let result = await load()
            preview = result
            shown = Self.firstShown(result)
        }
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(title).font(.headline)
            if let preview {
                Text(tr("\(preview.checked) connections of the last \(ImpactPreview.days) days checked"))
                    .font(.caption).foregroundStyle(.secondary).tabularNumbers()
            }
            if let note = model.impactPreviewNote {
                Label(note, systemImage: "info.circle").font(.caption).foregroundStyle(.secondary)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(Theme.Spacing.l)
    }

    @ViewBuilder private func content(_ preview: ImpactPreview) -> some View {
        VStack(spacing: 0) {
            Picker(tr("Changes##rules"), selection: $shown) {
                Text(tr("Newly Denied (\(Formatting.count(preview.total(.denied))))")).tag(Shown.denied)
                Text(tr("Newly Allowed (\(Formatting.count(preview.total(.allowed))))")).tag(Shown.allowed)
                Text(tr("Newly Asked (\(Formatting.count(preview.total(.asked))))")).tag(Shown.asked)
                Text(tr("Would End (\(Formatting.count(preview.ending.count)))")).tag(Shown.ending)
            }
            .pickerStyle(.segmented).labelsHidden().padding(Theme.Spacing.m)
            switch shown {
            case .denied: apps(preview.denied)
            case .allowed: apps(preview.allowed)
            case .asked: apps(preview.asked)
            case .ending: ending(preview.ending)
            }
        }
    }

    private func apps(_ apps: [ImpactPreview.AppImpact]) -> some View {
        List(apps) { app in
            DisclosureGroup {
                ForEach(app.examples, id: \.self) { example in
                    HStack {
                        Text(verbatim: "\(example.target):\(example.port)").font(.egMonoSmall).lineLimit(1).truncationMode(.middle)
                        Spacer()
                        Text(tr("\(example.transport.title), \(example.direction.title), was \(example.before.title)"))
                            .foregroundStyle(.secondary)
                    }
                }
                if app.count > app.examples.count {
                    Text(tr("\(app.count - app.examples.count) more")).foregroundStyle(.secondary)
                }
            } label: {
                HStack {
                    Text(app.appName)
                    Spacer()
                    Text(tr("\(app.count) connections"))
                        .tabularNumbers().foregroundStyle(.secondary)
                }
            }
        }
        .overlay { if apps.isEmpty { ContentUnavailableView(tr("No Change"), systemImage: "checkmark.circle") } }
    }

    private func ending(_ ending: [ImpactPreview.Ending]) -> some View {
        List(ending) { flow in
            HStack {
                Text(flow.appName)
                Spacer()
                Text(verbatim: "\(flow.target):\(flow.port)").font(.egMonoSmall).lineLimit(1).truncationMode(.middle).foregroundStyle(.secondary)
            }
        }
        .overlay { if ending.isEmpty { ContentUnavailableView(tr("No Open Connection Ends"), systemImage: "checkmark.circle") } }
    }

    private static func firstShown(_ preview: ImpactPreview) -> Shown {
        if !preview.denied.isEmpty { return .denied }
        if !preview.ending.isEmpty { return .ending }
        if !preview.asked.isEmpty { return .asked }
        if !preview.allowed.isEmpty { return .allowed }
        return .denied
    }
}
