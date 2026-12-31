import SwiftUI
import AppKit
import UniformTypeIdentifiers
import ENGFCore

public struct CapturesView: View {
    @Environment(AppModel.self) private var model
    @State private var newCapture: CaptureSpec?
    @State private var pendingDelete: Set<UUID> = []
    @State private var addingFile = false
    @State private var startError: String?

    public init() {}

    private var center: CaptureCenter { model.captures }
    private var chosen: [CaptureRecord] { center.records.filter { center.selection.contains($0.id) } }
    private var single: CaptureRecord? { chosen.count == 1 ? chosen[0] : nil }

    public var body: some View { content.hiddenWhileLocked() }

    @ViewBuilder private var content: some View {
        @Bindable var center = model.captures
        NavigationSplitView {
            library(selection: $center.selection)
                .navigationSplitViewColumnWidth(min: 190, ideal: 240, max: 360)
        } detail: {
            CaptureDetailView(record: single)
                .frame(minWidth: 640, maxWidth: .infinity, minHeight: 420, maxHeight: .infinity)
        }
        .navigationTitle(tr("Packet Captures"))
        .navigationSubtitle(subtitle)
        .toolbar { toolbar }
        .sheet(item: $newCapture) { spec in
            NewCaptureSheet(spec: spec) { start($0) }
        }
        .fileImporter(isPresented: $addingFile, allowedContentTypes: [.data], allowsMultipleSelection: true) { result in
            guard let urls = try? result.get() else { return }
            let ids = urls.map { center.addFile($0, source: .imported) }
            center.selection = Set(ids)
        }
        .confirmationDialog(pendingDelete.count == 1 ? tr("Move this capture to the Trash?") : tr("Move \(pendingDelete.count) captures to the Trash?"),
                            isPresented: Binding(get: { !pendingDelete.isEmpty }, set: { if !$0 { pendingDelete = [] } }),
                            titleVisibility: .visible) {
            Button(tr("Move to Trash"), role: .destructive) {
                center.remove(pendingDelete)
                pendingDelete = []
            }
            Button(tr("Cancel"), role: .cancel) {}
        }
        .alert(tr("Could not start the capture"), isPresented: Binding(get: { startError != nil }, set: { if !$0 { startError = nil } })) {
            Button(tr("OK")) {}
        } message: { Text(startError ?? "") }
        .onChange(of: center.draft, initial: true) { _, draft in
            guard let draft else { return }
            newCapture = draft
            center.draft = nil
        }
        .onAppear {
            if center.selection.isEmpty, let first = center.records.first { center.selection = [first.id] }
        }
    }

    private var subtitle: String {
        let count = center.records.count
        let bytes = center.records.reduce(UInt64(0)) { $0 + (Self.size($1) ?? 0) }
        return tr("\(count) files, \(Formatting.bytes(bytes))")
    }

    static func size(_ record: CaptureRecord) -> UInt64? {
        let attributes = try? FileManager.default.attributesOfItem(atPath: record.path)
        return (attributes?[.size] as? NSNumber)?.uint64Value
    }

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        ToolbarItemGroup {
            Button(tr("New Capture…"), systemImage: "plus") { newCapture = CaptureSpec() }
                .disabled(center.activeID != nil)
                .keyboardShortcut("n", modifiers: .command)
                .help(tr("New capture: choose the interface, limits and filter (⌘N)"))
            Button(tr("Stop"), systemImage: "stop.fill") { center.stop() }
                .disabled(center.activeID == nil)
                .help(tr("Stop the running capture"))
            Button(tr("Repeat…"), systemImage: "arrow.clockwise") { newCapture = single?.spec }
                .disabled(single?.spec == nil || center.activeID != nil)
                .help(tr("New capture with the settings of the selected one"))
        }
        ToolbarItemGroup {
            Button(tr("Open in Analyzer"), systemImage: "arrow.up.forward.app") {
                model.openCaptures(chosen.map(\.url))
            }
            .disabled(chosen.isEmpty)
            .help(tr("Open the file in your program for captures, or in the Mac's default app"))
            Button(tr("Reveal in Finder"), systemImage: "folder") { reveal(chosen) }
                .help(tr("Show the file in Finder"))
            Button(tr("Copy Filter"), systemImage: "doc.on.doc") { copy(single?.filter ?? "") }
                .disabled(single?.filter.isEmpty != false)
                .help(tr("Copy the tcpdump filter of the selected capture"))
            Button(tr("Add File…"), systemImage: "doc.badge.plus") { addingFile = true }
                .help(tr("Add a pcap or pcapng file from disk"))
            Button(tr("Delete…"), systemImage: "trash") { pendingDelete = center.selection }
                .disabled(chosen.allSatisfy { $0.id == center.activeID })
                .help(tr("Move the selected captures to the Trash"))
        }
    }

    private func library(selection: Binding<Set<UUID>>) -> some View {
        List(center.records, selection: selection) { record in
            VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                Label(record.name, systemImage: symbol(record)).lineLimit(1).truncationMode(.middle)
                Text(detail(record))
                    .font(.caption)
                    .foregroundStyle(record.state == .failed ? Theme.problem : Color.secondary)
                    .lineLimit(1)
                if record.id == center.activeID {
                    TimelineView(.periodic(from: record.startedAt, by: 1)) { context in
                        let elapsed = Int(context.date.timeIntervalSince(record.startedAt))
                        ProgressView(value: Double(min(elapsed, record.spec?.seconds ?? 1)), total: Double(record.spec?.seconds ?? 1))
                    }
                }
            }
            .help("\(record.path)\n\(record.filter.isEmpty ? tr("No filter") : record.filter)")
        }
        .contextMenu(forSelectionType: UUID.self) { ids in
            let records = center.records.filter { ids.contains($0.id) }
            if !records.isEmpty {
                Button(tr("Open in Analyzer")) { model.openCaptures(records.map(\.url)) }
                Button(tr("Reveal in Finder")) { reveal(records) }
                if records.count == 1, !records[0].filter.isEmpty { Button(tr("Copy Filter")) { copy(records[0].filter) } }
                Divider()
                Button(tr("Delete…"), role: .destructive) { pendingDelete = ids }
            }
        } primaryAction: { ids in
            model.openCaptures(center.records.filter { ids.contains($0.id) }.map(\.url))
        }
        .overlay {
            if center.records.isEmpty { ContentUnavailableView(tr("No Captures"), systemImage: "waveform.badge.magnifyingglass") }
        }
        .onDeleteCommand { pendingDelete = center.selection }
    }

    private func detail(_ record: CaptureRecord) -> String {
        let when = record.startedAt.formatted(.dateTime.month().day().hour().minute())
        if record.state == .failed { return tr("\(when), failed") }
        return Self.size(record).map { "\(when), \(Formatting.bytes($0))" } ?? tr("\(when), file missing")
    }

    private func symbol(_ record: CaptureRecord) -> String {
        if record.state == .running { return "record.circle" }
        if record.state == .failed { return "exclamationmark.triangle" }
        return switch record.source {
        case .live: "waveform"
        case .metadata: "doc.text"
        case .imported: "doc"
        }
    }

    static func interfaceTitle(_ name: String) -> String { name == CaptureSpec.anyInterface ? tr("All") : name }

    private func start(_ spec: CaptureSpec) {
        do {
            try center.start(spec)
        } catch let error as CaptureSpec.Invalid {
            startError = shown(error.message)
        } catch let error as CaptureCenter.Failure {
            startError = shown(error.message)
        } catch {
            startError = error.localizedDescription
        }
    }

    private func reveal(_ records: [CaptureRecord]) {
        let urls = records.map(\.url)
        NSWorkspace.shared.activateFileViewerSelecting(urls.isEmpty ? [center.directory] : urls)
    }

    private func copy(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }
}

extension CaptureSpec: Identifiable {
    public var id: Int { hashValue }
}
