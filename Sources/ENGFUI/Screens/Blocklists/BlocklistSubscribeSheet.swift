import SwiftUI
import ENGFCore

struct BlocklistSubscribeSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    var onSubscribed: (UUID) -> Void

    @State private var address = ""
    @State private var name = ""
    @State private var authUsername = ""
    @State private var apiKey = ""
    @State private var inFlight: Set<URL> = []
    @State private var failure: ModelError?

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    ForEach(BlocklistDownload.offers) { offer in offerRow(offer) }
                } header: {
                    Text("Popular Lists")
                } footer: {
                    Text("Each list is maintained by its authors. eNGF downloads it again every week.")
                }

                Section("Add by Address") {
                    TextField("Addresses", text: $address, prompt: Text("https://example.com/blocklist.txt"), axis: .vertical)
                        .lineLimit(1...6)
                        .textContentType(.URL)
                        .onSubmit(subscribeToAddress)
                    TextField("Name", text: $name, prompt: Text("Optional"))
                    DisclosureGroup("Authenticated feed (optional)") {
                        TextField("Username", text: $authUsername, prompt: Text("Only when the feed needs one"))
                        SecureField("API key", text: $apiKey)
                        Text("For feeds that demand credentials (a Sekoia IOC Collection, for example). Paste its export URL, like https://api.sekoia.io/v2/inthreat/collections/<feed-id>/objects?format=text&limit=10000&skip_expired=true&include_revoked=false, plus the API key. Sekoia authenticates with any username and the API key as the password. The key stays on this Mac and is only sent to this address.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    HStack {
                        Text("Plain domains, hosts files, *.domain wildcards, ||domain^ rules, addresses and ranges. HTTPS only.")
                            .font(.caption).foregroundStyle(.secondary)
                        Spacer(minLength: Theme.Spacing.s)
                        if addresses.urls.contains(where: inFlight.contains) { ProgressView().controlSize(.small) }
                        Button("Subscribe") { subscribeToAddress() }
                            .disabled(addresses.urls.isEmpty || addresses.urls.contains(where: inFlight.contains))
                    }
                }
            }
            .formStyle(.grouped)
            Divider()
            HStack {
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
            .padding(Theme.Spacing.m)
        }
        .frame(width: 560, height: 600)
        .alert(failure?.title ?? "", isPresented: Binding(get: { failure != nil }, set: { if !$0 { failure = nil } }),
               presenting: failure) { _ in Button("OK", role: .cancel) {} } message: { Text($0.message) }
    }

    private func offerRow(_ offer: BlocklistDownload.Offer) -> some View {
        let subscribed = model.blocklists.contains { $0.remoteURL == offer.url }
        return HStack(alignment: .center, spacing: Theme.Spacing.m) {
            VStack(alignment: .leading, spacing: 2) {
                Text(offer.name).fontWeight(.medium)
                Text(offer.summary).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                Text(offer.url.host() ?? offer.url.absoluteString).font(.caption).foregroundStyle(.tertiary)
            }
            Spacer(minLength: Theme.Spacing.s)
            if inFlight.contains(offer.url) {
                ProgressView().controlSize(.small).accessibilityLabel("Downloading")
            } else if subscribed {
                Label("Subscribed", systemImage: "checkmark").labelStyle(.titleAndIcon).foregroundStyle(.secondary)
            } else {
                Button("Subscribe") { subscribe(offer.url, name: offer.name, csvColumn: offer.csvColumn) }
            }
        }
        .padding(.vertical, 2)
    }

    private var addresses: (urls: [URL], rejected: [String]) { BlocklistDownload.subscriptionAddresses(address) }

    private func subscribeToAddress() {
        let read = addresses
        guard read.rejected.isEmpty, !read.urls.isEmpty else {
            if !address.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                failure = ModelError(title: "Can’t use this address", message: "Enter an address that starts with https:// and names a server.\n\(read.rejected.joined(separator: "\n"))")
            }
            return
        }
        if read.urls.count > 1, feedAuth != nil {
            failure = ModelError(title: "One address at a time", message: "A list with an API key is subscribed on its own.")
            return
        }
        let trimmed = name.trimmingCharacters(in: .whitespaces)
        for url in read.urls {
            subscribe(url, name: read.urls.count > 1 || trimmed.isEmpty ? nil : trimmed, feedAuth: feedAuth) {
                address = ""
                name = ""
            }
        }
    }

    private var feedAuth: FeedAuth? {
        let key = apiKey.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !key.isEmpty else { return nil }
        return FeedAuth(username: authUsername.trimmingCharacters(in: .whitespacesAndNewlines), apiKey: key)
    }

    private func subscribe(_ url: URL, name: String?, feedAuth: FeedAuth? = nil, csvColumn: Int? = nil, then done: @escaping () -> Void = {}) {
        guard !inFlight.contains(url) else { return }
        inFlight.insert(url)
        Task {
            defer { inFlight.remove(url) }
            do {
                let list = try await model.subscribeToBlocklist(url: url, name: name, feedAuth: feedAuth, csvColumn: csvColumn)
                done()
                onSubscribed(list.id)
            } catch {
                failure = ModelError(title: "Couldn’t subscribe to “\(name ?? url.host() ?? url.absoluteString)”", message: error.localizedDescription)
            }
        }
    }
}

#Preview("Subscribe") { BlocklistSubscribeSheet(onSubscribed: { _ in }).environment(AppModel.preview) }
