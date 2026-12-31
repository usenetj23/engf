import ENGFCore
import SwiftUI

struct BlocklistSubscribeSheet: View {
    @Environment(AppModel.self) private var model
    var onSubscribed: (UUID) -> Void

    @State private var addressText = ""
    @State private var chosenName = ""
    @State private var username = ""
    @State private var apiKey = ""
    @State private var downloading: Set<URL> = []
    @State private var failure: ModelError?

    var body: some View {
        BlocklistSheetLayout {
            Form {
                Section {
                    ForEach(BlocklistDownload.offers, content: offerRow)
                } header: {
                    Text(tr("Popular Lists"))
                        .infoHelp(tr("Lists maintained by their authors"), more: tr("Each list is maintained by its authors. eNGF downloads it again every week."))
                }
                addressSection
            }
            .formStyle(.grouped)
        }
        .sheetFrame(width: Theme.Sheet.medium)
        .alert(failure?.title ?? "", isPresented: $failure.isPresent(), presenting: failure) { _ in
            Button(tr("OK"), role: .cancel) {}
        } message: { failure in
            Text(failure.message)
        }
    }


    private func offerRow(_ offer: BlocklistDownload.Offer) -> some View {
        HStack(alignment: .center, spacing: Theme.Spacing.m) {
            VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                Text(offer.name).fontWeight(.medium)
                Text(shown(offer.summary)).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                Text(offer.url.host() ?? offer.url.absoluteString).font(.caption).foregroundStyle(.tertiary)
            }
            Spacer(minLength: Theme.Spacing.s)
            offerState(offer)
        }
        .padding(.vertical, Theme.Spacing.xxs)
    }

    @ViewBuilder private func offerState(_ offer: BlocklistDownload.Offer) -> some View {
        if downloading.contains(offer.url) {
            ProgressView().controlSize(.small).accessibilityLabel(tr("Downloading"))
        } else if model.blocklists.contains(where: { $0.remoteURL == offer.url }) {
            Label(tr("Subscribed"), systemImage: "checkmark").labelStyle(.titleAndIcon).foregroundStyle(.secondary)
        } else {
            Button(tr("Subscribe")) { subscribe(to: offer.url, named: offer.name, csvColumn: offer.csvColumn) }
        }
    }


    private var addressSection: some View {
        let typed = BlocklistDownload.subscriptionAddresses(addressText)
        let isBusy = typed.urls.contains(where: downloading.contains)
        return Section(tr("Add by Address")) {
            TextField(tr("Addresses"), text: $addressText, prompt: Text(verbatim: "https://example.com/blocklist.txt"), axis: .vertical)
                .lineLimit(1...6)
                .textContentType(.URL)
                .onSubmit(subscribeToTyped)
                .infoHelp(tr("Plain domains, hosts files, *.domain wildcards, ||domain^ rules, addresses and ranges. HTTPS only."),
                          more: tr("One address per line. eNGF reads plain domains, hosts files, *.domain wildcards, ||domain^ rules, addresses and ranges, as data only. Only HTTPS addresses are downloaded."))
            TextField(tr("Name"), text: $chosenName, prompt: Text(tr("Optional")))
            DisclosureGroup(tr("Authenticated feed (optional)")) {
                TextField(tr("Username"), text: $username, prompt: Text(tr("Only when the feed needs one")))
                SecureField(tr("API key"), text: $apiKey)
                    .infoHelp(tr("For feeds that demand credentials. The key stays on this Mac and is only sent to this address."),
                              more: tr("For feeds that demand credentials (a Sekoia IOC Collection, for example). Paste its export URL, like https://api.sekoia.io/v2/inthreat/collections/<feed-id>/objects?format=text&limit=10000&skip_expired=true&include_revoked=false, plus the API key. Sekoia authenticates with any username and the API key as the password. The key stays on this Mac and is only sent to this address."))
            }
            HStack {
                Spacer(minLength: Theme.Spacing.s)
                if isBusy { ProgressView().controlSize(.small) }
                Button(tr("Subscribe"), action: subscribeToTyped)
                    .disabled(typed.urls.isEmpty || isBusy)
            }
        }
    }

    private func subscribeToTyped() {
        switch TypedSubscription.read(addresses: addressText, name: chosenName, username: username, apiKey: apiKey) {
        case nil: return
        case .failure(let refusal): failure = refusal.error
        case .success(let typed):
            for url in typed.urls {
                subscribe(to: url, named: typed.name, credentials: typed.credentials) {
                    addressText = ""
                    chosenName = ""
                }
            }
        }
    }

    private func subscribe(to url: URL, named name: String?, credentials: FeedAuth? = nil, csvColumn: Int? = nil,
                           onSuccess: @escaping () -> Void = {}) {
        guard downloading.insert(url).inserted else { return }
        Task {
            defer { downloading.remove(url) }
            do {
                let list = try await model.subscribeToBlocklist(url: url, name: name, feedAuth: credentials, csvColumn: csvColumn)
                onSuccess()
                onSubscribed(list.id)
            } catch {
                let shown = name ?? url.host() ?? url.absoluteString
                failure = ModelError(title: tr("Couldn’t subscribe to “\(shown)”"), message: error.localizedDescription)
            }
        }
    }
}

nonisolated struct TypedSubscription: Equatable {
    struct Refusal: Error, Equatable {
        let title: String
        let message: String
        var error: ModelError { ModelError(title: title, message: message) }
    }

    let urls: [URL]
    let name: String?
    let credentials: FeedAuth?

    static func read(addresses: String, name: String, username: String, apiKey: String) -> Result<TypedSubscription, Refusal>? {
        let typed = BlocklistDownload.subscriptionAddresses(addresses)
        if typed.urls.isEmpty || !typed.rejected.isEmpty {
            if addresses.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { return nil }
            return .failure(Refusal(title: tr("Can’t use this address"),
                                    message: tr("Enter an address that starts with https:// and names a server.") + "\n" + typed.rejected.joined(separator: "\n")))
        }
        let key = apiKey.trimmingCharacters(in: .whitespacesAndNewlines)
        let credentials = key.isEmpty ? nil : FeedAuth(username: username.trimmingCharacters(in: .whitespacesAndNewlines), apiKey: key)
        if credentials != nil, typed.urls.count > 1 {
            return .failure(Refusal(title: tr("One address at a time"), message: tr("A list with an API key is subscribed on its own.")))
        }
        let ownName = name.trimmingCharacters(in: .whitespaces)
        return .success(TypedSubscription(urls: typed.urls, name: typed.urls.count == 1 && !ownName.isEmpty ? ownName : nil, credentials: credentials))
    }
}

#Preview("Subscribe") { BlocklistSubscribeSheet(onSubscribed: { _ in }).environment(AppModel.preview) }
