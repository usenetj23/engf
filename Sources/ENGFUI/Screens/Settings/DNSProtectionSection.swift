import SwiftUI
import ENGFCore

struct DNSProtectionSection: View {
    @Environment(AppModel.self) private var model

    private enum Field: Hashable { case upstream, suffixes, overrides, sinkhole, applications }

    @FocusState private var focus: Field?
    @State private var upstreamDraft: String?
    @State private var suffixesDraft: String?
    @State private var overridesDraft: String?
    @State private var sinkholeDraft: String?
    @State private var applicationsDraft: String?

    var body: some View {
        Section {
            Toggle(tr("Filter DNS lookups"), isOn: Binding(
                get: { model.settings.dnsProtectionEnabled },
                set: { on in
                    commitDrafts()
                    model.updateSettingsFromWindow { $0.dnsProtectionEnabled = on }
                }))
            .infoHelp(tr("Answer DNS lookups through eNGF so that blocked names, overrides and refused record types apply. The filter extension answers for every app once macOS allows it; otherwise eNGF listens only on 127.0.0.1 and only apps pointed there are covered. Off by default."), more: tr("eNGF answers DNS lookups itself, so blocked names, overrides and refused record types apply. The filter extension answers for every app once macOS allows it. Otherwise eNGF listens only on 127.0.0.1 and only apps pointed there are covered. Off by default."))
            if model.settings.dnsProtectionEnabled {
                LabeledContent(tr("Status")) { DNSProtectionStatusText() }
                if model.dnsProxyState == .active, model.dnsBypassed, let profile = model.newestProfile {
                    LabeledContent(tr("Last configuration profile")) {
                        Text(tr("\(shown(profile.message)) \(profile.occurredAt.formatted(date: .abbreviated, time: .shortened))")).foregroundStyle(Theme.attention)
                    }
                }
                Button(tr("Show DNS Log")) { model.showLogs(.dns) }
                    .help(tr("Every lookup the DNS proxy handled, the application that asked and what each resolver did, in the Logs window."))
                Toggle(tr("Also answer blocklisted domains, for every app"), isOn: model.setting(\.dnsSinkholeBlocklists))
                    .infoHelp(tr("Also answer the domains that enabled blocklists and blanket deny rules block, so every app is refused the name at DNS level and not only at connection time. Allow rules for a domain keep it resolvable. Needs DNS protection to be on. Off by default."), more: tr("Domains blocked by enabled blocklists and by blanket deny rules are also refused at DNS level, for every app, and not only when the connection is made. An Allow rule for a domain keeps it resolvable. Needs DNS protection on. Off by default."))
                if let until = model.networkDNSUntil {
                    LabeledContent(tr("Using the network’s DNS until \(until.formatted(date: .omitted, time: .shortened))")) {
                        Button(tr("Encrypt Again")) { model.encryptAgain() }
                            .help(tr("End the use of the network’s DNS now and return to the resolvers set below."))
                    }
                } else {
                    Button(tr("Use Network DNS for 5 Minutes")) { model.useNetworkDNS() }
                        .disabled(!model.canUseNetworkDNS)
                        .help(tr("For a sign-in page that blocks encrypted DNS. Blocking and overrides still apply."))
                }
                TextField(tr("Upstream resolver"), text: upstreamBinding,
                          prompt: Text(tr("1.1.1.1, dns.quad9.net:853, quic://dns.adguard-dns.com or https://cloudflare-dns.com/dns-query")))
                    .focused($focus, equals: .upstream)
                    .onSubmit(commitUpstream)
                    .infoHelp(tr("The resolver every lookup goes to: a plain address (UDP), a DNS over TLS name with port 853, a quic:// address or a DNS over HTTPS address. Several can be listed. Lookups are sent to the resolver you enter. Applied on Return or when you leave the field. Empty by default: the filter extension then asks the server each query was meant for."), more: tr("Where every lookup is sent: a plain address (UDP), a DNS over TLS name with port 853, a quic:// address or a DNS over HTTPS address. You can list several. Empty by default: the filter extension then asks the server each query was meant for. The change applies on Return or when you leave the field."))
                LabeledContent(tr("Public resolver")) {
                    Menu(resolverPreset?.title ?? tr("Choose")) {
                        ForEach(DNSResolverPreset.all) { preset in
                            Button(preset.title) {
                                upstreamDraft = nil
                                model.updateSettingsFromWindow { $0.dnsUpstreamURL = preset.address }
                            }
                        }
                    }
                    .fixedSize()
                }
                .infoHelp(tr("Fill in the upstream resolver with the address of a well-known public resolver. Lookups then go to that resolver."), more: tr("Fills in the upstream resolver field with the address of a well-known public resolver. After that, lookups go to that resolver. The Operator row shows who runs it."))
                if let preset = resolverPreset {
                    LabeledContent(tr("Operator##dns")) {
                        HStack(spacing: Theme.Spacing.row) {
                            Text(tr("\(preset.operatorName), \(shown(preset.jurisdiction))"))
                            Link(preset.website.host() ?? tr("Website"), destination: preset.website)
                        }
                    }
                    .help(tr("Who runs the chosen resolver and where. The link opens its website in your browser."))
                }
                LabeledContent(tr("Resolver per application (identifier and resolver per line)")) {
                    TextEditor(text: draft($applicationsDraft, saved: model.settings.dnsAppResolvers.joined(separator: "\n")))
                        .font(.egMonoSmall)
                        .frame(height: 56)
                        .focused($focus, equals: .applications)
                }
                .infoHelp(tr("Send one application’s lookups to a different resolver. One line each: the application’s signing identifier, then the resolver (same formats as above). Helpers whose identifiers begin with it are covered too. Needs the filter extension, which is the one that knows who asked. Up to 32 lines. Applied when you leave the field."), more: tr("Sends the lookups of one application to a different resolver. Write one line per application: its signing identifier, then the resolver in the same formats as above. Helpers whose identifiers begin with it are covered too. Needs the filter extension, which knows who asked. Up to 32 lines, applied when you leave the field."))
                LabeledContent(tr("Blocked domain suffixes")) {
                    TextEditor(text: suffixesBinding)
                        .font(.egMonoSmall)
                        .frame(height: 72)
                        .focused($focus, equals: .suffixes)
                }
                .infoHelp(tr("Domains to refuse, one per line. A name such as example.com blocks itself and every name below it. Blocked names get the sinkhole address, or answer that they do not exist. Applied when you leave the field."), more: tr("Domains to refuse, one per line. A name such as example.com blocks itself and every name below it. Blocked names get the sinkhole address, or answer that they do not exist if none is set. Applied when you leave the field."))
                LabeledContent(tr("Blocked record types")) {
                    Menu(blockedTypesTitle) {
                        ForEach(DNSRecordType.blockable, id: \.code) { type in
                            Toggle(type.name, isOn: blockedType(Int(type.code)))
                        }
                    }
                    .fixedSize()
                }
                .infoHelp(tr("DNS record types that are refused outright. A is not offered because refusing it would stop name resolution. None by default."), more: tr("Choose DNS record types that eNGF refuses outright. The A type is not offered, because refusing it would stop name resolution. None by default."))
                LabeledContent(tr("Overrides (address and name per line)")) {
                    TextEditor(text: draft($overridesDraft, saved: model.settings.dnsOverrides.joined(separator: "\n")))
                        .font(.egMonoSmall)
                        .frame(height: 56)
                        .focused($focus, equals: .overrides)
                }
                .infoHelp(tr("Names eNGF answers itself, in the style of a hosts file: an address, then one or more names, one line each. Applied when you leave the field."), more: tr("Names that eNGF answers itself, in the style of a hosts file: an address, then one or more names, one line each. Applied when you leave the field."))
                TextField(tr("Sinkhole address"), text: draft($sinkholeDraft, saved: model.settings.dnsSinkholeAddress),
                          prompt: Text(tr("None, blocked names do not exist")))
                    .focused($focus, equals: .sinkhole)
                    .onSubmit(commitSinkhole)
                    .infoHelp(tr("The address blocked names resolve to. Empty by default: blocked names answer that they do not exist. Applied on Return or when you leave the field."), more: tr("The address that blocked names resolve to. Empty by default, and blocked names then answer that they do not exist. Applied on Return or when you leave the field."))
            }
        } header: {
            Text(tr("DNS Protection"))
        }
        .settingsAnchor("DNS Protection")
        .onChange(of: focus) { old, _ in
            if old == .upstream { commitUpstream() }
            if old == .suffixes { commitSuffixes() }
            if old == .overrides { commitOverrides() }
            if old == .sinkhole { commitSinkhole() }
            if old == .applications { commitApplications() }
        }
        .onDisappear(perform: commitDrafts)
    }

    private var blockedTypesTitle: String {
        let chosen = DNSRecordType.blockable.filter { model.settings.dnsBlockedTypes.contains(Int($0.code)) }
        return chosen.isEmpty ? tr("None") : chosen.map(\.name).joined(separator: ", ")
    }

    private func blockedType(_ code: Int) -> Binding<Bool> {
        Binding(get: { model.settings.dnsBlockedTypes.contains(code) },
                set: { on in
                    commitDrafts()
                    model.updateSettingsFromWindow { settings in
                        settings.dnsBlockedTypes.removeAll { $0 == code }
                        if on { settings.dnsBlockedTypes.append(code) }
                    }
                })
    }

    private var resolverPreset: DNSResolverPreset? {
        DNSResolverPreset.matching(upstreamSetting: upstreamDraft ?? model.settings.dnsUpstreamURL)
    }

    private var upstreamBinding: Binding<String> {
        Binding(get: { upstreamDraft ?? model.settings.dnsUpstreamURL },
                set: { upstreamDraft = $0 })
    }

    private var suffixesBinding: Binding<String> {
        Binding(get: { suffixesDraft ?? model.settings.dnsBlockedSuffixes.joined(separator: "\n") },
                set: { suffixesDraft = $0 })
    }

    private func commitDrafts() {
        commitUpstream()
        commitSuffixes()
        commitOverrides()
        commitSinkhole()
        commitApplications()
    }

    private func draft(_ value: Binding<String?>, saved: String) -> Binding<String> {
        Binding(get: { value.wrappedValue ?? saved }, set: { value.wrappedValue = $0 })
    }

    private func commitOverrides() {
        guard let draft = overridesDraft else { return }
        overridesDraft = nil
        model.updateSettingsFromWindow { $0.dnsOverrides = Self.lines(draft) }
    }

    private func commitApplications() {
        guard let draft = applicationsDraft else { return }
        applicationsDraft = nil
        model.updateSettingsFromWindow { $0.dnsAppResolvers = Self.lines(draft) }
    }

    private func commitSinkhole() {
        guard let draft = sinkholeDraft else { return }
        sinkholeDraft = nil
        model.updateSettingsFromWindow { $0.dnsSinkholeAddress = draft.trimmingCharacters(in: .whitespaces) }
    }

    private static func lines(_ text: String) -> [String] {
        text.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }

    private func commitUpstream() {
        guard let draft = upstreamDraft else { return }
        upstreamDraft = nil
        model.updateSettingsFromWindow { $0.dnsUpstreamURL = draft }
    }

    private func commitSuffixes() {
        guard let draft = suffixesDraft else { return }
        suffixesDraft = nil
        model.updateSettingsFromWindow { $0.dnsBlockedSuffixes = Self.lines(draft) }
    }
}

struct DNSProtectionStatusText: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        status.task { await model.checkDNSBypass() }
    }

    @ViewBuilder private var status: some View {
        if !model.settings.dnsProtectionEnabled {
            Text(tr("Off")).foregroundStyle(.secondary)
        } else if model.dnsProxyState == .active && model.dnsBypassed {
            Text(tr("On, but system lookups bypass eNGF")).foregroundStyle(Theme.attention)
        } else if model.dnsProxyState == .active, case .usingBackup(let failing, let backup) = model.dnsUpstreamHealth {
            Text(tr("On, \(failing) does not answer, using \(backup)")).foregroundStyle(Theme.attention)
        } else if model.dnsProxyState == .active, case .noneAnswers(let failing) = model.dnsUpstreamHealth {
            Text(tr("On, but neither \(failing) nor a backup server answers")).foregroundStyle(Theme.attention)
        } else if model.dnsProxyState == .active {
            Text(tr("On for all apps")).foregroundStyle(Theme.allowed)
        } else if model.dnsResolverRunning {
            Text(tr("Only for apps using 127.0.0.1:\(String(model.dnsResolverPort))")).foregroundStyle(Theme.attention)
        } else if case .failed(let reason) = model.dnsProxyState {
            Text(tr("Not running (\(reason))")).foregroundStyle(Theme.attention)
        } else {
            Text(tr("Not running")).foregroundStyle(Theme.attention)
        }
    }
}
