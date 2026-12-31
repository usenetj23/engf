import ENGFCore
import SwiftUI

enum GraphMode: String, CaseIterable, Identifiable {
    case all = "All", lan = "LAN", wan = "WAN"
    var id: String { rawValue }
    var title: String { self == .all ? tr("All") : rawValue }
}

enum GraphGrouping: String, CaseIterable, Identifiable {
    case app, country, owner, category
    var id: String { rawValue }
    var title: String {
        switch self { case .app: tr("Application"); case .country: tr("Country"); case .owner: tr("Network"); case .category: tr("Kind of Traffic") }
    }
    func more(_ count: Int) -> String {
        switch self {
        case .app: tr("\(count) more applications")
        case .country: tr("\(count) more countries")
        case .owner: tr("\(count) more networks")
        case .category: tr("\(count) more kinds")
        }
    }
}

enum GraphFocus: Hashable {
    case group(String, title: String)
    case rest(GraphGrouping, shown: Set<String>, title: String)
    case host(String, title: String)

    var title: String {
        switch self { case .group(_, let title), .rest(_, _, let title), .host(_, let title): title }
    }
}

enum GraphTarget: Hashable {
    case mac, router, internet
    case device(String)
    case host(String), group(String)
    case more(GraphFocus)
}

struct GraphNode: Identifiable, Equatable {
    enum Look: Equatable {
        case tile(symbol: String)
        case disc
    }

    var id: String
    var target: GraphTarget
    var title: String
    var subtitle = ""
    var look: Look
    var color: Color
    var radius: CGFloat
    var share = GraphData.Share()
    var isActive = false
    var isAlert = false
    var isSuspect = false
    var isNew = false
    var isAway = false
    var isThisMac = false
}

struct GraphGroup: Identifiable, Equatable {
    enum Hub: Equatable { case app(AppIdentity), flag(String), symbol(String, Color) }

    var id: String
    var title: String
    var count: Int
    var symbol: String?
    var color: Color
    var hub: Hub?
    var side: GraphLayout.Group.Side = .anywhere
    var nodes: [GraphNode]
    var standsAlone = false
    var isActive: Bool { nodes.contains(where: \.isActive) }
}

struct GraphScene: Equatable {
    var center: GraphNode
    var groups: [GraphGroup] = []

    struct Input {
        var data: GraphData
        var devices: [LanDeviceRow] = []
        var router: LanDevice?
        var ownAddresses: Set<String> = []
        var networks: [LanNetwork] = []
        var isNarrowed = false
        var isBad: (Set<String>) -> Bool = { _ in false }
        var owner: (Set<String>) -> NetworkOwner? = { _ in nil }
        var now = Date()
    }

    struct Options: Equatable {
        var mode = GraphMode.all
        var grouping = GraphGrouping.app
        var category: TrafficCategory?
        var path: [GraphFocus] = []
    }

    static var macName: String { tr("This Mac") }
    static let activeWindow: TimeInterval = 10
    private static let awayAfter: TimeInterval = 900
    private static let tileRadius: CGFloat = 20

    static func make(_ input: Input, _ options: Options) -> GraphScene {
        let mac = GraphNode(id: "mac", target: .mac, title: macName, look: .tile(symbol: DeviceKind.laptop.symbol), color: Theme.accent, radius: 26, isThisMac: true)
        switch options.mode {
        case .lan:
            return GraphScene(center: router(input), groups: aloneInternet(input, options) + local(input, options, limit: 8, withMac: true))
        case .wan:
            return GraphScene(center: mac, groups: internet(input, options, groups: 9, nodes: 5))
        case .all:
            let local = local(input, options, limit: 4, withMac: false).map { group in var group = group; group.side = .left; return group }
            let remote = internet(input, options, groups: 6, nodes: 4).map { group in var group = group; group.side = .right; return group }
            return GraphScene(center: mac, groups: remote + local)
        }
    }


    private static func internet(_ input: Input, _ options: Options, groups groupLimit: Int, nodes nodeLimit: Int) -> [GraphGroup] {
        let grouping = grouping(options)
        struct Member { var host: GraphData.Host; var share: GraphData.Share }
        var members: [String: [Member]] = [:]
        var names: [String: NetworkOwner] = [:]
        func key(_ host: GraphData.Host, _ grouping: GraphGrouping, app: String) -> String {
            switch grouping {
            case .app: return "app:\(app)"
            case .country: return "country:\(host.countryCode ?? "??")"
            case .category: return "category:\(host.category.rawValue)"
            case .owner:
                let owner = input.owner(host.ips)
                let key = "owner:\(owner.map { String($0.number) } ?? "")"
                if let owner { names[key] = owner }
                return key
            }
        }
        func passes(_ host: GraphData.Host, app: String) -> Bool {
            options.path.allSatisfy { focus in
                switch focus {
                case .host(let id, _): return host.id == id
                case .rest(let grouping, let shown, _): return !shown.contains(key(host, grouping, app: app))
                case .group(let id, _):
                    guard let grouping = GraphGrouping(rawValue: String(id.prefix { $0 != ":" })) else { return false }
                    return key(host, grouping, app: app) == id
                }
            }
        }
        for host in input.data.hosts.values where !host.isLAN {
            if let category = options.category, host.category != category { continue }
            var shares: [String: GraphData.Share] = [:]
            for (app, share) in host.apps where passes(host, app: app) { shares[key(host, grouping, app: app), default: GraphData.Share()].add(share) }
            for (group, share) in shares { members[group, default: []].append(Member(host: host, share: share)) }
        }
        let totals = members.mapValues { $0.reduce(into: GraphData.Share()) { $0.add($1.share) } }
        let ranked = members.keys.sorted { (totals[$1]?.rank ?? 0, $0) < (totals[$0]?.rank ?? 0, $1) }
        let isFocused = !options.path.isEmpty
        let shown = fitting(ranked, limit: isFocused ? groupLimit + 4 : groupLimit)
        let limit = shown.count == 1 ? 60 : shown.count <= 4 ? 14 : isFocused ? 8 : nodeLimit

        var groups = shown.map { id -> GraphGroup in
            let all = (members[id] ?? []).sorted { ($1.share.rank, $0.host.id) < ($0.share.rank, $1.host.id) }
            let (title, hub) = heading(id, grouping, input, names, all.first?.host)
            let kept = fitting(all, limit: limit)
            var nodes = kept.map { hostNode($0.host, $0.share, group: id, input) }.sorted { $0.title < $1.title }
            if kept.count < all.count { nodes.append(moreNode(all.count - kept.count, in: id, focus: .group(id, title: title))) }
            return GraphGroup(id: id, title: title, count: all.count, color: .secondary, hub: hub, nodes: nodes)
        }
        groups.sort { ($0.title, $0.id) < ($1.title, $1.id) }
        if shown.count < ranked.count {
            let count = ranked.count - shown.count
            let title = grouping.more(count)
            groups.append(GraphGroup(id: "rest", title: title, count: count, color: .secondary,
                                     nodes: [moreNode(count, in: "rest", focus: .rest(grouping, shown: Set(shown), title: title))], standsAlone: true))
        }
        return groups
    }

    static func grouping(_ options: Options) -> GraphGrouping {
        let used = options.path.compactMap { focus -> GraphGrouping? in
            if case .group(let id, _) = focus { GraphGrouping(rawValue: String(id.prefix { $0 != ":" })) } else { nil }
        }
        return ([options.grouping, .app, .country, .category].first { !used.contains($0) }) ?? options.grouping
    }

    private static func heading(_ id: String, _ grouping: GraphGrouping, _ input: Input, _ owners: [String: NetworkOwner],
                                _ host: GraphData.Host?) -> (String, GraphGroup.Hub) {
        let value = String(id.dropFirst(grouping.rawValue.count + 1))
        switch grouping {
        case .app:
            guard let app = input.data.apps[value] else { return (value, .symbol("app", .gray)) }
            return (app.name, .app(app))
        case .country: return value == "??" ? (tr("Unknown Country"), .symbol("questionmark", .gray)) : (host?.country ?? value, .flag(value))
        case .owner: return (owners[id]?.organization ?? tr("Unknown Network"), .symbol("building.2.fill", .gray))
        case .category:
            let category = TrafficCategory(rawValue: value) ?? .unknown
            return (category.title, .symbol(category.symbol, category.color))
        }
    }

    private static func hostNode(_ host: GraphData.Host, _ share: GraphData.Share, group: String, _ input: Input) -> GraphNode {
        let isBlocked = share.denied > share.allowed
        return GraphNode(id: "\(group)\u{1f}\(host.id)", target: .host(host.id), title: host.label, look: .disc,
                         color: isBlocked ? Theme.denied : host.category.color,
                         radius: radius(share.bytes), share: share, isActive: input.now.timeIntervalSince(share.last) <= activeWindow, isAlert: isBlocked,
                         isSuspect: input.isBad(host.ips))
    }

    static func radius(_ bytes: UInt64) -> CGFloat { min(15, 5 + CGFloat(log10(Double(bytes) / 1_000 + 1)) * 1.6) }

    private static func moreNode(_ count: Int, in group: String, focus: GraphFocus) -> GraphNode {
        GraphNode(id: "\(group)\u{1f}more", target: .more(focus), title: tr("+\(count) more"), look: .disc, color: .gray, radius: 9)
    }

    private static func fitting<Element>(_ all: [Element], limit: Int) -> [Element] { all.count <= limit + 1 ? all : Array(all.prefix(limit)) }


    private static func router(_ input: Input) -> GraphNode {
        guard let router = input.router else {
            return GraphNode(id: "router", target: .router, title: tr("Local Network"), look: .tile(symbol: "network"), color: .blue, radius: 30)
        }
        let row = input.devices.first { $0.addresses.contains(router.ip) }
        let name = row.map(\.name).flatMap { $0 == router.ip || $0 == "Default gateway" ? nil : $0 }
        return GraphNode(id: "router", target: row.map { .device($0.ip) } ?? .router, title: name ?? tr("Router"), subtitle: router.ip,
                         look: .tile(symbol: DeviceKind.router.symbol), color: .blue, radius: 30)
    }

    private static func aloneInternet(_ input: Input, _ options: Options) -> [GraphGroup] {
        guard options.path.isEmpty else { return [] }
        var total = GraphData.Share()
        for host in input.data.hosts.values where !host.isLAN { total.add(host.total) }
        guard total != GraphData.Share() else { return [] }
        let node = GraphNode(id: "internet", target: .internet, title: tr("Internet"), subtitle: Formatting.bytes(total.bytes), look: .tile(symbol: "globe"), color: .blue,
                             radius: tileRadius, share: total, isActive: input.now.timeIntervalSince(total.last) <= activeWindow)
        return [GraphGroup(id: "internet", title: "", count: 1, color: .blue, nodes: [node], standsAlone: true)]
    }

    private static func local(_ input: Input, _ options: Options, limit: Int, withMac: Bool) -> [GraphGroup] {
        var only: String?
        for focus in options.path {
            guard case .group(let id, _) = focus, id.hasPrefix("device:") else { return [] }
            only = id
        }
        var nodes: [DeviceGroup: [GraphNode]] = [:]
        var known: Set<String> = input.ownAddresses
        let routerIP = withMac ? input.router?.ip : nil
        let locals = input.data.hosts.values.filter { $0.isLAN && (options.category == nil || $0.category == options.category) }
        var byAddress: [String: GraphData.Share] = [:]
        for host in locals { for ip in host.ips { byAddress[ip, default: GraphData.Share()].add(host.total) } }

        for device in input.devices {
            guard known.isDisjoint(with: device.addresses) else { known.formUnion(device.addresses); continue }
            known.formUnion(device.addresses)
            if let routerIP, device.addresses.contains(routerIP) { continue }
            let share = device.addresses.reduce(into: GraphData.Share()) { if let more = byAddress[$1] { $0.add(more) } }
            if input.isNarrowed || options.category != nil, share == GraphData.Share() { continue }
            let kind = DeviceKind(type: device.kind, name: device.name, model: device.model, system: device.os, vendor: device.vendor)
            let group = DeviceGroup(kind)
            nodes[group, default: []].append(deviceNode(device.ip, name: device.name, kind.symbol, group, share, seen: max(device.lastSeen, share.last), input,
                                                        isNew: device.canBeTrusted && !device.isTrusted))
        }
        if let routerIP { known.insert(routerIP) }
        var names: [String: Set<String>] = [:]
        for host in locals { for ip in host.ips where !known.contains(ip) { names[ip, default: []].insert(host.label) } }
        for (ip, names) in names {
            let isMulticast = isMulticast(ip, input.networks)
            let name = names.count == 1 ? names.first ?? ip : ip
            let kind = DeviceKind(type: "", name: name, model: "", system: "", vendor: "")
            let group = isMulticast ? DeviceGroup.multicast : DeviceGroup(kind)
            let share = byAddress[ip] ?? GraphData.Share()
            nodes[group, default: []].append(deviceNode(ip, name: name, isMulticast ? group.symbol : kind.symbol, group, share, seen: share.last, input, isNew: false))
        }
        if withMac, options.category == nil, !input.isNarrowed {
            let own = input.ownAddresses.filter { !$0.contains(":") && !$0.hasPrefix("127.") }.sorted()
            let address = own.first { sameNetwork($0, input.router?.ip, input.networks) } ?? own.first
            nodes[.computers, default: []].insert(GraphNode(id: "mac", target: .mac, title: macName, subtitle: address ?? "", look: .tile(symbol: DeviceKind.laptop.symbol),
                                                            color: Theme.accent, radius: tileRadius, isThisMac: true), at: 0)
        }
        return DeviceGroup.allCases.compactMap { group in
            let id = "device:\(group.rawValue)"
            guard let all = nodes[group], only == nil || only == id else { return nil }
            let ranked = all.sorted { ($0.isThisMac ? 0 : 1, $1.share.rank, $0.title) < ($1.isThisMac ? 0 : 1, $0.share.rank, $1.title) }
            var kept = fitting(ranked, limit: only == nil ? limit : 60).sorted { ($0.isThisMac ? 0 : 1, $0.title) < ($1.isThisMac ? 0 : 1, $1.title) }
            if kept.count < all.count {
                var more = moreNode(all.count - kept.count, in: id, focus: .group(id, title: group.title))
                more.look = .tile(symbol: "ellipsis"); more.radius = tileRadius
                kept.append(more)
            }
            return GraphGroup(id: id, title: group.title, count: all.count, symbol: group.symbol, color: group.color, nodes: kept)
        }
    }

    private static func deviceNode(_ ip: String, name: String, _ symbol: String, _ group: DeviceGroup, _ share: GraphData.Share, seen: Date, _ input: Input,
                                   isNew: Bool) -> GraphNode {
        GraphNode(id: "device:\(ip)", target: .device(ip), title: name, subtitle: ip == name ? "" : ip,
                  look: .tile(symbol: symbol), color: group.color, radius: tileRadius, share: share,
                  isActive: input.now.timeIntervalSince(share.last) <= activeWindow, isAlert: share.denied > share.allowed,
                  isNew: isNew, isAway: input.now.timeIntervalSince(seen) > awayAfter)
    }

    private static func isMulticast(_ ip: String, _ networks: [LanNetwork]) -> Bool {
        IPAddress(ip)?.isMulticast == true || ip == "255.255.255.255" || LanNetwork.isBroadcast(ip, of: networks.flatMap(\.blocks))
    }

    private static func sameNetwork(_ a: String, _ b: String?, _ networks: [LanNetwork]) -> Bool {
        guard let b, let network = LanNetwork.containing(b, in: networks) else { return false }
        return LanNetwork.containing(a, in: networks)?.name == network.name
    }
}
