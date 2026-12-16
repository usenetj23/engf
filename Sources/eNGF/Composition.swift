import AppKit
import ENGFCore
import ENGFUI
import WidgetKit

@MainActor
enum Composition {
    struct Parts {
        var model: AppModel
        var observer: SystemObserverBackend
    }

    static func make() -> Parts {
        installPublicSuffixList()
        installVendorRegistry()
        let worldMap = loadWorldMap()
        let geo = loadGeoIP(worldMap: worldMap)
        let observer = SystemObserverBackend()
        let queue = AlertQueue()
        let filterExtension = NetworkExtensionBackend()
        let backend = FailoverBackend(primary: filterExtension, fallback: observer)
        let countries = CountryDatabaseStore(contentsOf: geo.countryDatabaseURL)
        let evaluator = CachedRuleEvaluator(countryLookup: { countries.countryCode(ip: $0) })
        let model = AppModel.live(backend: backend, evaluator: evaluator, geoIP: geo, alertQueue: queue)
        model.vpnServers = VPNServer.configured()
        queue.onOverflow = { [weak model] alert in model?.alertQueueOverflowed(alert) }
        #if canImport(Sparkle)
        model.softwareUpdater = SparkleUpdater()
        #endif
        if Bundle.main.bundleURL.pathExtension == "app" {
            model.uninstaller = Uninstaller(model: model)
            model.systemDNS = SystemDNSSettings()
        }
        model.worldMap = worldMap
        model.trackerCatalog = loadTrackerCatalog()
        model.countryFlags = CountryFlagLibrary(url: files(in: "Flags", withExtension: "json", roots: resourceRoots).first { $0.lastPathComponent == "flags.json" })
        model.detailedWorldMapURL = mapFiles(scale: "50m").first
        model.attachGeoLibrary(geo)
        model.auditLog = AuditLog(url: Store.defaultURL().deletingLastPathComponent().appendingPathComponent("audit.jsonl"))
        if Bundle.main.bundleURL.pathExtension == "app" { model.selfCheckInputs = { await SelfCheck.inputs() } }
        model.detonationFolder = Store.defaultURL().deletingLastPathComponent().appendingPathComponent("detonation", isDirectory: true)
        model.controlSocketPath = ControlClient.defaultPath
        if Bundle.main.bundleURL.pathExtension == "app", let container = WidgetSnapshotStore.containerURL() {
            model.widgetPublisher = WidgetPublisher(directory: container) {
                WidgetCenter.shared.reloadTimelines(ofKind: WidgetSnapshotStore.widgetKind)
            }
        }
        model.listeningScanner = { await ListeningSockets.scan() }
        model.neighbourScanner = { await filterExtension.neighbours() }
        model.evidenceFetcher = { await filterExtension.evidence(ids: $0) }
        model.mcpConfigLoader = { MCPConfig.load() }
        model.dnsLogReader = { await filterExtension.dnsLog() }
        model.dnsLogClearer = { filterExtension.clearDNSLog() }
        model.layer2Scanner = { await filterExtension.layer2() }
        model.onAppearanceChanged = { NSApplication.shared.appearance = $0.nsAppearance }
        model.onDNSProxyChanged = { [weak model] settings in
            filterExtension.setDNSProxy(settings) { state in
                Task { @MainActor in model?.setDNSProxyState(state) }
            }
        }
        model.onRoutingChanged = { [weak model] wanted in
            filterExtension.setRouting(wanted) { state in
                Task { @MainActor in model?.setRoutingState(state) }
            }
        }
        filterExtension.observeHealth { [weak model] health in
            Task { @MainActor in model?.extensionHealth = health }
        }
        model.resyncFilter = { filterExtension.resync() }
        model.onCountryDatabaseChanged = { url in
            countries.load(contentsOf: url)
            filterExtension.setCountryDatabase(url)
        }
        if let region = Locale.current.region?.identifier, let country = worldMap.country(code: region) {
            model.setRegionHomeLocation(GeoLocation(country: country.name, countryCode: country.code,
                                              latitude: country.labelPoint.latitude, longitude: country.labelPoint.longitude))
        }
        model.onSettingsChanged = { settings in
            Task { await observer.setReverseDNS(settings.resolveHostNames) }
        }
        removeUntilQuitRulesWhenAppsQuit(model: model)
        return Parts(model: model, observer: observer)
    }

    private static func removeUntilQuitRulesWhenAppsQuit(model: AppModel) {
        // swiftlint:disable:next discarded_notification_center_observer
        _ = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didTerminateApplicationNotification, object: nil, queue: .main
        ) { [weak model] notification in
            guard let app = notification.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication else { return }
            let ids = [app.bundleIdentifier, app.executableURL?.path].compactMap { $0 }
            MainActor.assumeIsolated {
                for id in ids { model?.appDidQuit(appID: id) }
            }
        }
    }


    private static var resourceRoots: [URL] {
        var roots: [URL] = []
        if let url = Bundle.main.resourceURL { roots.append(url) }
        var dir = Bundle.main.bundleURL
        for _ in 0..<6 {
            dir.deleteLastPathComponent()
            let candidate = dir.appendingPathComponent("Resources", isDirectory: true)
            if FileManager.default.fileExists(atPath: candidate.appendingPathComponent("Map").path) { roots.append(candidate) }
        }
        return roots
    }

    private static func files(in folder: String, withExtension ext: String, roots: [URL]) -> [URL] {
        roots.flatMap { root -> [URL] in
            let dirs = [root.appendingPathComponent(folder, isDirectory: true), root]
            let items = dirs.flatMap { (try? FileManager.default.contentsOfDirectory(at: $0, includingPropertiesForKeys: nil)) ?? [] }
            return items.filter { $0.pathExtension.lowercased() == ext }.sorted { $0.lastPathComponent < $1.lastPathComponent }
        }
    }

    private static func installVendorRegistry() {
        guard let url = files(in: "OUI", withExtension: "tsv", roots: resourceRoots).first(where: { $0.lastPathComponent == "oui.tsv" }) else { return }
        Task.detached(priority: .utility) {
            if let text = try? String(contentsOf: url, encoding: .utf8) { OuiPrefix.useRegistry(text) }
        }
    }

    private static func installPublicSuffixList() {
        for url in files(in: "Domains", withExtension: "dat", roots: resourceRoots) {
            if let list = try? PublicSuffixList(url: url), !list.isEmpty { DomainName.install(publicSuffixList: list); return }
        }
    }

    private static func loadTrackerCatalog() -> TrackerCatalog {
        for url in files(in: "Trackers", withExtension: "json", roots: resourceRoots) where url.lastPathComponent == "trackers.json" {
            if let catalog = try? TrackerCatalog(url: url), !catalog.isEmpty { return catalog }
        }
        return .empty
    }

    private static func loadWorldMap() -> WorldMap {
        for url in mapFiles(scale: "110m") {
            if let map = try? WorldMap(url: url), !map.isEmpty { return map }
        }
        return .empty
    }

    private static func mapFiles(scale: String) -> [URL] {
        files(in: "Map", withExtension: "geojson", roots: resourceRoots).filter { $0.lastPathComponent.contains("_\(scale)_") }
    }

    private static func loadGeoIP(worldMap: WorldMap) -> GeoIPLibrary {
        let userDir = Store.defaultURL().deletingLastPathComponent().appendingPathComponent("GeoIP", isDirectory: true)
        return GeoIPLibrary(userFolder: userDir, bundledFiles: files(in: "GeoIP", withExtension: "mmdb", roots: resourceRoots),
                            worldMap: worldMap)
    }
}

extension AppearanceChoice {
    var nsAppearance: NSAppearance? {
        switch self {
        case .system: nil
        case .light: NSAppearance(named: .aqua)
        case .dark: NSAppearance(named: .darkAqua)
        }
    }
}
