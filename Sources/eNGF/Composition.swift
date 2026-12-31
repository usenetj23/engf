import AppKit
import ENGFCore
import ENGFUI
import WidgetKit

enum Composition {
    static func make() -> AppModel {
        let files = BundledResources.app
        installSuffixes(from: files)
        installVendorRegistry(from: files)
        let worldMap = BundledResources.firstRead(worldMapFiles(files, scale: "110m")) { try WorldMap(url: $0).unlessEmpty } ?? .empty
        let geo = GeoIPLibrary(userFolder: Store.defaultURL().deletingLastPathComponent().appending(path: "GeoIP", directoryHint: .isDirectory),
                               bundledFiles: files.files("mmdb", in: "GeoIP"), worldMap: worldMap)
        let countries = CountryDatabaseStore(contentsOf: geo.countryDatabaseURL)
        let observer = SystemObserverBackend(countryLookup: { countries.countryCode(ip: $0) })
        let queue = AlertQueue()
        let filterExtension = NetworkExtensionBackend()
        let backend = FailoverBackend(primary: filterExtension, fallback: observer)
        let evaluator = CachedRuleEvaluator(countryLookup: { countries.countryCode(ip: $0) })
        let model = AppModel.live(backend: backend, evaluator: evaluator, geoIP: geo, alertQueue: queue)
        model.vpnServers = VPNServer.configured()
        model.routeViaVPN = UserDefaults.standard.bool(forKey: RouteTarget.vpnFlagKey)
        queue.onOverflow = { [weak model] alert in model?.alertQueueOverflowed(alert) }
        #if canImport(Sparkle)
        model.softwareUpdater = SparkleUpdater()
        #endif
        if Bundle.main.bundleURL.pathExtension == "app" {
            model.uninstaller = Uninstaller(model: model)
            model.systemDNS = SystemDNSSettings()
        }
        model.worldMap = worldMap
        model.trackerCatalog = BundledResources.firstRead(files.files("json", in: "Trackers").filter { $0.lastPathComponent == "trackers.json" }) {
            try TrackerCatalog(url: $0).unlessEmpty
        } ?? .empty
        model.countryFlags = CountryFlagLibrary(url: files.file("flags.json", in: "Flags"))
        model.detailedWorldMapURL = worldMapFiles(files, scale: "50m").first
        model.attachGeoLibrary(geo)
        attachTools(to: model)
        attachMacBenchmark(files.file("mac-benchmark.json", in: "MacBenchmark"), to: model)
        attachFilter(filterExtension, failover: backend, countries: countries, to: model)
        attachCaptureAccess(to: model)
        if let home = regionHome(in: worldMap) { model.setRegionHomeLocation(home) }
        model.onSettingsChanged = { settings in
            Task { await observer.setReverseDNS(settings.resolveHostNames) }
        }
        endUntilQuitRules(of: model)
        return model
    }

    private static func attachTools(to model: AppModel) {
        let support = Store.defaultURL().deletingLastPathComponent()
        let isAppBundle = Bundle.main.bundleURL.pathExtension == "app"
        model.auditLog = AuditLog(url: support.appendingPathComponent("audit.jsonl"))
        if isAppBundle { model.selfCheckInputs = { await SelfCheck.inputs() } }
        model.useCaptures(in: support.appendingPathComponent("detonation", isDirectory: true))
        model.controlSocketPath = ControlClient.defaultPath
        if isAppBundle, let container = WidgetSnapshotStore.containerURL() {
            model.widgetPublisher = WidgetPublisher(directory: container) {
                WidgetCenter.shared.reloadTimelines(ofKind: WidgetSnapshotStore.widgetKind)
            }
        }
        model.listeningScanner = { await ListeningSockets.scan() }
        model.macReader = { sockets in
            let runner = SystemSecurityCommandRunner()
            let open = Set((sockets ?? []).filter { !$0.isLoopback }.map(\.port))
            return (MacSettingsReader.read(sources: SystemMacSettingsSources(runner: runner), openPorts: open),
                    SecurityCheckup.run(runner: runner))
        }
        model.mcpConfigLoader = { MCPConfig.load() }
        model.onAppearanceChanged = { AppAppearance.apply($0) }
    }

    private static func attachFilter(_ filterExtension: NetworkExtensionBackend, failover backend: FailoverBackend,
                                     countries: CountryDatabaseStore, to model: AppModel) {
        model.heldManagedSettings = { await filterExtension.managedSettings() }
        model.neighbourScanner = { await filterExtension.neighbours() }
        model.evidenceFetcher = { await filterExtension.evidence(ids: $0) }
        model.dnsLogReader = { await filterExtension.dnsLog() }
        model.dnsLogClearer = { filterExtension.clearDNSLog() }
        model.layer2Scanner = { await filterExtension.layer2() }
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
        if EmbeddedFilter.isEmbedded { model.reinstallFilter = { filterExtension.reinstall() } }
        Task { [weak model] in
            for await problem in backend.primaryProblems { model?.filterProblem = problem }
        }
        model.onCountryDatabaseChanged = { url in
            countries.load(contentsOf: url)
            filterExtension.setCountryDatabase(url)
        }
    }

    private static func attachCaptureAccess(to model: AppModel) {
        guard EndpointExtension.isEmbedded else { return }
        let endpoint = EndpointExtension(
            report: { [weak model] state in DispatchQueue.main.async { model?.setCaptureAccessState(state) } },
            notices: { [weak model] events in DispatchQueue.main.async { model?.receiveCaptureAccessEvents(events) } },
            dropped: { [weak model] count in DispatchQueue.main.async { model?.setCaptureAccessDropped(count) } },
            lost: { [weak model] count in DispatchQueue.main.async { model?.setCaptureAccessLost(count) } },
            capabilities: { [weak model] states in DispatchQueue.main.async { model?.setEndpointCapabilities(states) } },
            reports: { [weak model] reports in DispatchQueue.main.async { model?.receiveEndpointReports(reports) } },
            applied: { [weak model] config in DispatchQueue.main.async { model?.setCaptureAccessInForce(config) } },
            paused: { [weak model] programs in DispatchQueue.main.async { model?.setPausedPrograms(programs) } })
        model.onCaptureAccessChanged = { endpoint.apply($0) }
        model.onCaptureAccessCommand = { endpoint.command($0) }
    }

    private static func regionHome(in worldMap: WorldMap) -> GeoLocation? {
        guard let code = Locale.current.region?.identifier, let country = worldMap.country(code: code) else { return nil }
        let middle = country.labelPoint
        return GeoLocation(country: country.name, countryCode: country.code, latitude: middle.latitude, longitude: middle.longitude)
    }

    private static func endUntilQuitRules(of model: AppModel) {
        let quits = NSWorkspace.shared.notificationCenter.notifications(named: NSWorkspace.didTerminateApplicationNotification)
        Task { [weak model] in
            for await quit in quits {
                guard let app = quit.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication else { continue }
                for id in [app.bundleIdentifier, app.executableURL?.path].compactMap(\.self) { model?.appDidQuit(appID: id) }
            }
        }
    }


    private static func attachMacBenchmark(_ url: URL?, to model: AppModel) {
        guard let url, isSealedResource(url) else { return }
        model.macBenchmarkReader = {
            guard let data = try? Data(contentsOf: url), let catalog = try? MacBenchmarkCatalog(data: data) else { return nil }
            return MacBenchmarkRunner.run(catalog, macOS: ProcessInfo.processInfo.operatingSystemVersion.majorVersion,
                                          sources: SystemMacBenchmarkSources())
        }
    }

    private static func isSealedResource(_ url: URL, bundle: Bundle = .main) -> Bool {
        guard bundle.bundleURL.pathExtension == "app" else { return true }
        guard let resources = bundle.resourceURL?.standardizedFileURL.path else { return false }
        return url.standardizedFileURL.path.hasPrefix(resources + "/")
    }

    private static func worldMapFiles(_ files: BundledResources, scale: String) -> [URL] {
        files.files("geojson", in: "Map").filter { $0.lastPathComponent.contains("_\(scale)_") }
    }

    private static func installSuffixes(from files: BundledResources) {
        guard let list = BundledResources.firstRead(files.files("dat", in: "Domains"), { url -> PublicSuffixList? in
            let list = try PublicSuffixList(url: url)
            return list.isEmpty ? nil : list
        }) else { return }
        DomainName.install(publicSuffixList: list)
    }

    private static func installVendorRegistry(from files: BundledResources) {
        guard let url = files.file("oui.tsv", in: "OUI") else { return }
        Task.detached(priority: .utility) {
            if let text = try? String(contentsOf: url, encoding: .utf8) { OuiPrefix.useRegistry(text) }
        }
    }
}

private extension WorldMap {
    var unlessEmpty: WorldMap? { isEmpty ? nil : self }
}

private extension TrackerCatalog {
    var unlessEmpty: TrackerCatalog? { isEmpty ? nil : self }
}
