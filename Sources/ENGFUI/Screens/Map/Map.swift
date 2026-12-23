import ENGFCore
import SwiftUI

struct MapScreen: View {
    @Environment(AppModel.self) private var model
    @AppStorage("map.range") private var range = TrafficRange.h24
    @AppStorage("map.flat") private var isFlat: Bool = false
    @AppStorage("map.lines") private var showLines: Bool = true
    @AppStorage("map.timeline") private var showTimeline: Bool = true
    @AppStorage("map.panel") private var showPanel: Bool = true
    @AppStorage("map.connectionsPanel") private var showConnections: Bool = true
    @AppStorage("map.cityPromptDismissed") private var cityPromptDismissed: Bool = false
    @State private var search = ""
    @State private var dataCache = MapDataCache()
    @State private var replay: MapReplay?

    init(replay: MapReplay? = nil) { _replay = State(initialValue: replay) }

    private var filter: MapFilter { MapFilter(range: range, search: search) }

    private var selection: MapSelection {
        guard model.settings.showLocations, let code = model.selectedCountryCode else { return MapSelection() }
        return MapSelection(countryCode: code, cityID: model.selectedCityID)
    }

    var body: some View {
        let places = dataCache.places(model, filter: filter, part: replay?.part)
        let selection = self.selection
        let rows = dataCache.rows(model, filter: filter, part: replay?.part, selection: selection)
        Group {
            if let reason = emptiness(hasLocations: places.hasLocations) {
                explanation(reason)
            } else {
                MapSplit(showConnections: showConnections) {
                    mapCard(places.aggregate, selection: selection)
                } connections: {
                    MapConnectionsCard(placeName: placeName(selection, in: places.aggregate), selection: selection, rows: rows,
                                       isExpanded: $showConnections, onShowInMonitor: showInMonitor)
                }
            }
        }
        .toolbar { toolbar }
        .navigationTitle(Route.map.title).navigationSubtitle(subtitle(for: places.aggregate))
        .modifier(DelayedSearch(text: model.searchText, search: $search))
        .columnInspector(isPresented: $showPanel) {
            MapPlacesPanel(aggregate: places.aggregate, selection: selection, selectedRows: rows,
                           fallbackName: selection.countryCode.flatMap { model.worldMap.country(code: $0)?.name },
                           onSelect: select, onFocus: focus)
        }
        .onAppear(perform: model.loadDetailedWorldMap)
        .onChange(of: range) { replay = nil }
        .onChange(of: showTimeline) { if !showTimeline { replay = nil } }
        .focusedSceneValue(\.mapConnectionsPanelOpen, $showConnections)
    }


    private func select(_ new: MapSelection) {
        (model.selectedCountryCode, model.selectedCityID) = (new.countryCode, new.countryCode == nil ? nil : new.cityID)
    }

    private func focus(_ code: String) {
        model.filterEverything(byCountry: code, name: countryName(code, in: .empty))
        select(MapSelection(countryCode: code))
    }

    private func countryName(_ code: String, in aggregate: MapAggregate) -> String {
        aggregate.stat(for: code)?.country ?? model.worldMap.country(code: code)?.name ?? code
    }

    private func placeName(_ selection: MapSelection, in aggregate: MapAggregate) -> String? {
        selection.countryCode.map { code in
            let country = countryName(code, in: aggregate)
            return aggregate.pin(id: selection.cityID).map { "\($0.placeName), \(country)" } ?? country
        }
    }

    private func showInMonitor(_ connection: Connection) {
        let age = Date().timeIntervalSince(connection.lastSeen)
        if model.monitorRange.duration < age { model.monitorRange = TrafficRange.allCases.first { $0.duration >= age } ?? .m12 }
        model.showInMonitor(connection)
    }


    private enum Emptiness {
        case locationsOff, noWorldMap, nothingInScope, nothingYet
    }

    private func emptiness(hasLocations: Bool) -> Emptiness? {
        if !model.settings.showLocations { return .locationsOff }
        if model.worldMap.isEmpty { return .noWorldMap }
        if hasLocations { return nil }
        return model.viewScope.isActive ? .nothingInScope : .nothingYet
    }

    @ViewBuilder private func explanation(_ reason: Emptiness) -> some View {
        let period = range.title.lowercased()
        switch reason {
        case .locationsOff:
            Self.unavailable("Locations are turned off", symbol: "location.slash",
                             "eNGF isn’t showing where connections go. Turn locations on to see them on the map.",
                             button: "Turn On Locations") { model.updateSettings(by: .user) { $0.showLocations = true } }
        case .noWorldMap:
            EmptyState("Map unavailable", systemImage: "map", message: "The bundled world map data could not be loaded, so there is nothing to draw the connections on.")
        case .nothingInScope:
            Self.unavailable("No matching locations", symbol: "viewfinder.circle",
                             "No connection with a known location matches \(model.viewScope.summary) in \(period).",
                             button: "Clear Filter", model.clearViewScope)
        case .nothingYet:
            EmptyState("No locations yet", systemImage: "globe.americas", message: "Destinations appear on the map once connections with a known location are seen in \(period).")
        }
    }

    private static func unavailable(_ title: String, symbol: String, _ detail: String, button: String,
                                    _ action: @escaping () -> Void) -> some View {
        ContentUnavailableView { Label(title, systemImage: symbol) } description: { Text(detail) } actions: { Button(button, action: action) }
    }


    private var home: GeoPoint? {
        guard let here = model.homeLocation else { return nil }
        let point = GeoPoint(longitude: here.longitude, latitude: here.latitude)
        return HomeLocation.isValid(point) ? point : nil
    }

    private var offersCityDatabase: Bool {
        guard model.isCountryLevelGeoIP, model.canDownloadCityDatabase else { return false }
        return !cityPromptDismissed || model.cityDatabaseActivity != .idle
    }

    private func mapCard(_ aggregate: MapAggregate, selection: MapSelection) -> some View {
        let home = self.home
        return VStack(spacing: 0) {
            if offersCityDatabase {
                CityDatabaseBar { cityPromptDismissed = true }
                Divider()
            }
            ConnectionFilterBar(range: $range, apps: dataCache.locatedApps(model), countries: dataCache.countries(model))
            Divider()
            GlobeMapView(isFlat: $isFlat, aggregate: aggregate, home: home, showLines: showLines, selection: selection,
                         onSelect: select, onFocus: focus,
                         fitToken: "\(model.viewScope.app?.id ?? "")|\(model.viewScope.country?.code ?? "")")
                .overlay(alignment: .topLeading) {
                    MapPath(selection: selection, countryName: { countryName($0, in: aggregate) }, cityName: aggregate.pin(id: selection.cityID)?.placeName,
                            onSelect: select, onFocus: focus)
                        .padding(Theme.Spacing.floating)
                }
                .overlay {
                    if aggregate.countries.isEmpty && replay == nil { noMatches }
                }
            if showTimeline {
                Divider()
                MapTimeline(timeline: dataCache.timeline(model, filter: filter), replay: $replay)
            }
            Divider()
            MapLegend(showsLines: home != nil && showLines, groupsCities: !model.isCountryLevelGeoIP,
                      creditsDBIP: model.geoDatabase?.isCityLevel == true)
        }
        .mapCardSurface()
    }

    private var noMatches: some View {
        Self.unavailable("No matching connections", symbol: "line.3.horizontal.decrease.circle", "Nothing matches the current filters.",
                         button: "Clear Filters", clearFilters)
            .padding(Theme.Spacing.l).background(.regularMaterial, in: RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous))
    }

    private func clearFilters() {
        model.clearViewScope()
        model.monitorFilter = MonitorFilter()
        model.searchText = ""
        search = ""
    }

    private func subtitle(for aggregate: MapAggregate) -> String {
        func counted(_ n: Int, _ one: String, _ many: String) -> String { "\(n) \(n == 1 ? one : many)" }
        let period = replay.map { MapReplay.title($0.part.interval, $0.part.resolution, showsDay: $0.part.resolution == .hour) } ?? range.title
        let cities = aggregate.pins.count(where: \.hasCity)
        var parts = [period, counted(aggregate.countries.count, "country", "countries")]
        if cities > 0 { parts.append(counted(cities, "city", "cities")) }
        if model.monitorFilter.isActive { parts.append(FilterSummary.text(model.monitorFilter)) }
        return model.viewScope.subtitle((parts + ["locations are approximate"]).joined(separator: ", "))
    }


    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        ToolbarItem(placement: .primaryAction) { ConnectionFiltersMenu() }
        ToolbarItemGroup(placement: .primaryAction) {
            linesToggle
            Self.panelToggle("Timeline", symbol: "clock.arrow.circlepath", isOn: $showTimeline, isShown: showTimeline)
            Self.panelToggle("Connections Panel", symbol: "rectangle.bottomthird.inset.filled",
                             isOn: $showConnections.animation(.smooth(duration: 0.25)), isShown: showConnections)
            Self.panelToggle("Places Panel", symbol: "sidebar.trailing", isOn: $showPanel, isShown: showPanel)
                .keyboardShortcut("i", modifiers: [.command, .option])
        }
    }

    private var linesToggle: some View {
        let hasHome = model.homeLocation != nil
        return Toggle(isOn: $showLines) { Label("Show connection lines", systemImage: "point.topleft.down.to.point.bottomright.curvepath") }
            .toggleStyle(.button)
            .disabled(!hasHome)
            .help(hasHome ? "Show connection lines" : "Connection lines need your location. Right-click the map and choose Set My Location Here.")
    }

    private static func panelToggle(_ title: String, symbol: String, isOn: Binding<Bool>, isShown: Bool) -> some View {
        let action = "\(isShown ? "Hide" : "Show") \(title)"
        return Toggle(isOn: isOn) { Label(title, systemImage: symbol) }.toggleStyle(.button).help(action).accessibilityLabel(action)
    }
}

#Preview("Map") { MapScreen().frame(width: 1100, height: 700).environment(AppModel.preview) }
