import SwiftUI
import ENGFCore

struct MapScreen: View {
    @Environment(AppModel.self) private var model
    @AppStorage("map.range") private var range: TrafficRange = .h24
    @State private var search = ""
    @Environment(\.colorScheme) private var colorScheme
    @AppStorage("map.lines") private var showLines = true
    @AppStorage("map.panel") private var showPanel = true
    @AppStorage("map.cityPromptDismissed") private var cityPromptDismissed = false
    @AppStorage("map.flat") private var isFlat = false
    @AppStorage("map.timeline") private var showTimeline = true
    @AppStorage("map.connectionsPanel") private var showConnections = true
    @State private var dataCache = MapDataCache()
    @State private var replay: MapReplay?

    init(replay: MapReplay? = nil) { _replay = State(initialValue: replay) }

    var body: some View {
        let filter = MapFilter(range: range, search: search)
        let places = dataCache.places(model, filter: filter, part: replay?.part)
        let aggregate = places.aggregate
        let selection = model.settings.showLocations ? currentSelection : MapSelection()
        let rows = dataCache.rows(model, filter: filter, part: replay?.part, selection: selection)

        content(aggregate: aggregate, hasLocations: places.hasLocations, selection: selection, rows: rows)
            .navigationTitle(Route.map.title)
            .navigationSubtitle(subtitle(aggregate))
            .toolbar { toolbar }
            .modifier(DelayedSearch(text: model.searchText, search: $search))
            .columnInspector(isPresented: $showPanel) {
                MapSidePanel(aggregate: aggregate, selectedRows: rows, selection: selection,
                             selectedFallbackName: selection.countryCode.flatMap { model.worldMap.country(code: $0)?.name },
                             onSelect: select, onFocus: focus)
            }
            .onAppear { model.loadDetailedWorldMap() }
            .onChange(of: range) { replay = nil }
            .onChange(of: showTimeline) { if !showTimeline { replay = nil } }
            .focusedSceneValue(\.mapConnectionsPanel, $showConnections)
    }

    private var currentSelection: MapSelection {
        MapSelection(countryCode: model.selectedCountryCode, cityID: model.selectedCountryCode == nil ? nil : model.selectedCityID)
    }

    private func select(_ new: MapSelection) {
        model.selectedCountryCode = new.countryCode
        model.selectedCityID = new.countryCode == nil ? nil : new.cityID
    }

    private func focus(_ code: String) {
        model.filterEverything(byCountry: code, name: countryName(code, in: .empty))
        select(MapSelection(countryCode: code))
    }

    private func countryName(_ code: String, in aggregate: MapAggregate) -> String {
        aggregate.stat(for: code)?.country ?? model.worldMap.country(code: code)?.name ?? code
    }

    @ViewBuilder
    private func content(aggregate: MapAggregate, hasLocations: Bool, selection: MapSelection, rows: [Connection]) -> some View {
        if !model.settings.showLocations {
            ContentUnavailableView {
                Label("Locations are turned off", systemImage: "location.slash")
            } description: {
                Text("eNGF isn’t showing where connections go. Turn locations on to see them on the map.")
            } actions: {
                Button("Turn On Locations") { model.updateSettings(by: .user) { $0.showLocations = true } }
            }
        } else if model.worldMap.isEmpty {
            EmptyState("Map unavailable", systemImage: "map",
                       message: "The bundled world map data could not be loaded, so there is nothing to draw the connections on.")
        } else if !hasLocations && model.viewScope.isActive {
            ContentUnavailableView {
                Label("No matching locations", systemImage: "viewfinder.circle")
            } description: {
                Text("No connection with a known location matches \(model.viewScope.summary) in \(range.title.lowercased()).")
            } actions: {
                Button("Clear Filter") { model.clearViewScope() }
            }
        } else if !hasLocations {
            EmptyState("No locations yet", systemImage: "globe.americas",
                       message: "Destinations appear on the map once connections with a known location are seen in \(range.title.lowercased()).")
        } else {
            MapSplit(showConnections: showConnections) {
                mapCard(aggregate: aggregate, selection: selection)
            } connections: {
                MapConnectionsCard(placeName: placeName(selection, aggregate: aggregate), rows: rows, selection: selection,
                                   onShowInMonitor: showInMonitor, isExpanded: $showConnections)
            }
            .padding(Theme.Spacing.screen)
        }
    }

    private func mapCard(aggregate: MapAggregate, selection: MapSelection) -> some View {
        let home = model.homeLocation.flatMap {
            MapProjection.isValid(latitude: $0.latitude, longitude: $0.longitude) ? GeoPoint(longitude: $0.longitude, latitude: $0.latitude) : nil
        }
        return VStack(spacing: 0) {
            if model.isCountryLevelGeoIP, model.canDownloadCityDatabase, !cityPromptDismissed || model.cityDatabaseActivity != .idle {
                CityDatabasePrompt(onDismiss: { cityPromptDismissed = true })
                Divider()
            }
            ConnectionFilterBar(range: $range, apps: dataCache.locatedApps(model), countries: dataCache.countries(model))
            Divider()
            GlobeMapView(isFlat: $isFlat, aggregate: aggregate, home: home, showLines: showLines, selection: selection,
                         homeMenu: homeMenu, onSelect: select, onFocus: focus,
                         fitToken: "\(model.viewScope.app?.id ?? "")|\(model.viewScope.country?.code ?? "")")
                .overlay(alignment: .topLeading) {
                    MapPath(selection: selection, countryName: { countryName($0, in: aggregate) }, cityName: aggregate.pin(id: selection.cityID)?.placeName,
                            onSelect: select, onFocus: focus)
                        .padding(10)
                }
                .overlay {
                    if aggregate.countries.isEmpty, replay == nil {
                        ContentUnavailableView {
                            Label("No matching connections", systemImage: "line.3.horizontal.decrease.circle")
                        } description: {
                            Text("Nothing matches the current filters.")
                        } actions: {
                            Button("Clear Filters") { clearFilters() }
                        }
                            .padding(Theme.Spacing.l)
                            .background(.regularMaterial, in: RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous))
                    }
                }
            if showTimeline {
                Divider()
                MapTimeline(timeline: dataCache.timeline(model, filter: MapFilter(range: range, search: search)), replay: $replay)
            }
            Divider()
            footer(hasHome: home != nil)
        }
        .background(Theme.cardBackground, in: RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous))
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous).strokeBorder(Theme.hairline, lineWidth: 0.5))
    }

    private func clearFilters() {
        model.clearViewScope()
        model.searchText = ""
        search = ""
        model.monitorFilter = MonitorFilter()
    }

    private var homeMenu: MapHomeMenu {
        MapHomeMenu(isPinned: model.settings.homeLocationSource == .pinned,
                    pin: { model.pinHomeLocation(latitude: $0.latitude, longitude: $0.longitude) },
                    removePin: { model.removePinnedHomeLocation() })
    }

    private func footer(hasHome: Bool) -> some View {
        let look = colorScheme == .dark ? GlobeLook.dark : .light
        return HStack(spacing: Theme.Spacing.l) {
            if hasHome && showLines {
                LegendLine(label: "Allowed", colour: GlobeLook.color(look.allowedLine), dash: [])
                LegendLine(label: "Denied", colour: GlobeLook.color(look.deniedLine), dash: [4, 3])
            }
            Label("Dot size shows connections", systemImage: "circle.fill").labelStyle(LegendLabelStyle())
            if !model.isCountryLevelGeoIP {
                Label("Stacked dots group nearby cities", systemImage: "circle.circle.fill").labelStyle(LegendLabelStyle())
            }
            Spacer(minLength: 0)
            if let db = model.geoDatabase, db.isCityLevel {
                Text("Cities by DB-IP").foregroundStyle(.tertiary)
            }
        }
        .font(.caption)
        .padding(.horizontal, Theme.Spacing.m).padding(.vertical, Theme.Spacing.s)
    }

    private func subtitle(_ aggregate: MapAggregate) -> String {
        let n = aggregate.countries.count
        let time = replay.map { MapReplay.title($0.part.interval, $0.part.resolution, showsDay: $0.part.resolution == .hour) }
        var parts = [time ?? range.title, "\(n) \(n == 1 ? "country" : "countries")"]
        let cities = aggregate.pins.filter(\.hasCity).count
        if cities > 0 { parts.append("\(cities) \(cities == 1 ? "city" : "cities")") }
        if model.monitorFilter.isActive { parts.append(FilterSummary.text(model.monitorFilter)) }
        parts.append("locations are approximate")
        return model.viewScope.subtitle(parts.joined(separator: ", "))
    }

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        ToolbarItem(placement: .primaryAction) { ConnectionFiltersMenu() }
        ToolbarItemGroup(placement: .primaryAction) {
            Toggle(isOn: $showLines) {
                Label("Show connection lines", systemImage: "point.topleft.down.to.point.bottomright.curvepath")
            }
            .toggleStyle(.button)
            .disabled(model.homeLocation == nil)
            .help(model.homeLocation == nil ? "Connection lines need your location. Right-click the map and choose Set My Location Here." : "Show connection lines")

            Toggle(isOn: $showTimeline) { Label("Timeline", systemImage: "clock.arrow.circlepath") }
                .toggleStyle(.button)
                .help(showTimeline ? "Hide Timeline" : "Show Timeline")
                .accessibilityLabel(showTimeline ? "Hide Timeline" : "Show Timeline")

            Toggle(isOn: $showConnections.animation(.smooth(duration: 0.25))) {
                Label("Connections Panel", systemImage: "rectangle.bottomthird.inset.filled")
            }
            .toggleStyle(.button)
            .help(showConnections ? "Hide Connections Panel" : "Show Connections Panel")
            .accessibilityLabel(showConnections ? "Hide Connections Panel" : "Show Connections Panel")

            Toggle(isOn: $showPanel) { Label("Places Panel", systemImage: "sidebar.trailing") }
                .toggleStyle(.button)
                .keyboardShortcut("i", modifiers: [.command, .option])
                .help(showPanel ? "Hide Places Panel" : "Show Places Panel")
                .accessibilityLabel(showPanel ? "Hide Places Panel" : "Show Places Panel")
        }
    }

    private func placeName(_ selection: MapSelection, aggregate: MapAggregate) -> String? {
        guard let code = selection.countryCode else { return nil }
        let country = aggregate.stat(for: code)?.country ?? model.worldMap.country(code: code)?.name ?? code
        if let city = aggregate.pin(id: selection.cityID) { return "\(city.placeName), \(country)" }
        return country
    }

    private func showInMonitor(_ c: Connection) {
        let age = Date().timeIntervalSince(c.lastSeen)
        if age > model.monitorRange.duration {
            let needed = TrafficRange.allCases.first { $0.duration >= age } ?? .m12
            model.monitorRange = needed
        }
        model.showInMonitor(c)
    }
}

private struct LegendLine: View {
    let label: String
    let colour: Color
    let dash: [CGFloat]
    var body: some View {
        HStack(spacing: 6) {
            Path { $0.move(to: CGPoint(x: 1, y: 3)); $0.addLine(to: CGPoint(x: 21, y: 3)) }
                .stroke(colour, style: StrokeStyle(lineWidth: 2, lineCap: .round, dash: dash))
                .frame(width: 22, height: 6)
                .accessibilityHidden(true)
            Text(label).foregroundStyle(.secondary)
        }
    }
}

private struct LegendLabelStyle: LabelStyle {
    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: 6) {
            configuration.icon.font(.system(size: 7)).foregroundStyle(Theme.accent)
            configuration.title.foregroundStyle(.secondary)
        }
    }
}


private struct MapSplit<MapCard: View, Connections: View>: View {
    let showConnections: Bool
    @ViewBuilder let map: MapCard
    @ViewBuilder let connections: Connections
    @AppStorage("map.connectionsHeight") private var connectionsHeight: Double = 240
    @State private var resizeStart: Double?

    var body: some View {
        GeometryReader { geo in
            let height = clampedConnectionsHeight(in: geo.size.height)
            VStack(spacing: 0) {
                map.frame(maxHeight: .infinity)
                if showConnections {
                    resizeHandle(total: geo.size.height)
                } else {
                    Spacer().frame(height: Theme.Spacing.m)
                }
                connections.frame(height: showConnections ? height : nil)
            }
        }
    }

    private static var minMapHeight: Double { 240 }
    private static var minConnectionsHeight: Double { 150 }

    private func clampedConnectionsHeight(in total: CGFloat) -> CGFloat {
        let available = Double(total) - Self.minMapHeight - Double(Theme.Spacing.m)
        return CGFloat(max(Self.minConnectionsHeight, min(connectionsHeight, available)))
    }

    private func resizeHandle(total: CGFloat) -> some View {
        Capsule()
            .fill(Color.secondary.opacity(resizeStart == nil ? 0.35 : 0.7))
            .frame(width: 36, height: 4)
            .frame(maxWidth: .infinity)
            .frame(height: Theme.Spacing.m)
            .contentShape(Rectangle())
            .pointerStyle(.rowResize)
            .gesture(DragGesture(minimumDistance: 1, coordinateSpace: .global)
                .onChanged { value in
                    let start = resizeStart ?? Double(clampedConnectionsHeight(in: total))
                    resizeStart = start
                    let maximum = Double(total) - Self.minMapHeight - Double(Theme.Spacing.m)
                    connectionsHeight = min(max(start - value.translation.height, Self.minConnectionsHeight), max(maximum, Self.minConnectionsHeight))
                }
                .onEnded { _ in resizeStart = nil })
            .help("Drag to resize the connections panel")
            .accessibilityHidden(true)
    }
}

#Preview("Map") { MapScreen().environment(AppModel.preview).frame(width: 1100, height: 700) }

extension FocusedValues {
    @Entry public var mapConnectionsPanel: Binding<Bool>?
}

public struct MapCommands: Commands {
    @FocusedBinding(\.mapConnectionsPanel) private var showConnections

    public init() {}

    public var body: some Commands {
        CommandGroup(after: .sidebar) {
            Button(showConnections == true ? "Hide Connections Panel" : "Show Connections Panel") {
                withAnimation(.smooth(duration: 0.25)) { showConnections?.toggle() }
            }
            .keyboardShortcut("y", modifiers: [.command, .shift])
            .disabled(showConnections == nil)
        }
    }
}
