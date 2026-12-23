import ENGFCore
import Foundation
import SwiftUI
import Testing
@testable import ENGFUI

@MainActor
@Suite("Chart shapes") struct ChartShapeTests {
    static let sources = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("../../Sources/ENGFUI").standardizedFileURL

    @Test func noViewDrawsWithSwiftChartsOrACanvas() throws {
        let files = (FileManager.default.enumerator(at: Self.sources, includingPropertiesForKeys: nil)?.allObjects as? [URL] ?? []).filter { $0.pathExtension == "swift" }
        #expect(files.count > 100)
        var found: [String] = []
        for file in files {
            let code = try String(contentsOf: file, encoding: .utf8).components(separatedBy: "\n").filter { !$0.trimmingCharacters(in: .whitespaces).hasPrefix("//") }
            for line in code where line.contains("import Charts") || line.contains("Canvas {") || line.contains("Canvas(") && !line.contains("GraphCanvas(") {
                found.append("\(file.lastPathComponent): \(line.trimmingCharacters(in: .whitespaces))")
            }
        }
        #expect(found.isEmpty, "\(found)")
    }

    @Test func aLinePlotStartsAtZeroAndEndsAtARoundValue() {
        let plot = LineChartPlot(series: [.init(id: "a", title: "A", color: .blue, values: [(x: 10, y: 4), (x: 20, y: 37), (x: 30, y: -1)])],
                                 marks: { range in [(at: range.lowerBound, text: "start"), (at: 25, text: "25"), (at: 99, text: "outside")] }, format: { "\(Int($0))" })
        #expect(plot.top == 40)
        #expect(plot.amounts.map(\.text) == ["0", "10", "20", "30", "40"])
        #expect(plot.layers[0].points == [ChartPoint(x: 0, y: 0.1), ChartPoint(x: 0.5, y: 37.0 / 40), ChartPoint(x: 1, y: 0)])
        #expect(plot.marks.map(\.text) == ["start", "25"])
        #expect(plot.marks.map(\.share) == [0, 0.75])
    }

    @Test func anEmptyLinePlotHasAScaleAndNoLines() {
        let plot = LineChartPlot(series: [], marks: { _ in [] }, format: { "\($0)" })
        #expect(plot.layers.isEmpty)
        #expect(plot.top == 1)
        #expect(plot.domain.upperBound > plot.domain.lowerBound)
    }

    @Test func aStraightCurveGoesThroughEachPoint() {
        let points = [ChartPoint(x: 0, y: 0), ChartPoint(x: 0.5, y: 1), ChartPoint(x: 1, y: 0)]
        let box = ChartCurve(points: points, isFilled: false, isStraight: true).path(in: CGRect(x: 0, y: 0, width: 100, height: 52)).boundingRect
        #expect(box == CGRect(x: 0, y: 1, width: 100, height: 50))
    }

    @Test func pingMarksAreRoundSecondsAndAmountsAreMilliseconds() {
        let target = PingTarget(role: .gateway, address: "192.168.1.1")
        var series = PingSeries(target: target)
        series.points = (0..<45).map { ($0, $0 == 3 ? nil : 12.5) }
        let plot = PingChart.plot([series])
        #expect(plot.layers[0].points.count == 44)
        #expect(plot.marks.map(\.text) == ["0 s", "10 s", "20 s", "30 s", "40 s"])
        #expect(plot.amounts.last?.text == "15 ms")
    }

    @Test func pingMarksAreWholeSecondsWithinTheWindow() {
        func texts(_ range: ClosedRange<Double>) -> [String] { PingChart.secondMarks(range).map(\.text) }
        #expect(texts(0...1) == ["0 s", "1 s"])
        #expect(texts(0...10) == ["0 s", "2 s", "4 s", "6 s", "8 s", "10 s"])
        #expect(PingChart.secondMarks(0...10).map(\.at) == [0, 2, 4, 6, 8, 10])
        #expect(texts(1_200...1_799) == ["20:00", "22:00", "24:00", "26:00", "28:00"])
        #expect(texts(5_000...5_599) == ["84:00", "86:00", "88:00", "90:00", "92:00"])
        #expect(texts(55...62) == ["0:56", "0:58", "1:00", "1:02"])
        for range in [0.0...1, 0...10, 1_200...1_799, 5_000...5_599, 3...3.5] {
            let marks = PingChart.secondMarks(range)
            #expect(marks.allSatisfy { range.contains($0.at) && $0.at == $0.at.rounded() }, "\(range)")
            #expect(Set(marks.map(\.text)).count == marks.count, "\(range)")
        }
    }

    @Test func aLowChartNamesFewAmounts() {
        let start = Date(timeIntervalSinceReferenceDate: 790_000_000)
        let plot = CaptureTimelineChart.plot((0..<60).map { CaptureTimelineChart.Bucket(start: start.addingTimeInterval(Double($0) / 2), bytes: 1_000 + $0 * 2_000) })
        #expect((2...4).contains(plot.amounts.count))
        #expect(Calendar.current.timeMarks(in: DateInterval(start: start, duration: 10), withSeconds: true).count <= 6)
    }

    @Test func aSingleValueIsADot() {
        let box = ChartCurve(points: [ChartPoint(x: 0.5, y: 0.5)], isFilled: false).path(in: CGRect(x: 0, y: 0, width: 100, height: 52)).boundingRect
        #expect(box == CGRect(x: 48.5, y: 24.5, width: 3, height: 3))
        #expect(ChartCurve(points: [ChartPoint(x: 0.5, y: 0.5)], isFilled: true).path(in: CGRect(x: 0, y: 0, width: 100, height: 52)).isEmpty)
    }

    @Test func panningLeavesTheGraphPictureAlone() {
        let scene = GraphScene.make(ChartShapeSnapshotTests.graphInput(), .init(mode: .all))
        let size = CGSize(width: 900, height: 620), drawing = GraphDrawing()
        let geometry = drawing.geometry(of: scene, size: size)
        func picture(zoom: CGFloat) -> GraphPicture {
            GraphPicture(scene: scene, geometry: geometry, size: size, zoom: zoom, selection: nil, insets: EdgeInsets(), isDark: false, drawing: drawing)
        }
        let first = picture(zoom: 1), second = picture(zoom: 1)
        #expect(first == second)
        #expect(picture(zoom: 1) != picture(zoom: 1.25))
        let panned = GraphViewport().panned(by: CGSize(width: 40, height: -15))
        let place = geometry.nodes[0].at
        let moved = panned.screenPoint(for: place, center: geometry.center), still = GraphViewport(zoom: panned.zoom).screenPoint(for: place, center: geometry.center)
        #expect(moved == CGPoint(x: still.x + 40, y: still.y - 15))
    }

    @Test func aShortCaptureIsMarkedInSeconds() {
        let start = Date(timeIntervalSinceReferenceDate: 790_000_000)
        let timeline = (0..<60).map { CaptureTimelineChart.Bucket(start: start.addingTimeInterval(Double($0) / 2), bytes: 1_000) }
        let plot = CaptureTimelineChart.plot(timeline)
        #expect(plot.marks.count == 6)
        #expect(plot.marks.allSatisfy { $0.text.filter { $0 == ":" }.count == 2 })
        #expect(Calendar.current.timeMarks(in: DateInterval(start: start, duration: 30)).allSatisfy { Calendar.current.component(.second, from: $0.at) == 0 })
    }

    @Test func globeNamesNeverOverlapAndStayInView() {
        let groups = ChartShapeSnapshotTests.globeGroups()
        var camera = GlobeCamera()
        camera.longitude = 5; camera.latitude = 35; camera.zoom = 1.6
        let size = CGSize(width: 720, height: 480)
        let labels = GlobeLabels.labels(camera: camera, size: size, groups: groups, home: GeoPoint(longitude: 13.4, latitude: 52.5), selection: MapSelection(),
                                        measure: GlobeLabelSizes().size(of:isBold:))
        #expect(labels.first?.text == "You")
        #expect(labels.count >= 5)
        for (index, label) in labels.enumerated() {
            #expect(CGRect(origin: .zero, size: size).contains(label.rect) || label.id == "home")
            #expect(!labels.dropFirst(index + 1).contains { $0.rect.intersects(label.rect) }, "\(label.text)")
        }
        let selected = GlobeLabels.labels(camera: camera, size: size, groups: groups, home: nil, selection: MapSelection(countryCode: "IE"),
                                          measure: GlobeLabelSizes().size(of:isBold:))
        #expect(selected.map(\.text) == ["Dublin"])
        #expect(selected.allSatisfy { $0.isBold })
    }

    @Test func graphCaptionsAreCenteredOrBesideTheirPoint() {
        let image = Image(systemName: "circle")
        let parts = [(image: image, size: CGSize(width: 40, height: 14)), (image: image, size: CGSize(width: 60, height: 12))]
        let centered = GraphCaption(.init(lines: [], at: CGPoint(x: 100, y: 50)), parts: parts, id: 0)
        #expect(centered.box == CGRect(x: 70, y: 43, width: 60, height: 26))
        #expect(centered.ground == CGRect(x: 64, y: 42, width: 72, height: 28))
        let left = GraphCaption(.init(lines: [], at: CGPoint(x: 100, y: 50), side: -1, symbol: "star"), parts: parts, id: 1)
        #expect(left.box.maxX == 100)
        #expect(left.box.width == 60 + GraphCaption.symbolRoom)
        #expect(left.ground == nil)
    }

    @Test func onlyTheSelectionKeepsItsStrength() throws {
        let scene = GraphScene.make(ChartShapeSnapshotTests.graphInput(), .init(mode: .all))
        let geometry = GraphGeometry(scene, size: CGSize(width: 900, height: 620))
        #expect(GraphEmphasis.lit(geometry, selection: nil).allSatisfy { $0 })
        let group = try #require(scene.groups.first)
        let lit = GraphEmphasis.lit(geometry, selection: .group(group.id))
        #expect(lit.contains(true) && lit.contains(false))
        #expect(zip(geometry.nodes, lit).allSatisfy { $0.1 == (geometry.groups[$0.0.group].group.id == group.id) })
    }
}
