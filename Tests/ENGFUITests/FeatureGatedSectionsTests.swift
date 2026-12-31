import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Sections shown by what is turned on") struct FeatureGatedSectionsTests {
    @Test func routingAndInspectionCategoriesFollowTheirFeature() {
        var features = FeatureAvailability()
        #expect(!LogCategory.routing.isShown(features: features))
        #expect(!LogCategory.inspection.isShown(features: features))
        for category in LogCategory.allCases where category != .routing && category != .inspection {
            #expect(category.isShown(features: features), "\(category)")
        }
        features.routing = true
        features.inspection = true
        #expect(LogCategory.allCases.allSatisfy { $0.isShown(features: features) })
    }

    @Test func theOpenCategoryStaysListed() {
        let features = FeatureAvailability()
        #expect(!LogCategory.listed(features: features, current: nil).contains(.routing))
        #expect(LogCategory.listed(features: features, current: .routing).contains(.routing))
        #expect(LogCategory.listed(features: features, current: .all) == LogCategory.allCases.filter { $0 != .routing && $0 != .inspection })
    }

    @Test func dataPanesAppearOnlyWithData() {
        typealias Pane = LocalServicesScreen.Pane
        #expect(Pane.offered(hasModels: false, hasServers: false, hasAIConnections: false, current: .listening) == [.listening, .sockets])
        #expect(Pane.offered(hasModels: false, hasServers: true, hasAIConnections: false, current: .listening) == [.listening, .sockets, .mcp])
        #expect(Pane.offered(hasModels: false, hasServers: false, hasAIConnections: true, current: .sockets) == [.listening, .sockets, .ai])
        #expect(Pane.offered(hasModels: true, hasServers: false, hasAIConnections: false, current: .listening) == [.listening, .sockets, .models])
        #expect(Pane.offered(hasModels: false, hasServers: false, hasAIConnections: false, current: .ai) == [.listening, .sockets, .ai])
    }

    @Test func aPaneThatLostItsDataFallsBackToListening() {
        typealias Pane = LocalServicesScreen.Pane
        #expect(Pane.mcp.kept(hasModels: false, hasServers: false, hasAIConnections: true) == .listening)
        #expect(Pane.ai.kept(hasModels: false, hasServers: true, hasAIConnections: false) == .listening)
        #expect(Pane.mcp.kept(hasModels: false, hasServers: true, hasAIConnections: false) == .mcp)
        #expect(Pane.models.kept(hasModels: false, hasServers: true, hasAIConnections: true) == .listening)
        #expect(Pane.models.kept(hasModels: true, hasServers: false, hasAIConnections: false) == .models)
        #expect(Pane.sockets.kept(hasModels: false, hasServers: false, hasAIConnections: false) == .sockets)
    }

    @Test func logColumnsNeedTheirFeature() throws {
        let model = AppModel(store: try Store(location: .memory))
        model.updateSettings(by: .user) { $0.showLocations = false }
        let available = Set(LogColumns(model: model).all.filter(\.isAvailable).map(\.id))
        #expect(!available.contains("country") && !available.contains("reputation"))
        #expect(available.contains("owner") == model.features.owner)
        model.updateSettings(by: .user) { $0.showLocations = true }
        #expect(LogColumns(model: model).all.contains { $0.id == "country" && $0.isAvailable })
    }
}
