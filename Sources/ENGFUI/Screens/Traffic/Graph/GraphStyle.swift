import ENGFCore
import SwiftUI

enum DeviceGroup: String, CaseIterable {
    case network, computers, phones, media, home, servers, printers, controllers, other, multicast

    init(_ kind: DeviceKind) {
        self = switch kind {
        case .router, .networkSwitch: .network
        case .laptop, .desktop, .board: .computers
        case .server, .storage: .servers
        case .phone, .tablet, .watch: .phones
        case .television, .speaker, .console: .media
        case .printer, .camera: .printers
        case .light, .home: .home
        case .controller: .controllers
        case .unknown: .other
        }
    }

    var title: String {
        switch self {
        case .network: "Network"; case .computers: "Computers"; case .servers: "NAS and Servers"; case .phones: "Phones and Tablets"
        case .media: "TV and Media"; case .printers: "Printers and Cameras"; case .home: "Smart Home"; case .controllers: "Controllers"
        case .other: "Other"; case .multicast: "Multicast"
        }
    }

    var symbol: String {
        switch self {
        case .network: "wifi.router"; case .computers: "laptopcomputer"; case .servers: "externaldrive"; case .phones: "iphone"
        case .media: "tv"; case .printers: "printer"; case .home: "lightbulb"; case .controllers: "gearshape.2"
        case .other: "questionmark.circle"; case .multicast: "dot.radiowaves.left.and.right"
        }
    }

    var color: Color {
        switch self {
        case .network: .blue; case .computers: .indigo; case .servers: .orange; case .phones: .teal; case .media: .purple
        case .printers: .brown; case .home: .yellow; case .controllers: .mint; case .other, .multicast: .gray
        }
    }
}

extension DeviceKind {
    var symbol: String {
        switch self {
        case .unknown: "network"; case .router: "wifi.router.fill"; case .networkSwitch: "point.3.filled.connected.trianglepath.dotted"
        case .laptop: "laptopcomputer"; case .desktop: "desktopcomputer"; case .server: "server.rack"; case .storage: "externaldrive.fill"
        case .phone: "iphone"; case .tablet: "ipad"; case .watch: "applewatch"; case .television: "tv.fill"; case .speaker: "hifispeaker.fill"
        case .console: "gamecontroller.fill"; case .printer: "printer.fill"; case .camera: "web.camera.fill"; case .light: "lightbulb.fill"
        case .home: "house.fill"; case .controller: "gearshape.2.fill"; case .board: "cpu"
        }
    }
}

extension TrafficCategory {
    var title: String {
        switch self {
        case .safe: "Web and Other"; case .tracking: "Tracking"; case .cdn: "CDN"; case .dns: "DNS"; case .admin: "Admin"; case .unknown: "Unknown"
        }
    }

    var symbol: String {
        switch self {
        case .safe: "lock.fill"; case .tracking: "eye.fill"; case .cdn: "square.stack.3d.up.fill"; case .dns: "character.book.closed.fill"
        case .admin: "terminal.fill"; case .unknown: "questionmark"
        }
    }

    var color: Color {
        switch self {
        case .safe: Theme.allowed; case .tracking: Color(hex: "#f59e0b"); case .cdn: Color(hex: "#6366f1"); case .dns: Color(hex: "#38bdf8")
        case .admin: Color(hex: "#fb923c"); case .unknown: Color(hex: "#94a3b8")
        }
    }
}
