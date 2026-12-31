import ENGFRust
import Foundation

public final class Relay {
    public enum Target: UInt8, Sendable { case direct, interface, proxy, otherServer }

    public enum Part: UInt8, Sendable { case start, up, down, batch, arrival, held, grace, ready }

    public enum Verdict: UInt8, Sendable {
        case admitted
        case refused
        case gone
        case moved
        case stale
    }

    public struct Place: Sendable, Hashable {
        public let link: UInt64
        public let to: UInt32
        public init(link: UInt64, to: UInt32) { (self.link, self.to) = (link, to) }
    }

    public enum Event: Sendable, Hashable {
        case turn(Part, Place), woke(Part, Place)
        case judged(Verdict), looked(isOther: Bool), fallback(isDirect: Bool)
        case preparing(Place), waiting(Place, isRefusal: Bool), ready(Place), failed(Place), pathMoved(Place)
        case changed(isRouteKept: Bool)
        case opened(isOK: Bool)
        case appRead(bytes: Int), sent(isOK: Bool)
        case serverRead(bytes: Int, isLast: Bool, isFailed: Bool), written(isOK: Bool)
        case datagramSent
        case arrived(Place, bytes: Int?), delivered(Place, isOK: Bool), heldDelivered(isOK: Bool)
        case ended
    }

    public enum End: UInt8, Sendable {
        case quiet
        case unreachable, lost
        case refused
        case stale
    }

    public enum Step: Sendable, Hashable {
        case takeTurn(Part, Place), pause(TimeInterval, Part, Place)
        case judge(Place, path: RoutingTable.DatagramPath, isRouted: Bool, isActive: Bool), look(UInt32), askFallback(UInt32)
        case connect(Place, sharesPort: Bool)
        case close(Place, isRefused: Bool, dropsHeld: Bool)
        case goDirect(isRefused: Bool)
        case report(Place), keepPort(Place), open(Place)
        case readApp, readServer(upTo: Int), sendChunk(Place), endSending(Place), writeChunk, endWriting
        case readDatagrams
        case sendDatagram(Int, Place), tooMany
        case receive(Place), hold(Place), deliver(Place), deliverHeld(Int)
        case finish(End, isRefused: Bool)
    }

    private let relay: OpaquePointer?

    public init(isTCP: Bool, target: Target, fallsBack: Bool, limit: SpeedLimit?, limiter: SpeedLimiter) {
        var app = limit?.sharedKey ?? ""
        relay = app.withUTF8 {
            var setup = EngfRelaySetup(is_tcp: isTCP, falls_back: fallsBack, target: target.rawValue, down: Int64(limit?.downBytesPerSecond ?? 0),
                                       up: Int64(limit?.upBytesPerSecond ?? 0), app: $0.baseAddress, app_length: $0.count)
            return engf_relay_new(&setup, limiter.limiter)
        }
    }

    deinit { engf_relay_free(relay) }

    public static var uptime: TimeInterval { Double(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)) / 1_000_000_000 }

    private static func now(_ change: UInt64, _ time: TimeInterval) -> EngfRelayNow { EngfRelayNow(time: time, change: change) }

    public func tell(_ event: Event, change: UInt64, at time: TimeInterval = Relay.uptime) {
        engf_relay_tell(relay, Self.written(event), Self.now(change, time))
    }

    public func readOut(to: [UInt32], bytes: [Int64], change: UInt64, at time: TimeInterval = Relay.uptime) {
        engf_relay_read_out(relay, to, bytes, min(to.count, bytes.count), Self.now(change, time))
    }

    public func knows(_ to: UInt32) -> Bool { engf_relay_knows(relay, to) }

    public func next(change: UInt64, at time: TimeInterval = Relay.uptime) -> Step? {
        let op = engf_relay_next(relay, Self.now(change, time))
        let place = Place(link: op.link, to: op.to), part = Part(rawValue: op.part) ?? .start
        return switch op.kind {
        case 0: nil
        case 1: .takeTurn(part, place)
        case 2: .pause(op.seconds, part, place)
        case 3: .judge(place, path: RoutingTable.DatagramPath(rawValue: op.leads) ?? .itself, isRouted: op.is_routed, isActive: op.flag)
        case 4: .look(op.to)
        case 5: .askFallback(op.to)
        case 6: .connect(place, sharesPort: op.flag)
        case 7: .close(place, isRefused: op.flag, dropsHeld: op.count != 0)
        case 8: .goDirect(isRefused: op.flag)
        case 9: .report(place)
        case 10: .keepPort(place)
        case 11: .open(place)
        case 12: .readApp
        case 13: .readServer(upTo: Int(op.count))
        case 14: .sendChunk(place)
        case 15: .endSending(place)
        case 16: .writeChunk
        case 17: .endWriting
        case 18: .readDatagrams
        case 19: .sendDatagram(Int(op.count), place)
        case 20: .tooMany
        case 21: .receive(place)
        case 22: .hold(place)
        case 23: .deliver(place)
        case 24: .deliverHeld(Int(op.count))
        default: .finish(End(rawValue: op.part) ?? .refused, isRefused: op.flag)
        }
    }

    private static func written(_ event: Event) -> EngfRelayEvent {
        func of(_ kind: UInt8, _ place: Place = Place(link: 0, to: 0), detail: UInt8 = 0, flag: Bool = false, other: Bool = false, bytes: Int = 0) -> EngfRelayEvent {
            EngfRelayEvent(link: place.link, bytes: Int64(bytes), to: place.to, kind: kind, detail: detail, flag: flag, other: other)
        }
        return switch event {
        case .turn(let part, let place): of(0, place, detail: part.rawValue)
        case .woke(let part, let place): of(1, place, detail: part.rawValue)
        case .judged(let verdict): of(2, detail: verdict.rawValue)
        case .looked(let isOther): of(3, flag: isOther)
        case .fallback(let isDirect): of(4, flag: isDirect)
        case .preparing(let place): of(5, place)
        case .waiting(let place, let isRefusal): of(6, place, flag: isRefusal)
        case .ready(let place): of(7, place)
        case .failed(let place): of(8, place)
        case .pathMoved(let place): of(9, place)
        case .changed(let isRouteKept): of(10, flag: isRouteKept)
        case .opened(let isOK): of(11, flag: isOK)
        case .appRead(let bytes): of(12, bytes: bytes)
        case .sent(let isOK): of(13, flag: isOK)
        case .serverRead(let bytes, let isLast, let isFailed): of(14, flag: isLast, other: isFailed, bytes: bytes)
        case .written(let isOK): of(15, flag: isOK)
        case .datagramSent: of(16)
        case .arrived(let place, let bytes): of(17, place, bytes: bytes ?? -1)
        case .delivered(let place, let isOK): of(18, place, flag: isOK)
        case .heldDelivered(let isOK): of(19, flag: isOK)
        case .ended: of(255)
        }
    }
}
