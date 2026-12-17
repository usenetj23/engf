import ENGFRust

public enum DeviceKind: UInt32, Sendable, CaseIterable {
    case unknown, router, networkSwitch, laptop, desktop, server, storage, phone, tablet, watch, television, speaker, console, printer, camera, light,
         home, controller, board

    public init(type: String, name: String, model: String, system: String, vendor: String) {
        let text = [type, name, model, system, vendor].map { $0.replacing("\n", with: " ") }.joined(separator: "\n")
        let bytes = Array(text.utf8)
        self = DeviceKind(rawValue: engf_device_kind(bytes, bytes.count)) ?? .unknown
    }
}
