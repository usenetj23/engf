import Foundation

public enum CaptureAccessCommand: Sendable, Hashable {
    case apply
    case remove
}

public enum CaptureAccessState: Sendable, Hashable {
    case off
    case unavailable(String)
    case installing
    case needsApproval
    case needsRestart
    case connecting
    case needsFullDiskAccess
    case active
    case removing
    case policyRejected(String)
    case leftInstalled(applying: Bool)
    case connectedElsewhere
    case failed(String)

    public init(client: EndpointClientState) {
        switch client {
        case .starting: self = .connecting
        case .running: self = .active
        case .needsFullDiskAccess: self = .needsFullDiskAccess
        case .notEntitled: self = .failed("The extension is not entitled to use Endpoint Security")
        case .notPrivileged: self = .failed("The extension does not run as root")
        case .tooManyClients: self = .failed("Endpoint Security has too many clients")
        case .failed: self = .failed("Endpoint Security did not start")
        }
    }

    public var isActive: Bool { self == .active }

    public var offersRemoval: Bool {
        switch self {
        case .leftInstalled, .failed: true
        default: false
        }
    }

    public var text: String {
        switch self {
        case .off: "Off"
        case .unavailable(let reason): reason
        case .installing: "Installing the extension"
        case .needsApproval: "Allow the extension in System Settings, General, Login Items and Extensions"
        case .needsRestart: "Restart your Mac to finish installing the extension"
        case .connecting: "Connecting to the extension"
        case .needsFullDiskAccess: "Give the extension Full Disk Access in System Settings, Privacy and Security"
        case .active: "Active"
        case .removing: "Removing the extension"
        case .policyRejected(let reason): "The previous policy is still in force: \(reason)"
        case .leftInstalled(let applying):
            applying ? "The extension is still installed and applies its last policy" : "The extension is still installed"
        case .connectedElsewhere: "Another user's eNGF is connected to the extension"
        case .failed(let reason): reason
        }
    }
}
