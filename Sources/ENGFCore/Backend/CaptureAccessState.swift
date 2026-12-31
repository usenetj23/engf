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
        case .notEntitled: self = .failed(tr("The extension is not entitled to use Endpoint Security"))
        case .notPrivileged: self = .failed(tr("The extension does not run as root"))
        case .tooManyClients: self = .failed(tr("Endpoint Security has too many clients"))
        case .failed: self = .failed(tr("Endpoint Security did not start"))
        }
    }

    public var isActive: Bool { self == .active }

    public var offersRemoval: Bool {
        switch self {
        case .leftInstalled, .failed: true
        default: false
        }
    }

    public static var connectedElsewhereReason: String { stored("Another user's eNGF is connected to the extension") }

    public var text: String {
        switch self {
        case .off: tr("Off")
        case .unavailable(let reason): reason
        case .installing: tr("Installing the extension")
        case .needsApproval: tr("Allow the extension in System Settings, General, Login Items & Extensions")
        case .needsRestart: tr("Restart your Mac to finish installing the extension")
        case .connecting: tr("Connecting to the extension")
        case .needsFullDiskAccess: tr("Give the extension Full Disk Access in System Settings, Privacy & Security")
        case .active: tr("Active")
        case .removing: tr("Removing the extension")
        case .policyRejected(let reason): tr("The previous policy is still in force: \(reason)")
        case .leftInstalled(let applying):
            applying ? tr("The extension is still installed and applies its last policy") : tr("The extension is still installed")
        case .connectedElsewhere: tr("Another user's eNGF is connected to the extension")
        case .failed(let reason): reason
        }
    }
}
