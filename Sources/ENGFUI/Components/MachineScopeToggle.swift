import SwiftUI

struct MachineScopeToggle: View {
    @Environment(AppModel.self) private var model
    let machineID: String?
    let change: (String?) -> Void

    var body: some View {
        Toggle(tr("Only on this Mac"), isOn: Binding(get: { machineID != nil },
                                                  set: { change($0 ? model.settings.ruleSyncID : nil) }))
        if !model.isHere(machineID) {
            TagLabel(tr("For another Mac"), tone: .warning)
        }
    }
}
