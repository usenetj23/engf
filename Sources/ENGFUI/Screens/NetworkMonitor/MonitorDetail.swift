import SwiftUI
import ENGFCore

struct MonitorInspector: View {
    @Environment(AppModel.self) private var model
    let vm: MonitorViewModel

    private enum Selection {
        case connection(Connection, MonitorRow.Moved?)
        case listening(ListeningSocket)
        case group(MonitorRow)
        case nothing
    }

    private var selection: Selection {
        if let id = model.selectedConnectionID {
            let row = vm.rowsByID[id]
            if let row, let connection = row.connection { return .connection(connection, row.moved) }
            if let connection = model.connection(id: id) { return .connection(connection, model.movedInMonitor(connection)) }
            if let socket = row?.listening { return .listening(socket) }
        }
        if let id = vm.selectedGroupID, let row = vm.rowsByID[id], row.isGroup { return .group(row) }
        return .nothing
    }

    var body: some View {
        switch selection {
        case .connection(let connection, let moved):
            MonitorConnectionDetail(vm: vm, connection: connection, moved: moved)
        case .listening(let socket):
            Form {
                Section(tr("Listening port")) {
                    LabeledContent(tr("Port"), value: PortServices.display(socket.port, transport: "TCP"))
                    LabeledContent(tr("Address"), value: socket.address == "*" ? tr("All interfaces") : socket.address).textSelection(.enabled)
                }
                ProcessSection(app: socket.app, pid: socket.pid)
            }
            .formStyle(.grouped)
        case .group(let row):
            MonitorGroupDetail(vm: vm, group: row)
        case .nothing:
            ContentUnavailableView(tr("No Selection"), systemImage: "sidebar.trailing",
                                   description: Text(tr("Select a server to see its rule, traffic and process.")))
        }
    }
}
