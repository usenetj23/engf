import AppKit
import UniformTypeIdentifiers

enum SettingsFilePanels {
    static func saveLocation(title: String, name: String, types: [UTType]? = nil) -> URL? {
        let panel = NSSavePanel()
        panel.title = title
        panel.nameFieldStringValue = name
        if let types { panel.allowedContentTypes = types }
        panel.canCreateDirectories = true
        return panel.runVisibly() == .OK ? panel.url : nil
    }

    static func chooseFiles(title: String, types: [UTType]? = nil, several: Bool = false) -> [URL] {
        let panel = NSOpenPanel()
        panel.title = title
        if let types { panel.allowedContentTypes = types }
        panel.allowsMultipleSelection = several
        panel.canChooseDirectories = false
        return panel.runVisibly() == .OK ? panel.urls : []
    }

    static func chooseFile(title: String, types: [UTType]? = nil) -> URL? {
        chooseFiles(title: title, types: types).first
    }
}
