import Foundation

extension Store {
    public func save(settingsWithoutMovedKeys settings: AppSettings) throws {
        try setSettings([StoreKey.appSettings: String(decoding: try encoder.encode(settings), as: UTF8.self), StoreKey.keysCleanup: "1"])
    }
}
