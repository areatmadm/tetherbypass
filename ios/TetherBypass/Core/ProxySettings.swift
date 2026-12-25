import Foundation

/// UserDefaults keys. Because launch arguments land in the volatile argument domain of
/// UserDefaults, `-tb.port 11080 -tb.autostart YES` on the command line overrides the stored
/// values without being persisted.
enum SettingsKey {
    static let port = "tb.port"
    static let forceCellular = "tb.forceCellular"
    static let autostart = "tb.autostart"
    static let bonjour = "tb.bonjour"
    /// Debug only: `-tb.statslog YES` prints the counters to stdout whenever they change.
    static let statsLog = "tb.statslog"
    /// Debug only: `-tb.keepalive NO` runs without the silent-audio keep-alive.
    static let keepAlive = "tb.keepalive"
}

struct ProxySettings: Equatable {
    static let defaultPort: UInt16 = 1080

    var port: UInt16 = ProxySettings.defaultPort
    var forceCellular = true
    var autostart = false
    var advertiseBonjour = true
    var keepAlive = true

    static func load(from defaults: UserDefaults = .standard) -> ProxySettings {
        var settings = ProxySettings()
        let port = defaults.integer(forKey: SettingsKey.port)
        if (1...65535).contains(port) {
            settings.port = UInt16(port)
        }
        if defaults.object(forKey: SettingsKey.forceCellular) != nil {
            settings.forceCellular = defaults.bool(forKey: SettingsKey.forceCellular)
        }
        settings.autostart = defaults.bool(forKey: SettingsKey.autostart)
        if defaults.object(forKey: SettingsKey.bonjour) != nil {
            settings.advertiseBonjour = defaults.bool(forKey: SettingsKey.bonjour)
        }
        if defaults.object(forKey: SettingsKey.keepAlive) != nil {
            settings.keepAlive = defaults.bool(forKey: SettingsKey.keepAlive)
        }
        return settings
    }
}
