import Foundation

public struct RuleSimulation: Sendable, Equatable {
    public var verdict: Verdict
    public var matching: [Rule]

    public static func run(_ request: ConnectionRequest, configuration: RuleEngine.Configuration, countryLookup: (@Sendable (String) -> String?)? = nil,
                           now: Date = Date()) -> RuleSimulation {
        run(request, engine: RuleEngine(configuration, countryLookup: countryLookup), now: now)
    }

    public static func run(_ request: ConnectionRequest, engine: RuleEngine, now: Date = Date()) -> RuleSimulation {
        RuleSimulation(verdict: engine.evaluate(request, now: now), matching: engine.applicableRules(for: request, now: now))
    }

    public static func server(from text: String) -> (host: String?, ip: String?) {
        let trimmed = text.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty else { return (nil, nil) }
        return IPAddress(trimmed.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))) != nil
            ? (nil, trimmed.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))) : (trimmed, nil)
    }
}
