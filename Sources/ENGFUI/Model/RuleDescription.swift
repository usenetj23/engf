import Foundation
import ENGFCore

nonisolated enum RuleDescription {
    static func instructions(now: Date) -> String {
        """
        You turn a description, in any language, into rules for a firewall on a Mac. Reply with one JSON array of objects and nothing else.
        Use only these fields, and only those the description asks for:
        "action" (required): "allow", "deny" or "ask".
        "app": the application's name as macOS shows it, in its basic form, for example "Slack". Leave it out for every application.
        "appGroup", "hostGroup", "portGroup", "schedule": a name listed under Names in eNGF, exactly as written there.
        "domain": a domain with its subdomains, "host": one exact host name, "address": an IP address or range such as "10.0.0.0/8", \
        "network": "localNetwork". At most one of them; one object per server. Leave them out for every server.
        "port": a number, or text such as "8000-8080". "protocol": "tcp" or "udp".
        "direction": "outgoing" or "incoming", outgoing when left out.
        "countries" or "exceptCountries": a list of two letter country codes.
        "vpn": "required" for only through a VPN.
        "days": such as "mon,tue,wed,thu,fri", and "hours": such as "18:00-00:00", for when the rule applies.
        "lifetime": "1h", "2h", "24h", "1w", "30d", "untilRestart" or "untilLogout", or "until": "2030-01-31 18:00".
        "name": a short name.
        Never guess and never leave out a condition you cannot express: then reply with {"unclear": "a short question to the user"} instead.
        Now it is \(time(now)).
        """
    }

    private static func time(_ now: Date) -> String {
        let format = DateFormatter()
        format.locale = Locale(identifier: "en_US_POSIX")
        format.dateFormat = "EEEE, yyyy-MM-dd HH:mm"
        return format.string(from: now)
    }

    static func facts(_ description: String, names: [(kind: String, name: String)]) -> String {
        let named = names.filter { !$0.name.isEmpty && description.localizedCaseInsensitiveContains($0.name) }
        guard !named.isEmpty else { return description }
        return description + "\n\nNames in eNGF:\n" + named.map { "\($0.kind): \($0.name)" }.joined(separator: "\n")
    }

    private static let fields: Set<String> = [
        "action", "app", "appGroup", "hostGroup", "portGroup", "schedule", "domain", "host", "address", "network", "port", "protocol",
        "direction", "countries", "exceptCountries", "vpn", "days", "hours", "lifetime", "until", "name",
    ]
    private static let limits: Set<String> = ["app", "appGroup", "domain", "host", "address", "network", "hostGroup"]
    private static let maximumRules = 20

    static func rules(in reply: String, application: (String) throws -> String) throws -> String {
        let value = ModelReply.json(in: reply)
        if let question = (value as? [String: Any])?["unclear"] as? String {
            throw RulePaste.Failure(tr("The model asks: \(String(question.prefix(300)))"))
        }
        let objects = value as? [[String: Any]] ?? (value as? [String: Any]).map { [$0] } ?? []
        guard !objects.isEmpty, objects.count <= maximumRules else { throw RulePaste.Failure(tr("The model wrote no rules. Try other words.")) }
        let rules = try objects.map { object in
            if let other = object.keys.filter({ !fields.contains($0) }).min() { throw RulePaste.Failure(tr("The model used the unknown field “\(other)”.")) }
            guard object["action"] as? String != "allow" || object.keys.contains(where: limits.contains) else {
                throw RulePaste.Failure(tr("The model wrote an Allow for every application and every server. Name one of them."))
            }
            guard let name = object["app"] else { return object }
            guard let written = name as? String else { throw RulePaste.Failure(tr("The model gave a wrong value for “app”.")) }
            return object.merging(["app": try application(written)]) { $1 }
        }
        let data = try JSONSerialization.data(withJSONObject: rules, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
        return String(decoding: data, as: UTF8.self)
    }

    static func application(called written: String, among apps: [AppCandidate]) throws -> String {
        let wanted = written.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let exact = apps.filter { $0.name.lowercased() == wanted || $0.bundleID?.lowercased() == wanted }
        let found = exact.isEmpty ? apps.filter { $0.name.lowercased().split(separator: " ").contains(Substring(wanted)) } : exact
        let programs = Set(found.compactMap { $0.bundleID ?? $0.path })
        guard let program = programs.first else { throw RulePaste.Failure(tr("No application called “\(written)” is on this Mac.")) }
        guard programs.count == 1 else {
            throw RulePaste.Failure(tr("More than one application matches “\(written)”: \(Set(found.map(\.name)).sorted().prefix(5).joined(separator: ", ")). Name one of them."))
        }
        return program
    }
}

extension AppModel {
    enum ModelQuestionError: LocalizedError {
        case notSent
        var errorDescription: String? { tr("Nothing was sent.") }
    }

    func askModel(_ facts: String, instructions: String) async throws -> String {
        let shown = AIRequest(endpoint: aiDestination, model: aiModelName, instructions: instructions, facts: facts)
        if settings.reviewsAIRequests, let aiRequestReview, !aiRequestReview(shown) { throw ModelQuestionError.notSent }
        var request = ChatCompletion(model: aiModelName, messages: [.init(role: "system", content: instructions), .init(role: "user", content: facts)],
                                     temperature: 0)
        request.maximumReplyTokens = 4_000
        request.needsWholeReply = true
        var explainer = aiExplainer
        explainer.timeout = 90
        let provider = settings.aiProvider
        return try await explainer.complete(request, baseURL: settings.aiEndpointURL, provider: provider, apiKey: aiKey(for: provider))
    }

    func rulesText(describedAs description: String) async throws -> String {
        let names = appGroups.map { ("appGroup", $0.name) } + hostGroups.map { ("hostGroup", $0.name) }
            + portGroups.map { ("portGroup", $0.name) } + schedules.map { ("schedule", $0.name) }
        let reply = try await askModel(RuleDescription.facts(description, names: names.map { (kind: $0.0, name: $0.1) }),
                                       instructions: RuleDescription.instructions(now: clock()))
        let apps = await Task.detached { AppCatalog.installed() }.value
        return try RuleDescription.rules(in: reply) { try RuleDescription.application(called: $0, among: apps) }
    }
}
