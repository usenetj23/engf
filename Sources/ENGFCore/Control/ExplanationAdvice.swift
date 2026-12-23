import Foundation

enum ExplanationAdvice {
    struct Context {
        var app: String
        var appKey: String?
        var host: String
        var address: String
        var port: UInt16
        var direction: TrafficDirection
        var rule: ConnectionExplanation.RuleFacts?
        var listName: String?
        var listEntry: String?
        var reason: String
        var alertTimeout: Int
        var allowUnanswered = false
        var isPriority: Bool

        var target: String { host.isEmpty ? address : host }
        var place: String { target.isEmpty ? "that server" : port == 0 ? target : "\(target) port \(port)" }
        var ruleName: String { rule.map { $0.name.isEmpty ? $0.sentence : $0.name } ?? "the rule" }
    }

    static func make(source: ExplanationSource, basis: ExplanationSource, decision: RuleAction, _ c: Context) -> (text: [String], commands: [String]) {
        var text: [String] = []
        var commands: [String] = []
        let blocked = decision == .deny || decision == .ask
        func allowRule(_ lead: String) {
            text.append("\(lead)Add an Allow rule for \(c.app) to \(c.place).")
            if let command = ruleCommand(.allow, c) { commands.append(command) }
        }
        func denyRule() {
            text.append("To stop it, add a Deny rule for \(c.app) to \(c.place).")
            if let command = ruleCommand(.deny, c) { commands.append(command) }
        }
        func review() {
            if let rule = c.rule, rule.exists { commands.append("engfctl rules show \(rule.id.uuidString)") }
        }
        if source == .monitoring {
            text.append("eNGF was in monitoring mode: it records what the rules would do and blocks nothing. The connection was allowed.")
        }
        if source == .reportOnly {
            text.append("The list is set to Report Only: it records what it would block and blocks nothing. The connection was allowed.")
        }
        switch basis {
        case .rule:
            if let rule = c.rule, !rule.exists {
                text.append("The rule is gone. Today the mode or other rules decide; run explain with --host and --app to see what applies now.")
            } else if blocked, c.isPriority {
                text.append("\(c.ruleName) is a priority rule and beats every other rule, so a new rule would not change it. Edit that rule to leave out \(c.place).")
                review()
            } else if blocked {
                allowRule("A rule that names the server is more specific than \(c.ruleName) and wins: ")
                text.append("Or edit \(c.ruleName) if it is too broad.")
                review()
            } else {
                denyRule()
                text.append("Or edit \(c.ruleName) if it allows too much.")
                review()
            }
        case .blocklist:
            let list = c.listName ?? "the blocklist"
            text.append("Add an exception to list “\(list)”: an Allow rule for \(c.app) to \(c.place) (the list entry is \(c.listEntry ?? "unknown")). A rule for the application and server is more specific than a list entry and wins.")
            if let command = ruleCommand(.allow, c) { commands.append(command) }
            text.append("Keep the list on: its other entries still protect.")
        case .lockdown:
            if blocked {
                allowRule("Lockdown is on, so only connections with an Allow rule pass. ")
                text.append("End Lockdown from eNGF yourself once the reason for it is over.")
            } else {
                text.append("Lockdown is on and this connection stays reachable because it is on the local network.")
            }
        case .killSwitch:
            text.append("The VPN kill switch stopped it because it would not go through a VPN. Connect the VPN.")
            text.append("If \(c.app) must work without one, give it an Allow rule that is exempt from the VPN requirement.")
        case .vpnRequired:
            text.append("\(c.ruleName) requires a VPN. Connect the VPN, then try again.")
            review()
        case .exitCountry:
            text.append("\(c.ruleName) allows connections only while the public address is in its chosen exit countries. Connect through one of them, or edit the countries of that rule.")
            review()
        case .callMode:
            text.append("Call or game mode is on and \(c.app) is set aside for it. It ends when call mode ends.")
        case .dataLimit:
            text.append("\(c.app) used up its daily data limit. Raise the limit for it or lift it for today in App Limits.")
        case .mode:
            if blocked && decision == .ask {
                text.append("No rule matched and eNGF is asking. List the waiting connections with engfctl alerts pending and answer with engfctl alerts answer.")
                commands.append("engfctl alerts pending")
            } else if blocked {
                allowRule("No rule matched and the mode blocks it. ")
            } else {
                text.append("No rule matched and the mode lets it through.")
                denyRule()
            }
        case .incomingDefault:
            if blocked { allowRule("No rule matched this incoming connection and incoming connections are denied by default. ") }
            else { text.append("No rule matched this incoming connection and incoming connections are allowed by default."); denyRule() }
        case .localNetworkIncoming:
            text.append("Incoming connections from the local network are allowed when no rule decides.")
            denyRule()
        case .alertTimeout:
            if blocked { text.append("Nobody answered the alert within \(c.alertTimeout) seconds, so the connection was denied.") }
            if blocked, c.allowUnanswered {
                text.append("Unanswered alerts are set to Allow, but the rule that asked is set to Block unless I allow, which only your own Allow lets through.")
            }
            else { text.append("Nobody answered the alert within \(c.alertTimeout) seconds, so the connection was allowed.") }
            if blocked { allowRule("Make a rule so it is not asked again: ") } else { denyRule() }
        case .oneTimeDecision:
            text.append("It was answered with Once: that decides this connection only and makes no rule.")
            text.append(blocked ? "Add an Allow rule for \(c.app) to \(c.place) if it should always go through." : "Add a Deny rule for \(c.app) to \(c.place) if it should never go through.")
            if let command = ruleCommand(blocked ? .allow : .deny, c) { commands.append(command) }
        case .protocolMismatch:
            text.append("The first bytes are not the protocol the port implies. Find out what \(c.app) really sends to \(c.place). The block comes from the Inspection setting “Block connections whose protocol does not match the port”.")
        case .bytePattern:
            text.append("A byte pattern of an own application that a Deny rule names matched the first bytes. Review the pattern on that own application in eNGF (Host Groups).")
        case .weakTls:
            text.append("The server agreed on an old TLS version or a broken cipher suite. Ask whoever runs \(c.place) to update it. The block comes from the Inspection setting “Block connections that negotiate weak TLS”.")
        case .intrusionPrevention:
            text.append("An inspection rule marked Drop matched. Change or take away that one rule under Settings, Protection, Inspection; leave intrusion prevention itself on.")
        case .paused:
            text.append("Protection was paused, so every connection was allowed. A pause ends by itself; engfctl resume ends it now.")
            commands.append("engfctl resume")
        case .filterDisabled:
            text.append("The filter was off, so nothing was evaluated. Turn the filter on in eNGF.")
        case .systemEssential:
            text.append("macOS needs this to join a network and eNGF always allows it. Nothing to change.")
        case .monitoring, .reportOnly, .unknown:
            text.append("The log does not say what decided this. Its reason is: \(c.reason.isEmpty ? "empty" : c.reason).")
        }
        return (text, commands)
    }

    static func ruleCommand(_ action: RuleAction, _ c: Context) -> String? {
        guard !c.target.isEmpty, c.direction == .outgoing else { return nil }
        var rule: [String: Any] = ["action": action.rawValue]
        guard let key = c.appKey else { return nil }
        rule["app"] = key
        rule[c.host.isEmpty ? "address" : "host"] = c.target
        if c.port != 0 { rule["port"] = Int(c.port) }
        guard let data = try? JSONSerialization.data(withJSONObject: rule, options: [.sortedKeys, .withoutEscapingSlashes]) else { return nil }
        let json = String(decoding: data, as: UTF8.self).replacingOccurrences(of: "'", with: "'\\''")
        return "echo '\(json)' | engfctl rules add --file -"
    }
}
