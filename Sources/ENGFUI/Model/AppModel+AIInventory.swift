import Foundation
import AppKit
import UniformTypeIdentifiers
import ENGFCore

extension AppModel {
    func aiInventory() -> AIInventory {
        Localization.inEnglish {
            AIInventory.build(servers: mcpServers, fingerprints: mcpFingerprints ?? [:], connections: connections,
                              rules: { app in self.aiRuleLines(for: app) }, now: clock())
        }
    }

    private func aiRuleLines(for app: AppIdentity) -> [AIInventory.RuleLine] {
        let named = rules(for: app) + rules.filter { $0.condition.via?.matches(app) == true && !rules(for: app).contains($0) }
        return named.sorted { $0.createdAt < $1.createdAt }.map { rule in
            AIInventory.RuleLine(sentence: ruleSentence(rule), action: rule.action.rawValue, group: group(id: rule.groupID)?.name ?? "",
                                 enabled: rule.isEnabled && (group(id: rule.groupID)?.isEnabled ?? true))
        }
    }

    func exportAIInventory() async {
        if mcpServers.isEmpty { await reloadMCPServers() }
        let panel = NSSavePanel()
        panel.title = tr("Export AI Inventory")
        panel.prompt = tr("Export")
        panel.allowedContentTypes = [.json]
        panel.canCreateDirectories = true
        panel.isExtensionHidden = false
        panel.nameFieldStringValue = "eNGF AI Inventory \(clock().formatted(.iso8601.year().month().day())).json"
        guard panel.runVisibly() == .OK, let url = panel.url else { return }
        do { try aiInventory().json().write(to: url, options: .atomic) } catch {
            fail(tr("Couldn’t export the AI inventory"), error.localizedDescription)
        }
    }

    func controlAIInventory(json: Bool) async -> String {
        if mcpServers.isEmpty { await reloadMCPServers() }
        let inventory = aiInventory()
        if json { return ControlOutput.escaped(String(decoding: inventory.json(), as: UTF8.self)) }
        return ControlOutput.table(columns: ["agent", "version", "signature", "mcp-servers", "providers"], rows: inventory.agents.map { agent in
            [.text(agent.name), .text(agent.version ?? ""), .text(agent.signature?.kind ?? ""), .number(Int64(agent.mcpServers.count)),
             .list(agent.providers.map { .text($0.name) })]
        }, json: false)
    }
}
