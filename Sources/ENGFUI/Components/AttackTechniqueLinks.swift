import ENGFCore
import SwiftUI

struct AttackTechniqueLinks: View {
    let kind: SecurityAlertKind

    var body: some View {
        let techniques = kind.attackTechniques
        if !techniques.isEmpty {
            VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                ForEach(techniques) { technique in
                    if let url = technique.url {
                        Link(technique.label, destination: url)
                    } else {
                        Text(technique.label)
                    }
                }
            }
            .font(.callout)
            .accessibilityLabel(tr("MITRE ATT&CK"))
        }
    }
}
