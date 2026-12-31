import ENGFCore
import Foundation

Localization.force(language: "en")
exit(ControlClient.run(Array(CommandLine.arguments.dropFirst())))
