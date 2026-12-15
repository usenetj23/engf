import ENGFCore
import Foundation

@main enum Entry {
    static func main() {
        if CommandLine.arguments.dropFirst().first == "ctl" { exit(ControlClient.run(Array(CommandLine.arguments.dropFirst(2)))) }
        ENGFApp.main()
    }
}
