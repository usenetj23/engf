import ENGFCore
import Foundation

@main enum Entry {
    static func main() {
        guard AccountHome.isUsed(by: NSHomeDirectory()) else {
            FileHandle.standardError.write(Data("eNGF: the home folder is not the one of this account. Start eNGF without changing it.\n".utf8))
            exit(EXIT_FAILURE)
        }
        if CommandLine.arguments.dropFirst().first == "ctl" { exit(ControlClient.run(Array(CommandLine.arguments.dropFirst(2)))) }
        ENGFApp.main()
    }
}
