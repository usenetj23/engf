import Testing
@testable import ENGFCore

@Suite("Kernel identity") struct KernelIdentityTests {
    private let unknown = AppIdentity(name: "Unknown process", path: "", signing: CodeSigning(kind: .unsigned), id: "process:unknown")

    @Test func aRuleForTheKernelCoversOnlyTheKernel() {
        let ref = AppIdentity.kernel.ref()
        #expect(ref.matches(.kernel))
        #expect(!ref.matches(unknown))
        #expect(!unknown.ref().matches(.kernel))
    }

    @Test func theKernelIsNotAnAppleService() {
        #expect(!AppleServices.contains(.kernel))
    }
}
