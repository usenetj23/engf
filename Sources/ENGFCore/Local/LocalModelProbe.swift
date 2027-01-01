import Foundation

public enum LocalModelProbe {
    public enum Answer: Sendable, Equatable {
        case models([String])
        case needsKey
        case notAModelServer
    }

    private static let longestAnswer = 1_000_000

    public static func ask(port: UInt16) async -> Answer {
        guard let url = URL(string: "http://127.0.0.1:\(port)/v1/models") else { return .notAModelServer }
        let session = URLSession(configuration: .ephemeral, delegate: NoRedirects(), delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        var request = URLRequest(url: url)
        request.timeoutInterval = 3
        guard let (data, response) = try? await session.data(for: request, atMost: longestAnswer),
              let status = (response as? HTTPURLResponse)?.statusCode else { return .notAModelServer }
        return answer(status: status, data: data)
    }

    static func answer(status: Int, data: Data) -> Answer {
        if status == 401 || status == 403 { return .needsKey }
        guard status == 200, let models = ForeignAnswer.localModels.read(data) else { return .notAModelServer }
        return .models(models)
    }

    private final class NoRedirects: NSObject, URLSessionTaskDelegate, Sendable {
        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest) async -> URLRequest? { nil }
    }
}
