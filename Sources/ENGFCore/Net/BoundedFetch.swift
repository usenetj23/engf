import Foundation

struct AnswerTooLarge: Error {}

extension URLSession {
    func data(for request: URLRequest, atMost limit: Int, delegate: (any URLSessionTaskDelegate)? = nil) async throws -> (Data, URLResponse) {
        let (bytes, response) = try await bytes(for: request, delegate: delegate)
        var data = Data()
        guard response.expectedContentLength <= Int64(limit) else { bytes.task.cancel(); throw AnswerTooLarge() }
        data.reserveCapacity(max(0, Int(response.expectedContentLength)))
        for try await byte in bytes {
            guard data.count < limit else { bytes.task.cancel(); throw AnswerTooLarge() }
            data.append(byte)
        }
        return (data, response)
    }
}

final class SameHostRedirects: NSObject, URLSessionTaskDelegate, Sendable {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest) async -> URLRequest? {
        guard let url = request.url, url.scheme?.lowercased() == "https", url.host()?.lowercased() == response.url?.host()?.lowercased() else { return nil }
        return request
    }
}

enum SafeDestination {
    static func allows(_ url: URL) -> Bool {
        guard let host = url.host(), !host.isEmpty else { return false }
        switch url.scheme?.lowercased() {
        case "https": return true
        case "http": return isOwnNetwork(host)
        default: return false
        }
    }

    static func leadsInside(_ target: URL, from origin: String?) -> Bool {
        guard let host = target.host(), let origin else { return false }
        return isOwnNetwork(host) && !isOwnNetwork(origin)
    }

    private static func isOwnNetwork(_ host: String) -> Bool {
        let host = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]")).lowercased()
        if let address = IPAddress(host) { return address.isLocalNetwork || address.isLoopback || address.description == "0.0.0.0" || address.description == "::" }
        return !host.contains(".") || [".local", ".lan", ".internal", ".home.arpa", ".localhost"].contains(where: host.hasSuffix)
    }
}
