import Foundation
import Network

/// Plain HTTP is one body-free request per connection. CONNECT is an opaque TCP tunnel.
struct HTTPProxyRequest {
    static let maxHeaderSize = 16 * 1024
    static let headerEnd = Data([13, 10, 13, 10])

    enum ParseError: Error {
        case malformed
        case unsupportedMethod

        var status: String {
            switch self {
            case .malformed: "400 Bad Request"
            case .unsupportedMethod: "501 Not Implemented"
            }
        }
    }

    let destination: SocksAddress
    let originRequest: Data? // nil = CONNECT

    private static let hopByHop: Set<String> = [
        "connection", "proxy-connection", "keep-alive", "proxy-authenticate",
        "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade",
        "content-length", "host",
    ]

    static func isLocalClient(_ endpoint: NWEndpoint) -> Bool {
        guard let address = IPBytes.from(endpoint)?.ip else { return false }
        switch address.count {
        case 4:
            let isPrivateA = address[0] == 10
            let isPrivateB = address[0] == 172 && (16...31).contains(address[1])
            let isPrivateC = address[0] == 192 && address[1] == 168
            let isLinkLocal = address[0] == 169 && address[1] == 254
            return isPrivateA || isPrivateB || isPrivateC || isLinkLocal || address[0] == 127
        case 16:
            let isUniqueLocal = address[0] & 0xfe == 0xfc
            let isLinkLocal = address[0] == 0xfe && address[1] & 0xc0 == 0x80
            return isUniqueLocal || isLinkLocal || address == Array(IPv6Address.loopback.rawValue)
        default:
            return false
        }
    }

    static func parse(_ header: Data) throws -> HTTPProxyRequest {
        // HTTP structural characters are ASCII, but field values may contain bytes 0x80-FF.
        // Map those bytes one-to-one so accepted origin headers are forwarded unchanged.
        let wire = String(String.UnicodeScalarView(header.map { Unicode.Scalar($0) }))
        let lines = wire.components(separatedBy: "\r\n")
        guard let first = lines.first else { throw ParseError.malformed }
        let request = first.components(separatedBy: " ")
        guard request.count == 3, request[2] == "HTTP/1.1" || request[2] == "HTTP/1.0" else {
            throw ParseError.malformed
        }
        let method = request[0]
        let tunnel = method == "CONNECT"
        guard tunnel || method == "GET" || method == "HEAD" else {
            throw ParseError.unsupportedMethod
        }

        let target = request[1]
        guard target.utf8.allSatisfy({ (33...126).contains($0) }),
              !target.contains("#"), !target.contains("\\") else {
            throw ParseError.malformed
        }
        let hostAndPort: Substring
        var originTarget = ""
        if tunnel {
            hostAndPort = target[...]
        } else {
            guard target.prefix(7).lowercased() == "http://" else { throw ParseError.malformed }
            let withoutScheme = target.dropFirst(7)
            let separator = withoutScheme.firstIndex(where: { $0 == "/" || $0 == "?" })
            hostAndPort = separator.map { withoutScheme[..<$0] } ?? withoutScheme
            originTarget = separator.map { String(withoutScheme[$0...]) } ?? "/"
            if originTarget.hasPrefix("?") { originTarget = "/" + originTarget }
        }
        let destination = try parseAuthority(hostAndPort, requirePort: tunnel)

        var removed = hopByHop
        var headers: [(name: String, value: String)] = []
        for line in lines.dropFirst() {
            if line.isEmpty { break }
            guard let colon = line.firstIndex(of: ":"), colon != line.startIndex else {
                throw ParseError.malformed
            }
            let rawName = line[..<colon]
            let nameBytes = rawName.utf8
            guard nameBytes.allSatisfy(isHeaderNameByte) else { throw ParseError.malformed }
            let name = rawName.lowercased()
            let rawValue = line[line.index(after: colon)...]
            guard rawValue.unicodeScalars.allSatisfy({ ($0.value >= 32 && $0.value != 127) || $0.value == 9 })
            else { throw ParseError.malformed }
            let value = rawValue.trimmingCharacters(in: CharacterSet(charactersIn: " \t"))
            guard name != "transfer-encoding", name != "expect", name != "upgrade",
                  name != "content-length" || value == "0" else { throw ParseError.malformed }
            if name == "connection" || name == "proxy-connection" {
                for item in value.split(separator: ",") {
                    removed.insert(item.trimmingCharacters(in: CharacterSet(charactersIn: " \t")).lowercased())
                }
            }
            headers.append((name, value))
        }

        if tunnel { return HTTPProxyRequest(destination: destination, originRequest: nil) }
        var upstream = "\(method) \(originTarget) HTTP/1.1\r\nHost: \(hostAndPort)\r\n"
        for field in headers where !removed.contains(field.name) {
            upstream += "\(field.name): \(field.value)\r\n"
        }
        upstream += "Connection: close\r\n\r\n"
        return HTTPProxyRequest(destination: destination,
                                originRequest: Data(upstream.unicodeScalars.map { UInt8($0.value) }))
    }

    private static func parseAuthority(_ authority: Substring, requirePort: Bool) throws -> SocksAddress {
        let host: SocksAddress.Host
        let remainder: Substring
        if authority.hasPrefix("[") {
            guard let end = authority.firstIndex(of: "]") else { throw ParseError.malformed }
            let text = String(authority[authority.index(after: authority.startIndex)..<end])
            guard !text.contains("%"), let ipv6 = IPv6Address(text) else { throw ParseError.malformed }
            if let mapped = ipv6.asIPv4 {
                host = .ipv4(Array(mapped.rawValue))
            } else {
                host = .ipv6(Array(ipv6.rawValue))
            }
            remainder = authority[authority.index(after: end)...]
        } else {
            let colon = authority.firstIndex(of: ":")
            let text = colon.map { String(authority[..<$0]) } ?? String(authority)
            guard !text.isEmpty, text.utf8.count <= 253,
                  text.utf8.allSatisfy({ isAlphaNumeric($0) || $0 == 45 || $0 == 46 })
            else { throw ParseError.malformed }
            if let ipv4 = IPv4Address(text) {
                host = .ipv4(Array(ipv4.rawValue))
            } else {
                host = .domain(text)
            }
            remainder = colon.map { authority[$0...] } ?? ""
        }
        if remainder.isEmpty && !requirePort { return SocksAddress(host: host, port: 80) }
        let digits = remainder.dropFirst()
        guard remainder.hasPrefix(":"), !digits.isEmpty,
              digits.utf8.allSatisfy({ (48...57).contains($0) }),
              let port = UInt16(digits), port != 0 else { throw ParseError.malformed }
        return SocksAddress(host: host, port: port)
    }

    private static func isAlphaNumeric(_ value: UInt8) -> Bool {
        (48...57).contains(value) || (65...90).contains(value) || (97...122).contains(value)
    }

    private static func isHeaderNameByte(_ value: UInt8) -> Bool {
        isAlphaNumeric(value) || "!#$%&'*+-.^_|~".utf8.contains(value) || value == 96
    }
}
