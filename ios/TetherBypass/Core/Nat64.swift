import Foundation
import Network

/// A NAT64 prefix (RFC 6052), learned by resolving `ipv4only.arpa` (RFC 7050) on the outbound
/// interface. Needed because an IPv6-only cellular interface that is not the primary route has
/// no IPv4 at all: IPv4 literals from the client then only work as synthesized IPv6 addresses.
struct Nat64Prefix: Equatable {
    /// 16 bytes, zero beyond the prefix.
    let bytes: [UInt8]
    /// 32, 40, 48, 56, 64 or 96 bits.
    let length: Int

    /// Where the four IPv4 bytes sit for each prefix length (byte 8 is always skipped).
    private static let layouts: [(length: Int, positions: [Int])] = [
        (96, [12, 13, 14, 15]),
        (64, [9, 10, 11, 12]),
        (56, [7, 9, 10, 11]),
        (48, [6, 7, 9, 10]),
        (40, [5, 6, 7, 9]),
        (32, [4, 5, 6, 7]),
    ]

    /// `answer` is an AAAA record returned for `ipv4only.arpa`, which embeds the well-known
    /// addresses 192.0.0.170 / 192.0.0.171.
    init?(wellKnownAnswer answer: [UInt8]) {
        guard answer.count == 16 else { return nil }
        for layout in Self.layouts {
            let embedded = layout.positions.map { answer[$0] }
            if embedded == [192, 0, 0, 170] || embedded == [192, 0, 0, 171] {
                var prefix = [UInt8](repeating: 0, count: 16)
                for index in 0..<(layout.length / 8) {
                    prefix[index] = answer[index]
                }
                bytes = prefix
                length = layout.length
                return
            }
        }
        return nil
    }

    /// The IPv6 address that reaches `ipv4` through the translator.
    func synthesize(_ ipv4: [UInt8]) -> [UInt8]? {
        guard ipv4.count == 4,
              let positions = Self.layouts.first(where: { $0.length == length })?.positions else { return nil }
        var address = bytes
        for index in 0..<4 {
            address[positions[index]] = ipv4[index]
        }
        return address
    }

    var description: String {
        let text = IPv6Address(Data(bytes)).map { "\($0)" } ?? "?"
        return "\(text)/\(length)"
    }
}

extension NWError {
    /// "This interface cannot carry that address family" style errors, as opposed to a refusal.
    var isNoRoute: Bool {
        if case .posix(let code) = self {
            return code == .ENETDOWN || code == .ENETUNREACH || code == .EHOSTUNREACH
        }
        return false
    }
}
