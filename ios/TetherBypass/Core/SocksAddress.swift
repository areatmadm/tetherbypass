import Foundation
import Network

/// SOCKS5 reply codes (RFC 1928 §6).
enum SocksReply: UInt8 {
    case succeeded = 0x00
    case generalFailure = 0x01
    case notAllowed = 0x02
    case networkUnreachable = 0x03
    case hostUnreachable = 0x04
    case connectionRefused = 0x05
    case ttlExpired = 0x06
    case commandNotSupported = 0x07
    case addressTypeNotSupported = 0x08

    /// Maps an outbound connection error to the closest SOCKS5 reply code.
    static func from(_ error: NWError) -> SocksReply {
        switch error {
        case .posix(let code):
            switch code {
            case .ECONNREFUSED:
                return .connectionRefused
            case .ENETUNREACH, .ENETDOWN:
                return .networkUnreachable
            case .EHOSTUNREACH, .EHOSTDOWN, .ETIMEDOUT:
                return .hostUnreachable
            default:
                return .generalFailure
            }
        case .dns:
            return .hostUnreachable
        default:
            return .generalFailure
        }
    }
}

/// The `ATYP | ADDR | PORT` triple used in SOCKS5 requests, replies and UDP headers.
struct SocksAddress: Hashable, CustomStringConvertible {
    enum Host: Hashable {
        case ipv4([UInt8])   // 4 bytes
        case ipv6([UInt8])   // 16 bytes
        case domain(String)
    }

    var host: Host
    var port: UInt16

    /// 0.0.0.0:0
    static let unspecified = SocksAddress(host: .ipv4([0, 0, 0, 0]), port: 0)

    /// Longest possible encoding: ATYP + LEN + 255 + PORT.
    static let maxEncodedLength = 1 + 1 + 255 + 2

    init(host: Host, port: UInt16) {
        self.host = host
        self.port = port
    }

    /// Builds an address from an IP `hostPort` endpoint (IPv4-mapped IPv6 collapses to IPv4).
    init?(endpoint: NWEndpoint) {
        guard case .hostPort(let host, let port) = endpoint,
              let bytes = IPBytes.from(host) else { return nil }
        self.host = bytes.count == 4 ? .ipv4(bytes) : .ipv6(bytes)
        self.port = port.rawValue
    }

    var encoded: [UInt8] {
        var out: [UInt8] = []
        out.reserveCapacity(22)
        switch host {
        case .ipv4(let bytes):
            out.append(0x01)
            out += bytes
        case .ipv6(let bytes):
            out.append(0x04)
            out += bytes
        case .domain(let name):
            let utf8 = Array(name.utf8.prefix(255))
            out.append(0x03)
            out.append(UInt8(utf8.count))
            out += utf8
        }
        out.append(UInt8(port >> 8))
        out.append(UInt8(port & 0xff))
        return out
    }

    /// Host for an outbound NWConnection. Literals stay literals so that Network.framework can
    /// synthesise IPv6 for IPv4 literals on NAT64 networks.
    var nwHost: NWEndpoint.Host {
        switch host {
        case .ipv4(let bytes):
            if let address = IPv4Address(Data(bytes)) { return .ipv4(address) }
        case .ipv6(let bytes):
            if let address = IPv6Address(Data(bytes)) {
                if let mapped = address.asIPv4 { return .ipv4(mapped) }
                return .ipv6(address)
            }
        case .domain(let name):
            return NWEndpoint.Host(name)
        }
        return .ipv4(.any)
    }

    var description: String {
        switch host {
        case .ipv4(let b):
            return "\(b[0]).\(b[1]).\(b[2]).\(b[3]):\(port)"
        case .ipv6(let b):
            let text = IPv6Address(Data(b)).map { "\($0)" } ?? "?"
            return "[\(text)]:\(port)"
        case .domain(let name):
            return "\(name):\(port)"
        }
    }

    enum ParseResult {
        case needMore
        case invalid(SocksReply)
        /// `length` is the number of bytes consumed starting at the ATYP byte.
        case ok(SocksAddress, length: Int)
    }

    /// Parses `ATYP | ADDR | PORT` starting at `offset`.
    static func parse(_ b: [UInt8], at offset: Int) -> ParseResult {
        guard b.count > offset else { return .needMore }
        func port(at i: Int) -> UInt16 { UInt16(b[i]) << 8 | UInt16(b[i + 1]) }
        switch b[offset] {
        case 0x01:
            guard b.count >= offset + 7 else { return .needMore }
            let host = Host.ipv4(Array(b[(offset + 1)..<(offset + 5)]))
            return .ok(SocksAddress(host: host, port: port(at: offset + 5)), length: 7)
        case 0x04:
            guard b.count >= offset + 19 else { return .needMore }
            let host = Host.ipv6(Array(b[(offset + 1)..<(offset + 17)]))
            return .ok(SocksAddress(host: host, port: port(at: offset + 17)), length: 19)
        case 0x03:
            guard b.count >= offset + 2 else { return .needMore }
            let length = Int(b[offset + 1])
            guard length > 0 else { return .invalid(.generalFailure) }
            guard b.count >= offset + 2 + length + 2 else { return .needMore }
            let raw = b[(offset + 2)..<(offset + 2 + length)]
            guard !raw.contains(0), let name = String(bytes: raw, encoding: .utf8) else {
                return .invalid(.generalFailure)
            }
            return .ok(SocksAddress(host: .domain(name), port: port(at: offset + 2 + length)),
                       length: 2 + length + 2)
        default:
            return .invalid(.addressTypeNotSupported)
        }
    }
}

enum IPBytes {
    /// Raw address bytes (4 or 16) of an IP host; IPv4-mapped IPv6 collapses to 4 bytes.
    static func from(_ host: NWEndpoint.Host) -> [UInt8]? {
        switch host {
        case .ipv4(let address):
            return [UInt8](address.rawValue)
        case .ipv6(let address):
            if let mapped = address.asIPv4 { return [UInt8](mapped.rawValue) }
            return [UInt8](address.rawValue)
        default:
            return nil
        }
    }

    static func from(_ endpoint: NWEndpoint) -> (ip: [UInt8], port: UInt16)? {
        guard case .hostPort(let host, let port) = endpoint, let ip = from(host) else { return nil }
        return (ip, port.rawValue)
    }
}
