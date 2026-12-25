import Darwin
import Foundation

/// One IPv4 address of a network interface (from getifaddrs).
struct InterfaceAddress: Identifiable, Equatable {
    enum Kind: Int {
        case hotspot, wifi, cellular, vpn, other
    }

    let name: String
    let address: String
    let netmask: String
    let kind: Kind

    var id: String { name + "/" + address }

    var kindLabel: String {
        switch kind {
        case .hotspot: return "개인용 핫스팟"
        case .wifi: return "Wi‑Fi / 이더넷"
        case .cellular: return "셀룰러"
        case .vpn: return "VPN / 터널"
        case .other: return "기타"
        }
    }

    /// Up, non-loopback IPv4 addresses; the hotspot bridge first.
    static func current() -> [InterfaceAddress] {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return [] }
        defer { freeifaddrs(head) }

        var result: [InterfaceAddress] = []
        for pointer in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let entry = pointer.pointee
            let flags = Int32(entry.ifa_flags)
            guard flags & IFF_UP != 0, flags & IFF_LOOPBACK == 0,
                  let address = entry.ifa_addr, address.pointee.sa_family == sa_family_t(AF_INET),
                  let text = ipv4String(address) else { continue }
            let name = String(cString: entry.ifa_name)
            let mask = entry.ifa_netmask.flatMap { ipv4String($0) } ?? ""
            result.append(InterfaceAddress(name: name, address: text, netmask: mask,
                                           kind: kind(name: name, address: text)))
        }
        return result.sorted {
            ($0.kind.rawValue, $0.name, $0.address) < ($1.kind.rawValue, $1.name, $1.address)
        }
    }

    private static func kind(name: String, address: String) -> Kind {
        // The hotspot (Wi‑Fi, USB and Bluetooth clients alike) sits on a bridge interface,
        // normally bridge100 with 172.20.10.1/28.
        if name.hasPrefix("bridge") || address == "172.20.10.1" {
            return .hotspot
        }
        if name.hasPrefix("pdp_ip") { return .cellular }
        if name.hasPrefix("en") { return .wifi }
        if name.hasPrefix("utun") || name.hasPrefix("ipsec") || name.hasPrefix("ppp") { return .vpn }
        return .other
    }

    private static func ipv4String(_ address: UnsafeMutablePointer<sockaddr>) -> String? {
        address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { pointer in
            var inAddress = pointer.pointee.sin_addr
            var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            guard inet_ntop(AF_INET, &inAddress, &buffer, socklen_t(INET_ADDRSTRLEN)) != nil else {
                return nil
            }
            return String(cString: buffer)
        }
    }
}
