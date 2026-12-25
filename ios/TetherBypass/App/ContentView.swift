import Combine
import SwiftUI

struct ContentView: View {
    @EnvironmentObject private var controller: ProxyController
    @Environment(\.scenePhase) private var scenePhase
    @FocusState private var portFocused: Bool

    private let tick = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    var body: some View {
        NavigationStack {
            Form {
                statusSection
                settingsSection
                addressSection
                statsSection
                logSection
            }
            .navigationTitle("TetherBypass")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItemGroup(placement: .keyboard) {
                    Spacer()
                    Button("완료") { portFocused = false }
                }
            }
        }
        .onReceive(tick) { _ in
            if scenePhase == .active { controller.refresh() }
        }
        .onChange(of: scenePhase) { _, phase in
            if phase == .active { controller.refresh() }
        }
    }

    // MARK: - Sections

    private var statusSection: some View {
        Section {
            Toggle("SOCKS5 프록시 실행", isOn: Binding(
                get: { controller.isOn },
                set: { on in
                    portFocused = false
                    if on { controller.start() } else { controller.stop() }
                }
            ))
            HStack(spacing: 8) {
                Circle()
                    .fill(statusColor)
                    .frame(width: 10, height: 10)
                Text(statusText)
                    .foregroundStyle(.secondary)
            }
            .accessibilityElement(children: .combine)
            .accessibilityIdentifier("status")
        } footer: {
            Text("실행 중에는 무음 오디오를 재생해 화면이 꺼져도 백그라운드에서 계속 동작합니다.")
        }
    }

    private var settingsSection: some View {
        Section {
            HStack {
                Text("포트")
                Spacer()
                TextField("1080", text: $controller.portText)
                    .keyboardType(.numberPad)
                    .multilineTextAlignment(.trailing)
                    .monospacedDigit()
                    .frame(maxWidth: 120)
                    .focused($portFocused)
                    .disabled(!controller.canEditPort)
                    .foregroundStyle(controller.canEditPort ? .primary : .secondary)
            }
            Toggle("셀룰러로만 내보내기", isOn: $controller.forceCellular)
            Toggle("앱을 열면 자동 시작", isOn: $controller.autostart)
        } header: {
            Text("설정")
        } footer: {
            if Socks5Server.cellularPinningAvailable {
                Text("켜면 PC에서 온 모든 연결을 휴대폰의 셀룰러 인터페이스로 직접 내보냅니다. TCP와 UDP 모두 같은 포트 번호를 사용합니다. 포트는 중지 상태에서만 바꿀 수 있습니다.")
            } else {
                Text("이 빌드(시뮬레이터)에는 셀룰러가 없어 ‘셀룰러로만 내보내기’ 설정은 무시됩니다.")
            }
        }
    }

    private var addressSection: some View {
        Section {
            if controller.interfaces.isEmpty {
                Text("활성 IPv4 주소가 없습니다")
                    .foregroundStyle(.secondary)
            }
            ForEach(controller.interfaces) { item in
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(item.address)
                            .font(.body.monospacedDigit())
                            .fontWeight(item.kind == .hotspot ? .semibold : .regular)
                        Text("\(item.name) · \(item.kindLabel)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    if item.kind == .hotspot {
                        Text("PC 연결 주소")
                            .font(.caption.weight(.semibold))
                            .padding(.horizontal, 8)
                            .padding(.vertical, 4)
                            .background(Color.accentColor.opacity(0.15), in: Capsule())
                            .foregroundStyle(Color.accentColor)
                    }
                }
                .textSelection(.enabled)
            }
        } header: {
            Text("이 기기의 주소")
        } footer: {
            if let hotspot = controller.hotspotAddress {
                Text("PC의 SOCKS5 서버 주소로 \(hotspot):\(String(controller.activePort)) 을 입력하세요. (개인용 핫스팟 브리지 주소)")
            } else {
                Text("개인용 핫스팟을 켜고 PC를 Wi‑Fi나 USB로 연결하면 핫스팟 브리지(bridge100, 보통 172.20.10.1)가 여기에 나타납니다. PC는 그 주소로 연결해야 합니다.")
            }
        }
    }

    private var statsSection: some View {
        Section("통계") {
            LabeledContent("활성 TCP 세션", value: "\(controller.stats.tcpActive)")
            LabeledContent("UDP 연결(association)", value: "\(controller.stats.udpAssociations)")
            LabeledContent("업로드", value: Self.bytes(controller.stats.bytesUp))
            LabeledContent("다운로드", value: Self.bytes(controller.stats.bytesDown))
            LabeledContent("누적 TCP 연결 / 실패", value: "\(controller.stats.tcpTotal) / \(controller.stats.tcpFailed)")
            LabeledContent("시작 시각") {
                if controller.isOn, let started = controller.stats.startedAt {
                    VStack(alignment: .trailing, spacing: 2) {
                        Text(started, format: .dateTime.hour().minute().second())
                        Text(started, style: .timer)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .monospacedDigit()
                } else {
                    Text("–")
                }
            }
        }
    }

    private var logSection: some View {
        Section("로그") {
            if controller.logEntries.isEmpty {
                Text("아직 로그가 없습니다")
                    .foregroundStyle(.secondary)
            } else {
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(controller.logEntries.suffix(40).reversed()) { entry in
                        Text("\(entry.date.formatted(date: .omitted, time: .standard))  \(entry.text)")
                            .font(.caption2.monospaced())
                            .lineLimit(2)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
                .padding(.vertical, 2)
            }
        }
    }

    // MARK: - Formatting

    private var statusText: String {
        switch controller.status {
        case .stopped:
            return "중지됨"
        case .starting:
            return "시작 중…"
        case .running(let port):
            return "실행 중 · 포트 \(String(port)) (TCP/UDP)"
        case .failed(let message):
            return "오류: \(message)"
        }
    }

    private var statusColor: Color {
        switch controller.status {
        case .stopped: return .gray
        case .starting: return .orange
        case .running: return .green
        case .failed: return .red
        }
    }

    private static func bytes(_ value: UInt64) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(clamping: value), countStyle: .binary)
    }
}
