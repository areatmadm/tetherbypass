import Combine
import SwiftUI
import UIKit

struct ContentView: View {
    @EnvironmentObject private var controller: ProxyController
    @Environment(\.scenePhase) private var scenePhase
    @FocusState private var portFocused: Bool
    @State private var copiedAddress: String?

    private let tick = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    var body: some View {
        NavigationStack {
            Form {
                sharingSection
                connectionSection
                advancedSection
                diagnosticsSection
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

    // MARK: - Main controls

    private var sharingSection: some View {
        Section {
            VStack(alignment: .leading, spacing: 14) {
                HStack(alignment: .top, spacing: 12) {
                    Image(systemName: "personalhotspot")
                        .font(.title2.weight(.semibold))
                        .foregroundStyle(Color.accentColor)
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 6) {
                        Text("인터넷 공유")
                            .font(.title2.bold())
                            .accessibilityAddTraits(.isHeader)
                        HStack(spacing: 6) {
                            Circle()
                                .fill(statusColor)
                                .frame(width: 8, height: 8)
                                .accessibilityHidden(true)
                            Text(statusText)
                                .font(.subheadline.weight(.medium))
                        }
                        .accessibilityElement(children: .combine)
                        .accessibilityIdentifier("status")
                    }
                }
                if case .failed(let message) = controller.status {
                    Text(message)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                Button {
                    portFocused = false
                    copiedAddress = nil
                    if controller.isOn {
                        controller.stop()
                    } else {
                        controller.start()
                    }
                } label: {
                    Label(controller.isOn ? "공유 중지" : "공유 시작",
                          systemImage: controller.isOn ? "stop.fill" : "play.fill")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
            }
            .padding(.vertical, 6)
        }
    }

    private var connectionSection: some View {
        Section("기기 연결") {
            VStack(alignment: .leading, spacing: 6) {
                Text("개인용 핫스팟에 연결하세요")
                    .font(.subheadline.weight(.semibold))
                Text("iPhone의 설정에서 개인용 핫스팟을 켜고, 이용할 기기를 이 핫스팟에 연결하세요.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            .padding(.vertical, 3)

            if let address = controller.hotspotAddress {
                let port = String(controller.activePort)
                let endpoint = "\(address):\(port)"
                LabeledContent("서버 주소") {
                    Text(address)
                        .monospacedDigit()
                        .textSelection(.enabled)
                }
                LabeledContent("포트") {
                    Text(port)
                        .monospacedDigit()
                }
                Button {
                    UIPasteboard.general.string = endpoint
                    copiedAddress = endpoint
                } label: {
                    Label(copiedAddress == endpoint ? "주소 복사됨" : "주소와 포트 복사",
                          systemImage: copiedAddress == endpoint ? "checkmark" : "doc.on.doc")
                }
            } else {
                Text("기기가 핫스팟에 연결되면 여기에 서버 주소가 표시됩니다.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }

            Text("공유를 시작하고, Windows 또는 Mac의 TetherBypass를 실행하세요. 연결 주소를 묻는 경우 이 화면에 표시된 주소와 포트를 입력하세요.")
                .font(.footnote)
                .foregroundStyle(.secondary)

            DisclosureGroup("휴대폰 연결 방법") {
                VStack(alignment: .leading, spacing: 8) {
                    Text("핫스팟에 연결한 기기의 Wi‑Fi 설정에서 프록시를 수동으로 설정하고, 위 서버 주소와 포트를 입력하세요.")
                    Text("iPhone 또는 iPad · 설정 → Wi‑Fi → 연결한 네트워크의 ⓘ → 프록시 구성 → 수동")
                    Text("Android · Wi‑Fi → 연결한 네트워크 수정 → 고급 → 프록시 → 수동")
                    Text("Wi‑Fi 프록시를 사용하는 앱에서 동작합니다. 사용이 끝나면 같은 메뉴에서 프록시를 끄세요.")
                }
                .font(.footnote)
                .foregroundStyle(.secondary)
                .padding(.vertical, 4)
            }
        }
    }

    // MARK: - Additional details

    private var advancedSection: some View {
        Section {
            DisclosureGroup {
                HStack {
                    Text("프록시 포트")
                    Spacer()
                    TextField("1080", text: $controller.portText)
                        .accessibilityLabel("프록시 포트")
                        .keyboardType(.numberPad)
                        .multilineTextAlignment(.trailing)
                        .monospacedDigit()
                        .frame(maxWidth: 120)
                        .focused($portFocused)
                        .disabled(!controller.canEditPort)
                        .foregroundStyle(controller.canEditPort ? .primary : .secondary)
                }
                Toggle("모바일 데이터로만 공유", isOn: $controller.forceCellular)
                Toggle("앱을 열면 자동 시작", isOn: $controller.autostart)

                Text(Socks5Server.cellularPinningAvailable
                     ? "포트는 공유를 중지한 뒤 바꿀 수 있습니다."
                     : "이 시뮬레이터에서는 모바일 데이터 설정이 적용되지 않습니다.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                Text("기본 설정에서는 화면이 잠겨도 공유를 유지하기 위해 무음 오디오를 재생합니다.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            } label: {
                Label("고급 설정", systemImage: "gearshape")
            }
        }
    }

    private var diagnosticsSection: some View {
        Section {
            DisclosureGroup {
                DisclosureGroup("네트워크 주소") {
                    if controller.interfaces.isEmpty {
                        Text("활성 주소가 없습니다.")
                            .foregroundStyle(.secondary)
                    }
                    ForEach(controller.interfaces) { item in
                        LabeledContent("\(item.kindLabel) · \(item.name)") {
                            Text(item.address)
                                .monospacedDigit()
                                .textSelection(.enabled)
                        }
                    }
                }
                DisclosureGroup("연결 통계") {
                    LabeledContent("활성 TCP 연결", value: "\(controller.stats.tcpActive)")
                    LabeledContent("활성 UDP 연결", value: "\(controller.stats.udpAssociations)")
                    LabeledContent("업로드", value: Self.bytes(controller.stats.bytesUp))
                    LabeledContent("다운로드", value: Self.bytes(controller.stats.bytesDown))
                    LabeledContent("누적 TCP 연결 / 실패",
                                   value: "\(controller.stats.tcpTotal) / \(controller.stats.tcpFailed)")
                    if controller.stats.limitRejected > 0 || controller.stats.limitEvicted > 0 {
                        LabeledContent("한도 도달 (거부 / 회수)",
                                       value: "\(controller.stats.limitRejected) / \(controller.stats.limitEvicted)")
                    }
                    if controller.isOn, let started = controller.stats.startedAt {
                        LabeledContent("시작 시각") {
                            Text(started, format: .dateTime.hour().minute().second())
                                .monospacedDigit()
                        }
                    }
                }
                DisclosureGroup("로그") {
                    if controller.logEntries.isEmpty {
                        Text("아직 로그가 없습니다.")
                            .foregroundStyle(.secondary)
                    }
                    ForEach(controller.logEntries.suffix(40).reversed()) { entry in
                        Text("\(entry.date.formatted(date: .omitted, time: .standard))  \(entry.text)")
                            .font(.caption2.monospaced())
                            .textSelection(.enabled)
                    }
                }
            } label: {
                Label("진단", systemImage: "waveform.path")
            }
        }
    }

    private var statusText: String {
        switch controller.status {
        case .stopped: return "준비됨"
        case .starting: return "시작 중…"
        case .running: return "공유 중"
        case .failed: return "공유 오류"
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
