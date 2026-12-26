import AppKit
import CoreWLAN
import SwiftUI

private struct CommandResult {
    let status: Int32
    let output: String
    var timedOut = false
}

private final class Flag: @unchecked Sendable {
    private let lock = NSLock()
    private var value = false
    func set() { lock.lock(); value = true; lock.unlock() }
    var isSet: Bool { lock.lock(); defer { lock.unlock() }; return value }
}

private enum Engine {
    static let logPath = "/var/run/tetherbypass-menu.log"

    /// Runs a process. With `timeout` the process is terminated when it does
    /// not finish in time, so a hung command can never block the UI forever.
    static func run(_ executable: String, _ arguments: [String], timeout: TimeInterval? = nil) -> CommandResult {
        let process = Process()
        let pipe = Pipe()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        process.standardOutput = pipe
        process.standardError = pipe
        let timedOut = Flag()
        do {
            try process.run()
        } catch {
            return CommandResult(status: 1, output: error.localizedDescription)
        }
        if let timeout {
            DispatchQueue.global().asyncAfter(deadline: .now() + timeout) {
                if process.isRunning {
                    timedOut.set()
                    process.terminate()
                }
            }
        }
        // Read on another thread: a grandchild holding the pipe open must not
        // keep us from returning once the process itself is gone.
        let reader = DispatchGroup()
        let box = DataBox()
        reader.enter()
        DispatchQueue.global().async {
            box.set(pipe.fileHandleForReading.readDataToEndOfFile())
            reader.leave()
        }
        process.waitUntilExit()
        _ = reader.wait(timeout: .now() + 2)
        let text = String(decoding: box.get(), as: UTF8.self)
        if timedOut.isSet {
            return CommandResult(status: 124, output: text, timedOut: true)
        }
        return CommandResult(status: process.terminationStatus, output: text)
    }

    static func privileged(_ command: String, timeout: TimeInterval? = nil) -> CommandResult {
        run("/usr/bin/osascript", [
            "-e", "on run argv",
            "-e", "do shell script (item 1 of argv) with administrator privileges",
            "-e", "end run",
            command
        ], timeout: timeout)
    }

    static func tail() -> String {
        guard let file = try? FileHandle(forReadingFrom: URL(fileURLWithPath: logPath)) else {
            return "앱에서 시작한 터널의 로그가 여기에 표시됩니다."
        }
        defer { try? file.close() }
        guard let size = try? file.seekToEnd() else { return "" }
        try? file.seek(toOffset: size > 48_000 ? size - 48_000 : 0)
        return String(decoding: (try? file.read(upToCount: 48_000)) ?? Data(), as: UTF8.self)
    }
}

private final class DataBox: @unchecked Sendable {
    private let lock = NSLock()
    private var data = Data()
    func set(_ new: Data) { lock.lock(); data = new; lock.unlock() }
    func get() -> Data { lock.lock(); defer { lock.unlock() }; return data }
}

/// Asks before quitting while a tunnel is (or may be) still managing the network.
@MainActor
private final class AppDelegate: NSObject, NSApplicationDelegate {
    static var warning: (() -> String?)?

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard let text = AppDelegate.warning?() else { return .terminateNow }
        let alert = NSAlert()
        alert.messageText = "지금 앱을 종료할까요?"
        alert.informativeText = text
        alert.addButton(withTitle: "취소")
        alert.addButton(withTitle: "그래도 종료")
        NSApp.activate(ignoringOtherApps: true)
        return alert.runModal() == .alertSecondButtonReturn ? .terminateNow : .terminateCancel
    }
}

@MainActor
private final class TunnelModel: ObservableObject {
    @Published var state: TunnelState = .unavailable
    @Published var phase: Phase = .idle
    @Published var message: String?
    @Published var waitReason: [String] = []
    @Published var log = ""
    let executable = Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/tb").path
    private var pollStarted: Date?

    private var command: String {
        "/usr/bin/env -u TB_STATE_FILE " + Command.shellWord(executable)
    }

    private nonisolated static func snapshot(executable: String) -> (TunnelState, [String], String) {
        let result = Engine.run("/usr/bin/env", ["-u", "TB_STATE_FILE", executable, "status", "--brief", "--reason"], timeout: 10)
        return (
            TunnelState.parse(status: result.status, output: result.output),
            TunnelState.parseReason(status: result.status, output: result.output),
            Engine.tail()
        )
    }

    private func readState() async -> TunnelState {
        let executable = executable
        return await Task.detached { Self.snapshot(executable: executable).0 }.value
    }

    func refresh() {
        // A poll that never came back (should not happen: it has a timeout)
        // must not block refreshing forever.
        if let started = pollStarted, Date().timeIntervalSince(started) < 15 { return }
        pollStarted = Date()
        let executable = executable
        Task {
            let snapshot = await Task.detached { Self.snapshot(executable: executable) }.value
            state = snapshot.0
            waitReason = snapshot.1
            log = snapshot.2
            pollStarted = nil
        }
    }

    func start(wireGuard: Bool, portText: String) {
        guard state == .off && phase == .idle else { return }
        guard let port = PortInput.parse(portText) else {
            message = PortInput.message
            return
        }
        guard let wifi = CWWiFiClient.shared().interface()?.interfaceName else {
            message = "Mac의 Wi-Fi 인터페이스를 찾을 수 없습니다."
            return
        }
        // The log resides under a root-controlled directory. Replace it using a new file.
        let script = Command.startScript(
            command: command,
            arguments: Command.upArguments(wifi: wifi, port: port, wireGuard: wireGuard),
            logPath: Engine.logPath,
            uid: getuid())
        phase = .starting
        message = nil
        Task {
            let result = await Task.detached { Engine.privileged(script, timeout: 120) }.value
            if result.timedOut {
                message = "관리자 인증이 시간 안에 끝나지 않았습니다. 다시 시도하세요."
            } else if result.status != 0 {
                message = result.output.trimmingCharacters(in: .whitespacesAndNewlines)
            } else {
                var current = TunnelState.off
                for _ in 0..<16 {
                    current = await readState()
                    state = current
                    if current != .off { break }
                    try? await Task.sleep(for: .milliseconds(250))
                }
                if current == .off {
                    message = "터널을 시작하지 못했습니다. 로그를 확인하세요."
                }
            }
            phase = .idle
            refresh()
        }
    }

    /// Stop (waiting/active) or recover (stale). `tb stop` waits for the
    /// process, escalates to SIGKILL and restores the network by itself; this
    /// only adds a time limit for the whole request and re-reads the state
    /// afterwards, so the button is never left disabled.
    func stopOrRecover() {
        guard phase == .idle else { return }
        let verb: String
        switch state {
        case .waiting, .active: verb = " stop"
        case .stale: verb = " down"
        default: return
        }
        phase = .stopping
        message = nil
        let script = command + verb
        Task {
            let result = await Task.detached { Engine.privileged(script, timeout: 90) }.value
            var current = await readState()
            // The process may need a moment to disappear after the command returned.
            for _ in 0..<10 where current != .off && current != .stale {
                try? await Task.sleep(for: .milliseconds(500))
                current = await readState()
            }
            state = current
            let verdict = StopReport.verdict(after: current)
            var text = StopReport.summary(result.output)
            if result.timedOut {
                text = "중지 요청이 90초 안에 끝나지 않았습니다."
            } else if result.status != 0 {
                text = result.output.trimmingCharacters(in: .whitespacesAndNewlines)
            }
            if verdict == .clean && (result.timedOut || result.status != 0) {
                message = "터널은 꺼졌지만 정리 확인에 실패했습니다: \(text)"
            } else if verdict == .clean {
                message = StopReport.message(for: verdict, summary: text)
            } else {
                message = [text, StopReport.message(for: verdict, summary: "")].compactMap { $0 }
                    .filter { !$0.isEmpty }.joined(separator: "\n")
            }
            phase = .idle
            refresh()
        }
    }
}

/// Explains why the wait phase has not finished, from the reason code the
/// `tb` process wrote (see `waitstate.rs`). Unknown or missing codes fall back
/// to the generic hotspot hint.
private func waitingMessage(_ reason: [String]) -> String {
    func arg(_ i: Int) -> String { i < reason.count ? reason[i] : "?" }
    switch reason.first ?? "" {
    case "other-default":
        return "기본 네트워크가 다른 연결(\(arg(1)))입니다. Wi-Fi가 핫스팟에 연결돼 있어도 USB·이더넷 등 다른 연결이 우선이면 대기가 끝나지 않습니다. 그 연결을 끄세요."
    case "phone-offlink":
        return "폰 주소(\(arg(1)))가 현재 Wi-Fi 네트워크 안에 없습니다. 핫스팟에 연결했는지 확인하세요."
    case "probing":
        return "핫스팟에 연결됨. 폰 앱의 프록시(\(arg(1)))를 확인하는 중입니다…"
    case "proxy":
        return "Wi-Fi는 연결됐지만 폰 앱의 프록시(\(arg(1)):\(arg(2)))에 접속할 수 없습니다. 폰 앱이 실행 중인지, 포트가 폰 앱과 같은지, 연결한 Wi-Fi가 폰 핫스팟이 맞는지 확인하세요. (\(arg(3)))"
    case "changed":
        return "점검하는 동안 네트워크가 바뀌었습니다. 다시 확인하는 중입니다…"
    case "configuring":
        return "핫스팟 확인됨. 터널을 설정하는 중입니다…"
    default:
        return "Mac을 휴대폰 핫스팟에 연결하세요."
    }
}

@main
@MainActor
private struct TetherBypassApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var model: TunnelModel
    @AppStorage("wireGuard") private var wireGuard = false
    @AppStorage("proxyPort") private var portText = String(PortInput.defaultPort)
    @Environment(\.openWindow) private var openWindow

    var body: some Scene {
        MenuBarExtra("TetherBypass", systemImage: model.state.icon) {
            let portValid = PortInput.parse(portText) != nil
            let controls = Controls.plan(state: model.state, phase: model.phase, portValid: portValid)
            VStack(alignment: .leading, spacing: 12) {
                Label(model.state.title, systemImage: model.state.icon)
                    .font(.headline)
                if model.phase != .idle {
                    ProgressView().controlSize(.small)
                }
                if model.state == .waiting {
                    Text(waitingMessage(model.waitReason))
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                if model.state == .off || model.state == .waiting || model.state == .active {
                    HStack {
                        Text("프록시 포트")
                        TextField("1080", text: $portText)
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 80)
                            .disabled(!controls.portEditable)
                    }
                    if !portValid {
                        Text(PortInput.message).font(.callout).foregroundStyle(.red)
                    } else if !controls.portEditable {
                        Text("포트를 바꾸려면 먼저 중지하세요.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
                if controls.showStart {
                    Toggle("WireGuard 호환 모드", isOn: $wireGuard)
                        .disabled(!controls.portEditable)
                    Button("시작") { model.start(wireGuard: wireGuard, portText: portText) }
                        .keyboardShortcut(.defaultAction)
                        .disabled(!controls.startEnabled)
                }
                if controls.showStop {
                    Button(controls.stopTitle) { model.stopOrRecover() }
                        .disabled(!controls.stopEnabled)
                }
                if let message = model.message {
                    Text(message).font(.callout).foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
                Divider()
                HStack {
                    Button("로그 보기") {
                        openWindow(id: "log")
                        NSApp.activate(ignoringOtherApps: true)
                    }
                    Spacer()
                    // Asks for confirmation (AppDelegate) while a tunnel is active.
                    Button("메뉴바 앱 종료") { NSApp.terminate(nil) }
                }
            }
            .padding(16)
            .frame(width: 300)
            .task { model.refresh() }
        }
        .menuBarExtraStyle(.window)

        Window("TetherBypass 로그", id: "log") {
            ScrollView {
                Text(model.log)
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding()
            }
            .frame(minWidth: 440, minHeight: 260)
            .task { model.refresh() }
        }

        Settings {
            EmptyView()
        }
    }

    init() {
        let model = TunnelModel()
        _model = StateObject(wrappedValue: model)
        AppDelegate.warning = { QuitAdvice.warning(state: model.state, phase: model.phase) }
        Task { @MainActor in
            while !Task.isCancelled {
                model.refresh()
                try? await Task.sleep(for: .seconds(1))
            }
        }
    }
}
