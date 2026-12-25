import AVFoundation
import Foundation

/// Keeps the app running in the background by playing silence.
///
/// With the `audio` background mode and an active `.playback` session that is actually
/// rendering, iOS does not suspend the app, so the listeners keep serving while the screen is
/// locked. `.mixWithOthers` leaves other apps' audio alone. Main thread only.
final class BackgroundKeepAlive {
    private let log: ProxyLog
    private var engine: AVAudioEngine?
    private var player: AVAudioPlayerNode?
    private var observers: [NSObjectProtocol] = []
    private var watchdog: Timer?
    private(set) var isActive = false

    init(log: ProxyLog) {
        self.log = log
    }

    func start() {
        guard !isActive else { return }
        isActive = true
        installObservers()
        startAudio(reason: "시작")
        let timer = Timer(timeInterval: 15, repeats: true) { [weak self] _ in
            self?.ensureRunning(reason: "감시 타이머")
        }
        RunLoop.main.add(timer, forMode: .common)
        watchdog = timer
    }

    func stop() {
        guard isActive else { return }
        isActive = false
        watchdog?.invalidate()
        watchdog = nil
        for observer in observers {
            NotificationCenter.default.removeObserver(observer)
        }
        observers.removeAll()
        tearDownEngine()
        try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
        log.add("백그라운드 유지(무음 오디오) 중지")
    }

    private func startAudio(reason: String) {
        guard isActive else { return }
        tearDownEngine()
        do {
            let session = AVAudioSession.sharedInstance()
            try session.setCategory(.playback, mode: .default, options: [.mixWithOthers])
            try session.setActive(true)

            guard let format = AVAudioFormat(standardFormatWithSampleRate: 44_100, channels: 2),
                  let buffer = AVAudioPCMBuffer(pcmFormat: format, frameCapacity: 44_100) else {
                log.add("무음 버퍼를 만들 수 없음")
                return
            }
            buffer.frameLength = buffer.frameCapacity
            if let channels = buffer.floatChannelData {
                for channel in 0..<Int(format.channelCount) {
                    channels[channel].update(repeating: 0, count: Int(buffer.frameLength))
                }
            }

            let engine = AVAudioEngine()
            let player = AVAudioPlayerNode()
            engine.attach(player)
            engine.connect(player, to: engine.mainMixerNode, format: format)
            engine.prepare()
            try engine.start()
            player.scheduleBuffer(buffer, at: nil, options: [.loops], completionHandler: nil)
            player.play()
            self.engine = engine
            self.player = player
            log.add("백그라운드 유지(무음 오디오) 동작 — \(reason)")
        } catch {
            log.add("무음 오디오 시작 실패(\(reason)): \(error.localizedDescription)")
        }
    }

    private func tearDownEngine() {
        player?.stop()
        engine?.stop()
        player = nil
        engine = nil
    }

    private func ensureRunning(reason: String) {
        guard isActive else { return }
        if engine?.isRunning != true || player?.isPlaying != true {
            startAudio(reason: reason)
        }
    }

    private func installObservers() {
        let center = NotificationCenter.default
        let session = AVAudioSession.sharedInstance()

        observers.append(center.addObserver(forName: AVAudioSession.interruptionNotification,
                                            object: session, queue: .main) { [weak self] note in
            guard let raw = note.userInfo?[AVAudioSessionInterruptionTypeKey] as? UInt,
                  let type = AVAudioSession.InterruptionType(rawValue: raw) else { return }
            switch type {
            case .began:
                self?.log.add("오디오 인터럽트 시작 (통화 등)")
            case .ended:
                self?.startAudio(reason: "인터럽트 종료")
            @unknown default:
                break
            }
        })

        observers.append(center.addObserver(forName: AVAudioSession.routeChangeNotification,
                                            object: session, queue: .main) { [weak self] _ in
            // Rebuilding inside the notification is discouraged; hop once.
            DispatchQueue.main.async { self?.ensureRunning(reason: "오디오 경로 변경") }
        })

        observers.append(center.addObserver(forName: AVAudioSession.mediaServicesWereResetNotification,
                                            object: session, queue: .main) { [weak self] _ in
            self?.startAudio(reason: "미디어 서비스 재설정")
        })

        observers.append(center.addObserver(forName: .AVAudioEngineConfigurationChange,
                                            object: nil, queue: .main) { [weak self] note in
            DispatchQueue.main.async {
                guard let self, let changed = note.object as? AVAudioEngine, changed === self.engine else { return }
                self.startAudio(reason: "오디오 엔진 구성 변경")
            }
        })
    }
}
