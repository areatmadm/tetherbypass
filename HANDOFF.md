# 인계문: tetherbypass (Grok Build 용)

작성: 2026-12-25. 이전 작업자: Claude Code. 이 문서만 읽고 이어서 작업할 수 있게 썼습니다.
먼저 [`README.md`](README.md), [`desktop/README.md`](desktop/README.md), [`android/README.md`](android/README.md) 를 읽으세요.

## 1. 목표 (사용자 요구)

개인용 토이 프로젝트 (사용자 본인 기기만, 본인 요금제). 본인 iPhone·Galaxy 를 핫스팟/USB 테더링으로
macOS·Windows PC 에 붙였을 때, PC 트래픽이 **폰 OS 의 테더링 NAT 가 아니라 폰에서 도는 앱의 일반 소켓**으로
나가게 한다. PC 에서 VPN 을 켜도 **VPN 바깥 패킷까지** 같은 경로로 나가야 한다.

```
PC 앱/VPN ─▶ 가상 NIC(utun) ─▶ tb ─SOCKS5(TCP+UDP ASSOCIATE)─▶ 폰 앱 ─▶ 셀룰러
```

사용자는 한국어로 대화합니다. 코드 주석은 영어, 사용자 메시지·CLI 출력은 한국어.

## 2. 현재 상태 한눈에

| 구성요소 | 위치 | 상태 |
|---|---|---|
| iPhone 앱 (Swift, Network.framework) | `ios/` | 빌드 OK (시뮬레이터·실기기). 실기기 iPhone 15 Pro 에서 핫스팟 위 프록시 동작 확인. 에이전트가 **보고 전에 중단**돼서 코드 리뷰·시뮬레이터 결과·백그라운드 유지 시간 미검증 |
| Android 앱 (순수 Java, Gradle 없음) | `android/` | 빌드·서명 OK, Galaxy 실기기 설치. UI·셀룰러 바인딩·Doze·제한 없음 확인. macOS에서 Galaxy Wi-Fi 핫스팟 종단 테스트 통과 |
| PC 클라이언트 `tb` (Rust) | `desktop/` | macOS에서 iPhone·Galaxy Wi-Fi 핫스팟 종단 테스트 통과 (VPN 없이 / WireGuard 중첩). Windows 빌드 미검증 |

## 3. 검증 결과 (2026-12-25)

### macOS + iPhone 15 Pro 핫스팟

- `tb probe`: TCP CONNECT, UDP ASSOCIATE(DNS 왕복), IPv6 CONNECT 모두 OK. 프록시 경유 공인 IP 는 폰 직접(NAT) 경유와 다름.
- VPN 없이 `sudo tb up`: IPv4/IPv6 경로가 utun 으로, DNS 는 1.1.1.1 로 변경, en0 직접 연결은 킬 스위치가 차단, 5 MB 다운로드 4.7 MB/s.
- WireGuard(macOS 앱) 중첩: `--takeover-default --capture-scoped --primary-service` 로 2분간 12/12 성공, VPN 경유 3 MB 다운로드 5.3 MB/s, 종료 후 시스템 설정 완전 복구.
- 테스트: `cargo test` 58개 통과 (46 단위 + 7 엔진 + 5 probe).

### macOS + Galaxy SM-S921N Wi-Fi 핫스팟

- Android 코어의 `tcp_test.py`와 `udp_assoc_test.py`는 이전에 Mac JVM과 실기기에서 통과했다. 이번에는 유선 ADB로 실기기를 제어하고 Mac의 테스트 트래픽은 Wi-Fi 핫스팟으로 보냈다.
- `tb probe`에서 TCP CONNECT, UDP ASSOCIATE(DNS 왕복), IPv6 CONNECT 통과. `udp_assoc_test.py --ipv6` 검사 8개와 1분간 TCP·UDP 반복 검사 12회도 통과했다.
- VPN 없이 `tb up` 실행 후 IPv4·IPv6 HTTPS와 UDP DNS 통과. Wi-Fi 인터페이스에 바인딩한 직접 HTTPS 연결은 차단됐다. Ctrl-C 종료 후 TUN과 상태 파일이 제거됐고 Wi-Fi 직접 연결과 기존 DNS 설정이 복구됐다.
- WireGuard 중첩은 `--takeover-default --capture-scoped --primary-service`를 적용한 `tb`를 먼저 실행하고 WireGuard를 켰다. IPv4 HTTPS 12회가 모두 VPN 경로에서 성공했고 외부 IPv4 주소가 Galaxy 단독 연결 때와 달라졌다. IPv6 HTTPS는 `tb` 경로에서 성공했다. 종료 후 두 TUN 인터페이스와 `tb` 상태 파일이 제거됐다.

## 4. VPN 중첩에서 알아낸 것 (가장 가치 있는 부분)

옵션 없이는 VPN 이 연결되지 않거나(바깥 패킷이 킬 스위치에 막힘) 일반 트래픽이 VPN 을 건너뜁니다. 원인은 세 겹이었습니다.

1. **반쪽 경로가 VPN 의 default 를 이김.** `0/1`+`128/1` 은 VPN 이 만드는 default 보다 구체적. → `--takeover-default` 일 때 IPv4 반쪽 경로를 만들지 않고 default 자체를 TUN 으로 교체 (원래 게이트웨이는 `-ifscope`).
2. **NetworkExtension VPN 은 자신이 묶은 인터페이스로 들어온 응답만 받음.** pf `route-to`(`--capture-scoped`) 로 바깥 패킷을 TUN 에 넣을 수는 있지만 응답이 TUN 으로 돌아오면 버려짐 (tcpdump 로 확인: 148 B 핸드셰이크와 92 B 응답이 TUN 에 다 보이는데 WireGuard 가 5초마다 재시도). → `--primary-service`: SCDynamicStore 에 TUN 서비스를 등록하고, 핫스팟 서비스에 `PrimaryRank Never` 를 걸어 VPN 이 바깥 소켓을 처음부터 TUN 에 묶게 함. `OverridePrimary` 는 쓰면 안 됨 (VPN 이 기본 네트워크를 못 가져감).
3. **macOS 가 실행 중에 `PrimaryRank` 키를 지움** (이번 실행에서 3회, 원인 미상). → `Platform::maintain` 이 2초마다 확인해 다시 걺 (`desktop/src/tunnel.rs` 의 maintain 루프, `desktop/src/sys/macos.rs` 의 `maintain`). 종료 시에는 maintain 을 먼저 멈추고 복구해야 함 (복구 직후 재설정 방지).

## 5. 알려진 문제 / 할 일 (우선순위 순)

1. **iOS 앱 코드 리뷰와 검증** (보고가 끊겼음). 확인할 것: 시뮬레이터가 아닌 실기기에서 백그라운드 유지(무음 오디오, `ios/TetherBypass/App/BackgroundKeepAlive.swift`)가 10분 이상 유지되는지, 화면 잠금 상태, 포트 1080 기본값, `ios/tools/run_tests.sh`·`bg_watch.py` 결과. 현재 iPhone 에는 테스트용으로 포트 **11080** 에서 떠 있음 (앱 기본값은 1080).
2. **핫스팟 서브넷의 IPv6 주소로 가는 연결이 TUN 으로 들어가 실패** (예: Mac 이 iPhone 의 IPv6 주소 포트 62078 에 접속 → `일반 SOCKS 서버 오류 (0x01)`). 핫스팟 IPv6 on-link 대역은 TUN 에서 제외해야 함.
3. **Windows 구현 컴파일·테스트.** `desktop/src/sys/windows.rs` 와 `cfg(windows)` 부분은 macOS 에서 단위 테스트(순수 함수)만 돌렸음. `wintun.dll` 필요(wintun.net, 미다운로드). Windows 의 VPN 중첩(`--primary-service` 에 해당하는 것)은 설계조차 안 됨.
4. **WireGuard 외 VPN 확인**: Tailscale(로그인 안 돼 있어 미확인), ProtonVPN, OpenVPN, wg-quick. ZeroTier 가 켜져 있으면 VPN 이 TUN 대신 `feth*` 를 고를 수 있음 (1회 관찰).
5. **`PrimaryRank` 를 누가 지우는지 규명**, 가능하면 폴링 대신 `SCDynamicStore` 알림으로 교체.
6. `tb` 강제 종료(kill -9) 후 `PrimaryRank=Never` 가 남아 인터넷이 안 될 수 있음 → `sudo tb down` 이 지움 (상태 파일 기반). 상태 파일이 없을 때(`stateless_cleanup`)는 이 키를 못 지우므로, 서비스 ID 를 찾아 지우는 정리를 추가할 것.
7. UDP 유휴 타임아웃 60 s → WireGuard 는 `PersistentKeepalive = 25` 권장. 장시간·실제 QUIC·OpenVPN-UDP 트래픽 미검증.
8. `clippy`/`rustfmt` 미설치 (설치는 승인받지 않음).

### 후속 프로젝트 · macOS용 Galaxy USB RNDIS 드라이버

Galaxy에서 USB 테더링을 켜자 Mac에서 RNDIS 제어·데이터 USB 인터페이스와 ADB가 보였다. macOS에 해당 네트워크 인터페이스가 생성되지 않아 USB 경유 종단 테스트는 보류했다. 별도 프로젝트에서 USBDriverKit·NetworkingDriverKit과 필요한 Apple 권한을 검토하고, 이더넷 인터페이스 등록과 DHCP 주소 할당을 검증한 뒤 `tb probe`와 전체 터널 테스트를 진행한다.

## 6. 아키텍처 메모

**`desktop/` (Rust, 크레이트 `tb`)** — 엔진은 `tun2proxy` 가 아니라 `tun 0.8.17` + `ipstack 1.1.1` + 자체 SOCKS5 클라이언트 (`socks5.rs`). 이유: tun2proxy 는 프록시 소켓을 물리 인터페이스에 묶을 방법이 없고, UDP BND.ADDR=0.0.0.0 처리와 타임아웃이 용도에 안 맞음.
- `main.rs` clap CLI: `up` / `down` / `probe` / `status`
- `tunnel.rs` `up` 오케스트레이션, 종료 가드(`guard.run()`), maintain 루프
- `sys/macos.rs` 경로(`route`), pf 앵커 `com.apple/tb-killswitch`, DNS(`networksetup`), SCDynamicStore(`scutil`), 되돌리기(`undo_cmds`)
- `state.rs` 되돌리기 작업을 **명령이 아닌 타입 있는 항목**으로 `/var/run/tb.state` 에 기록. 인자는 `undo_cmds` 에서 검증 후 명령으로 변환 (상태 파일이 변조돼도 임의 명령 실행 불가)
- `netbind.rs` 자기 프록시 소켓을 물리 인터페이스에 고정 (`IP_BOUND_IF`), `engine.rs` TCP=CONNECT, UDP=흐름당 ASSOCIATE 1개
- `tests/support/mod.rs` 테스트용 SOCKS5 서버 (세 가지 릴레이 방식)

**`ios/`** — Network.framework(`NWListener`/`NWConnection`). `Core/Socks5Server.swift`, `TCPSession.swift`, `UDPAssociation.swift`, `Nat64.swift`. UDP 는 TCP 와 같은 포트 번호의 UDP 리스너 하나를 공유하고 클라이언트 ip:port 로 구분. 셀룰러 강제는 `requiredInterfaceType = .cellular` (시뮬레이터에서는 무시). 백그라운드 유지는 무음 `AVAudioEngine`. 프로젝트는 손으로 쓴 `.xcodeproj`(objectVersion 77, 동기화 폴더). 실기기 빌드의 서명 팀은 Git에서 제외하는 `ios/Signing.local.xcconfig`에 `DEVELOPMENT_TEAM = <팀 ID>`로 설정한다.

**`android/`** — 순수 Java, `build.sh` 가 aapt2→javac→d8→zipalign→apksigner. `core/` 는 `android.*` 의존성이 없어 Mac JVM 에서도 실행 (`tools/run-core.sh <port>`). `ProxyService` 는 `specialUse` 포그라운드 서비스, `CellularOutbound` 가 셀룰러 `Network` 에 소켓을 `bindSocket`. 사설·로컬 대역 클라이언트만 허용(기본). 디버그 키스토어는 `android/.keystore/` (커밋 금지).

## 7. 실행 방법 요약

```sh
# Mac: 빌드와 테스트
cd desktop && cargo build --release && cargo test
./target/release/tb probe --phone <폰IP> --port <포트>      # 권한 불필요
./target/release/tb up --dry-run --phone <폰IP> --port <포트> # 실행할 명령만 출력

# 실제 터널 (sudo 필요 → 사용자가 직접 비밀번호 입력)
sudo ./target/release/tb up --phone 172.20.10.1 --port 1080 -v                       # VPN 없이
sudo ./target/release/tb up --phone 172.20.10.1 --port 1080 --takeover-default --capture-scoped --primary-service -v   # VPN 중첩 (tb 를 먼저 켜고 VPN 연결)
sudo ./target/release/tb down                                                          # 비정상 종료 후 복구

# Android 빌드/설치 (기기가 둘이면 -s, 삼성 보안 폴더 때문에 --user 0)
cd android && ./build.sh && adb install --user 0 -r out/tetherbypass.apk
```

iPhone 핫스팟 게이트웨이는 보통 `172.20.10.1`이다. Galaxy 핫스팟 주소는 Mac의 현재 기본 게이트웨이 또는 폰 앱의 테더링 IPv4 주소에서 확인한다. 프록시 파이썬 테스트: `ios/tools/`, `android/tools/` 의 `tcp_test.py`, `udp_test.py`/`udp_assoc_test.py` (표준 라이브러리만).

## 8. 환경

macOS 27.3 arm64, Xcode 27.1, Rust 1.92, Homebrew OpenJDK 21, Android SDK(build-tools 36, platform android-36), Go 없음. 실기기: iPhone 15 Pro(페어링됨), Galaxy SM-S921N(유선 ADB로 핫스팟 테스트), 그 외 Xiaomi 가 adb 에 잡혀 있으나 **건드리지 말 것**. 테스트 포트: iOS 11080, Android 코어 12080, 데스크톱 테스트 서버 13080 (겹치지 않게 썼음).

## 9. 지켜야 할 작업 규칙 (이번 세션에서 사용자와 합의됨)

- **다운로드는 사용자 승인 후에만.** 이번에 승인된 것은 crates.io 의존성뿐. `cargo install`, `rustup target add`, brew, `wintun.dll`, 툴체인 변경은 미승인.
- **sudo 는 사용자가 터미널에서 직접.** 비밀번호를 대신 입력하지 말 것. `tb up` 이 돌고 있는 터미널 탭은 사용자가 입력한 탭이라 에이전트가 Ctrl-C 를 보낼 수 없음 → 사용자에게 요청.
- **폰 시스템 설정은 건드리지 않기**: 핫스팟·Wi-Fi·모바일 데이터 토글, 배터리 설정(이 앱에 한해 사용자가 허용한 것 제외), 다른 앱. Mac 의 Wi-Fi 전환도 사용자가 함. 이번에 승인된 Mac 시스템 변경은 `tb` 가 하는 것(경로·pf·DNS·scutil)과, 사용자가 직접 입력한 `scutil` 명령뿐.
- 모바일 데이터는 몇 MB 이내로. 테스트 후 기기·시스템 상태 원복.
- 자기가 시작한 프로세스만 PID 로 종료.
- 완료·검증하지 않은 것을 됐다고 말하지 말 것. 미검증 항목은 명시.
- 개인정보(이름·이메일·계정·기기 시리얼·공인 IP·VPN 설정 이름)를 코드·문서·외부 요청에 넣지 말 것.

## 10. 법적·정책 메모

사용자는 "통신사 약관 문제이고 위법이 아니다"라고 했고, 이 프로젝트는 본인 기기·본인 회선·본인 PC 에서만 쓰는 개인 토이입니다. 코드는 폰 앱이 일반 앱 소켓으로 트래픽을 중계하는 구조이며, 통신사의 테더링 계량/약관 적용 여부는 코드로 보장되지 않고 확인된 바 없음 (이 프로젝트는 계량 우회 효과를 검증한 적이 없음, 폰 앱이 셀룰러로 보낸다는 것만 확인).
