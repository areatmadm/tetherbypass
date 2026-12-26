# tetherbypass

휴대폰에서 프록시를 실행하고, 핫스팟에 연결된 컴퓨터나 다른 휴대폰의 트래픽을 중계합니다.
Mac과 Windows는 `tb`의 SOCKS5 터널을 쓰고, iPhone과 Android는 Wi-Fi의 수동 HTTP 프록시 설정을 쓸 수 있습니다.

```
PC 앱/VPN ─▶ 가상 NIC(utun) ─▶ tb ─SOCKS5─▶ 폰 앱 ─▶ 셀룰러
```

| 폴더 | 내용 | 상태 |
|---|---|---|
| [`ios/`](ios/) | iPhone 앱: SOCKS5 프록시 (TCP+UDP), 무음 오디오로 백그라운드 유지 | 시뮬레이터·실기기 빌드 및 핫스팟에서 동작 확인. 검증 보고는 중간에 끊김 |
| [`android/`](android/) | Galaxy 앱: SOCKS5 프록시, 포그라운드 서비스, 셀룰러 바인딩 | Galaxy 실기기에서 셀룰러 바인딩·Doze 확인. macOS에서 Wi-Fi 핫스팟 종단 테스트 통과 |
| [`desktop/`](desktop/) | `tb`: Rust CLI, 가상 NIC + 경로·킬스위치·DNS 설정 | macOS에서 iPhone·Galaxy Wi-Fi 핫스팟 종단 테스트 통과 (VPN 없이 / WireGuard 중첩). Windows 빌드 미검증 |

## 다른 휴대폰 연결하기

1. 인터넷을 공유할 iPhone 또는 Android에서 핫스팟을 켜고 TetherBypass의 **공유 시작**을 누릅니다.
2. 인터넷을 사용할 휴대폰에서 해당 핫스팟에 Wi-Fi로 연결합니다.
3. 연결된 Wi-Fi의 프록시 설정을 **수동**으로 바꾸고 공유하는 폰의 TetherBypass 화면에 표시된 주소와 포트를 입력합니다. 기본 포트는 `1080`입니다.

| 연결할 기기 | 프록시 메뉴 |
|---|---|
| iPhone | **설정 → Wi-Fi → 연결된 핫스팟의 ⓘ → 프록시 구성 → 수동** |
| Android | **설정 → Wi-Fi → 연결된 핫스팟 편집 → 고급 옵션 → 프록시 → 수동**. 메뉴 이름은 제조사에 따라 다릅니다. |

휴대폰에서는 Wi-Fi 프록시를 사용하는 앱의 HTTPS 연결과 일반 HTTP의 GET·HEAD 요청을 중계합니다. UDP나 Wi-Fi 프록시 설정을 무시하는 앱은 이 경로를 사용하지 않습니다. 사용이 끝나면 연결한 폰의 프록시 설정을 끕니다.

## iPhone에 직접 설치하기

외부 사용자는 저장소에 접근할 수 있다면 Mac에서 자신의 Apple 계정으로 실기기 빌드를 설치할 수 있습니다.

1. Xcode에서 [iOS 프로젝트](ios/TetherBypass.xcodeproj)를 엽니다.
2. **Xcode → Settings → Accounts**에 본인 Apple 계정을 추가합니다.
3. **TetherBypass 타깃 → Signing & Capabilities**에서 자동 서명을 켜고 본인 팀을 선택합니다. 기본 번들 ID를 사용할 수 없으면 `com.example.alex.tetherbypass` 같은 고유한 번들 ID로 바꿉니다.
4. iPhone을 연결해 실행 대상으로 선택하고 **Run**을 누릅니다. iPhone에 표시되는 기기 신뢰와 개발자 모드 안내를 따릅니다. 무료 Personal Team의 프로비저닝은 7일 후 만료되므로 Xcode에서 다시 빌드해 설치합니다. [Apple 실기기 개발자 모드](https://developer.apple.com/documentation/xcode/enabling-developer-mode-on-a-device/) · [Personal Team 제한](https://developer.apple.com/help/account/basics/about-your-developer-account/)

기존 개발 서명 IPA는 그 프로파일에 등록된 기기에서 설치할 수 있습니다. 미등록 기기에서 시험할 때는 기기 목록이 없는 무서명 IPA에 본인 Apple 계정의 개발 서명과 프로비저닝 프로파일을 적용해야 합니다. 이 프로젝트의 IPA 재서명 및 미등록 실기기 실행은 검증 대기 중입니다.

팀 내부 베타에는 Xcode Organizer의 **TestFlight Internal Only**를 사용합니다. App Store Connect에서 앱 접근 권한을 가진 내부 테스터에게만 빌드를 할당합니다. [Apple 내부 TestFlight 안내](https://developer.apple.com/help/app-store-connect/test-a-beta-version/add-internal-testers/)

## Galaxy + macOS 검증 결과

- Wi-Fi 핫스팟에서 프록시 TCP·UDP, 전체 터널 IPv4·IPv6 HTTPS 및 UDP DNS, Wi-Fi 직접 연결 차단과 종료 후 네트워크 복구를 확인했습니다.
- WireGuard 중첩에서 IPv4 HTTPS 요청 12회가 모두 VPN을 경유했습니다. IPv6 HTTPS는 `tb`를 경유했습니다.
- Mac에서 Galaxy가 제공하는 USB RNDIS를 인식했으나 네트워크 인터페이스가 생성되지 않아 USB 테더링 종단 테스트는 보류했습니다. **macOS용 USB RNDIS 드라이버는 후속 프로젝트**입니다.

macOS에서는 [메뉴바 앱](desktop/README.md#macos-메뉴바-앱)에서 터널을 시작하고 중지할 수 있습니다.
릴리스의 `TetherBypass-*-macOS-arm64.zip`을 풀고 `TetherBypass.app`을 **응용 프로그램(Applications) 폴더로 옮긴 뒤** 실행하세요. 처음 시작할 때 관리자 인증 창이 나타납니다.

## 터미널에서 빠른 사용 (iPhone 또는 Galaxy + Mac)

1. 폰에서 TetherBypass 실행 → 시작 (기본 포트 1080, 셀룰러 강제 켬)
2. Mac을 폰의 Wi-Fi 핫스팟에 연결
3. 점검, 그다음 터널:

```sh
cd desktop && cargo build --release
./target/release/tb probe                        # 권한 불필요
sudo ./target/release/tb up --wait en0 -v        # macOS에서 Wi-Fi 연결 전에 실행할 때 (Wi-Fi가 en0인 경우)
sudo ./target/release/tb up -v                   # VPN 안 쓸 때
sudo ./target/release/tb up --takeover-default --capture-scoped --primary-service -v   # VPN 쓸 때 (먼저 켜고 VPN 연결)
```

Ctrl-C 또는 물리 연결 해제 감지 시 터널을 종료하고 설정을 복구합니다. [연결 전 방화벽과 자동 종료 동작](desktop/README.md#핫스팟-연결-전-대기와-자동-종료)을 참고하세요.
비정상 종료 뒤에는 `sudo ./target/release/tb down`.

자세한 내용은 각 폴더의 README 를 보세요.
