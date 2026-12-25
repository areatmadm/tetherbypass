# tetherbypass

PC(macOS·Windows)를 내 폰 핫스팟에 붙였을 때, PC 트래픽을 폰 OS 의 테더링 NAT 대신
**폰에서 도는 앱의 소켓**으로 내보내는 개인용 토이 프로젝트입니다. VPN 을 켜도 VPN 의 바깥 패킷까지
폰 앱을 거칩니다.

```
PC 앱/VPN ─▶ 가상 NIC(utun) ─▶ tb ─SOCKS5─▶ 폰 앱 ─▶ 셀룰러
```

| 폴더 | 내용 | 상태 |
|---|---|---|
| [`ios/`](ios/) | iPhone 앱: SOCKS5 프록시 (TCP+UDP), 무음 오디오로 백그라운드 유지 | 시뮬레이터·실기기 빌드 및 핫스팟에서 동작 확인. 검증 보고는 중간에 끊김 |
| [`android/`](android/) | Galaxy 앱: SOCKS5 프록시, 포그라운드 서비스, 셀룰러 바인딩 | 실기기(SM-S921N)에서 셀룰러 바인딩·Doze 확인. macOS에서 Wi-Fi 핫스팟 종단 테스트 통과 |
| [`desktop/`](desktop/) | `tb`: Rust CLI, 가상 NIC + 경로·킬스위치·DNS 설정 | macOS에서 iPhone·Galaxy Wi-Fi 핫스팟 종단 테스트 통과 (VPN 없이 / WireGuard 중첩). Windows 빌드 미검증 |

## Galaxy + macOS 검증 결과

- Wi-Fi 핫스팟에서 프록시 TCP·UDP, 전체 터널 IPv4·IPv6 HTTPS 및 UDP DNS, Wi-Fi 직접 연결 차단과 종료 후 네트워크 복구를 확인했습니다.
- WireGuard 중첩에서 IPv4 HTTPS 요청 12회가 모두 VPN을 경유했습니다. IPv6 HTTPS는 `tb`를 경유했습니다.
- Mac에서 Galaxy가 제공하는 USB RNDIS를 인식했으나 네트워크 인터페이스가 생성되지 않아 USB 테더링 종단 테스트는 보류했습니다. **macOS용 USB RNDIS 드라이버는 후속 프로젝트**입니다.

## 빠른 사용 (iPhone 또는 Galaxy + Mac)

1. 폰에서 TetherBypass 실행 → 시작 (기본 포트 1080, 셀룰러 강제 켬)
2. Mac을 폰의 Wi-Fi 핫스팟에 연결
3. 점검, 그다음 터널:

```sh
cd desktop && cargo build --release
./target/release/tb probe                        # 권한 불필요
sudo ./target/release/tb up -v                   # VPN 안 쓸 때
sudo ./target/release/tb up --takeover-default --capture-scoped --primary-service -v   # VPN 쓸 때 (먼저 켜고 VPN 연결)
```

Ctrl-C 로 끄면 경로·방화벽·DNS·네트워크 서비스 설정이 모두 원래대로 돌아갑니다.
비정상 종료 뒤에는 `sudo ./target/release/tb down`.

자세한 내용은 각 폴더의 README 를 보세요.
