# tb (desktop)

테더링한 폰에서 돌아가는 SOCKS5 프록시(무인증, TCP 1080, CONNECT + UDP ASSOCIATE)로
PC 의 **모든** 트래픽을 보내는 TUN 터널입니다. TUN 이 시스템 기본 경로가 되므로,
PC 에서 켠 다른 VPN 클라이언트의 암호화된 바깥 패킷도 프록시를 거칩니다.

## Windows에서 핫스팟 연결 전에 실행

1. `tb.exe`를 더블클릭해 GUI를 엽니다. **프록시 포트**에 폰 앱에 표시된 포트를 입력하고(기본 1080, 1~65535의 숫자만 가능, 다음 실행에도 기억됨) **핫스팟 대기 시작**을 누른 뒤 관리자 권한을 허용합니다. 포트는 중지된 상태에서만 바꿀 수 있습니다.
2. **핫스팟 연결 대기 중**이 표시되면 폰 핫스팟에 연결합니다.
3. Wi-Fi 사설 IPv4 게이트웨이의 해당 포트에서 SOCKS5 TCP·UDP 검사를 통과하면 자동으로 터널을 시작합니다. 핫스팟에는 연결됐는데 검사가 계속 실패하면 GUI에 '폰 앱 프록시(포트 N)에 연결되지 않습니다' 안내가 나옵니다. 폰 앱의 포트와 같은지 확인하고, **종료 및 복구**로 멈춘 뒤 포트를 고쳐 다시 시작하세요.

대기 중에는 모든 Wi-Fi 어댑터에서 공인 IPv4 방향 통신, IPv6, TCP·UDP 53번 포트를 차단합니다.
사설 IPv4 대역과 DHCP는 폰 연결을 위해 열어 둡니다. 전체 경로는 프록시 검사 후 전환됩니다.
**종료 및 복구**를 누르거나 창을 닫으면 작업 프로세스에 종료를 요청하고 네트워크 설정을 복구합니다. 10초 안에 끝나지 않으면 작업 프로세스를 강제 종료하고 `tb down` 과 같은 복구를 실행합니다. 어떤 경우든 마지막에 남은 상태 파일·방화벽 규칙·터널 경로가 없는지 확인해 결과를 표시하고, 남은 것이 있으면 목록과 수동 명령을 보여 줍니다. **복구** 버튼은 비정상 종료 뒤 남은 설정을 언제든 다시 정리합니다. 복구가 진행 중일 때 창을 닫으면 끝난 뒤 닫히며, 복구에 실패한 채 닫으려 하면 경고합니다.
콘솔에서는 `tb wait [--port N]`로 대기를 시작하고 Ctrl-C로 종료합니다. USB 테더링은 연결 후 `tb up`으로 시작합니다.
터널 실행 중에는 폰 프록시 응답 확인에 3회 연속 실패하면 자동으로 종료하고 설정을 복구합니다.
프로세스를 강제 종료했다면 관리자 권한으로 `tb down`을 실행하세요.

## 빌드

```sh
cargo build --release        # target/release/tb
cargo test                   # 단위 + 통합 테스트 (루프백만 사용, 권한 불필요)
```

엔진은 `tun` 0.8.17 + `ipstack` 1.1.1 (버전 고정) 위에 직접 만든 SOCKS5 클라이언트입니다.

Windows: `wintun.dll` 을 <https://www.wintun.net> 에서 받아 `tb.exe` 와 같은 폴더에 두어야 합니다.

## 사용

```sh
tb probe                     # 폰 프록시 점검만 (권한 불필요)
sudo tb up                   # 터널 시작, Ctrl-C 로 종료하면 전부 원복
tb up --dry-run              # 실행할 시스템 명령만 출력 (권한 불필요)
sudo tb down                 # 비정상 종료(kill -9 등) 뒤 원복
tb status
```

`tb up` 이 하는 일 (순서대로)

1. 기본 경로의 게이트웨이/인터페이스 감지 → 게이트웨이 = 폰 (`--phone` 으로 변경)
2. 프록시 점검: SOCKS5 인사, CONNECT 1.1.1.1:443, UDP ASSOCIATE 로 DNS 왕복
3. TUN 생성, `0.0.0.0/1`·`128.0.0.0/1`·`::/1`·`8000::/1` 을 TUN 으로 (원래 default 는 그대로)
4. 킬 스위치: 핫스팟 인터페이스에서 서브넷 밖으로 직접 나가는 패킷 차단
   (macOS: pf 앵커 `com.apple/tb-killswitch`, Windows: 방화벽 규칙 `tb-killswitch`)
5. 시스템 DNS 를 `--dns` (기본 1.1.1.1, 1.0.0.1) 로 변경
6. 바꾼 내용을 상태 파일(`/var/run/tb.state`, Windows `%ProgramData%\tb\tb.state`)에 기록

옵션

| 옵션 | 설명 |
|---|---|
| `--phone <ip>` `--port <n>` | 프록시 주소 (기본: 게이트웨이, 1080) |
| `--dns a,b` | 터널 동안 쓸 DNS |
| `--no-killswitch` | 킬 스위치 끔 |
| `--capture-scoped` | [실험, macOS] 물리 인터페이스에 묶인 트래픽을 차단 대신 pf `route-to` 로 TUN 에 넣음 |
| `--takeover-default` | [실험, macOS] IPv4 default 경로 자체를 TUN 으로 교체 (IPv4 반쪽 경로는 만들지 않음) |
| `--primary-service` | [실험, macOS] TUN 을 네트워크 서비스로 등록하고 핫스팟 서비스를 `PrimaryRank=Never` 로 (VPN 중첩용) |
| `--mtu <n>` | TUN MTU (기본 1500) |
| `--udp-timeout <초>` | UDP 흐름 유휴 종료 (기본 300; DNS(53) 흐름은 15초) |
| `-v` / `-vv` / `-vvv` | 명령 / 흐름 / 패킷 수준 로그 |

## macOS 메뉴바 앱

릴리스 ZIP(`TetherBypass-*-macOS-arm64.zip`)을 받았다면 압축을 풀고 `TetherBypass.app`을 **응용 프로그램(Applications) 폴더로 옮긴 뒤** 실행하세요. 직접 빌드한 경우에는 아래 내용을 따릅니다.

개발 환경에서 `desktop/macos/build-app.sh`를 실행하면 `desktop/target/TetherBypass.app`이 생성됩니다. Finder에서 앱을 열고 메뉴바의 네트워크 아이콘을 클릭하세요. **시작**을 누른 뒤 macOS 관리자 인증 창을 승인하고 휴대폰 핫스팟에 연결합니다. WireGuard를 함께 쓰려면 시작 전에 **WireGuard 호환 모드**를 켜세요.

**프록시 포트** 입력란에 폰 앱이 표시하는 포트를 입력하세요(기본 1080, 1~65535 숫자만 허용, 값은 저장됩니다). 이 값이 `tb up --port N`으로 전달됩니다. 터널이 대기 중이거나 실행 중일 때는 포트를 바꿀 수 없으므로 먼저 중지하세요. 폰 앱의 포트와 다르면 핫스팟에 연결해도 대기 상태에서 넘어가지 않습니다.

앱은 터미널에서 실행한 시스템 터널의 상태도 표시합니다. **중지**(상태가 "복구 필요"이면 **네트워크 복구**)는 항상 끝까지 진행됩니다. `tb stop`이 종료를 요청하고 최대 10초 기다린 뒤에도 프로세스가 남으면 확인한 `tb`만 강제 종료하고(SIGKILL) 상태 파일로 경로·DNS·방화벽을 복구합니다. 마지막에 상태 파일과 방화벽 규칙(pf 앵커)이 남지 않았는지 확인하고 결과를 표시하며, 남았다면 무엇이 남았는지 알려 줍니다. 중지 중에는 "중지하는 중…"이 표시되고, 요청이 90초 안에 끝나지 않으면 앱이 요청을 중단하고 상태를 다시 읽어 버튼을 되살립니다. 터널이 켜져 있는 동안 **메뉴바 앱 종료**(⌘Q 포함)를 누르면 터널이 계속 남는다는 확인창이 먼저 표시됩니다. 터널은 별도 세션(`--detach`)으로 실행되어 관리자 셸이 끝나도 SIGHUP을 받지 않습니다. **로그 보기**에는 메뉴바에서 시작한 터널의 로그가 표시되며, 터미널에서 시작한 터널은 해당 터미널에서 로그를 확인할 수 있습니다. 빌드 스크립트는 이 Mac에서 테스트할 수 있도록 앱을 임시 서명합니다.

## 핫스팟 연결 전 대기와 자동 종료

macOS에서 Wi-Fi가 `en0`라면 핫스팟에 연결하기 전에 다음 명령을 실행합니다.

```sh
sudo tb up --wait en0 -v
```

`networksetup -listallhardwareports`로 장치 이름을 확인하세요. 대기 중에는 지정한 인터페이스에서 DHCP와 로컬 프록시 통신에 필요한 트래픽을 허용하고 외부로 나가는 새 연결을 차단합니다. 기존 연결과 다른 인터페이스에는 차단을 보장하지 않습니다. 현재 Wi-Fi도 영향을 받습니다. Ctrl-C로 취소하면 방화벽을 복구합니다.

지정한 장치가 기본 경로가 되면 게이트웨이의 프록시를 점검하고 성공 시 TUN·라우팅·DNS를 설정합니다. SSID는 확인하지 않습니다. 주소가 고정된 폰은 `--phone`으로 지정할 수 있습니다. `--wait en0 --dry-run`은 대기 단계만 출력합니다. WireGuard 중첩 옵션도 함께 사용할 수 있습니다.

대기 중인 이유는 상태 파일에 기록되고 `tb status --brief --reason`의 둘째 줄(탭 구분)로 읽을 수 있습니다. 메뉴바 앱은 이를 다음처럼 표시합니다: 연결 안 됨 → "Mac을 휴대폰 핫스팟에 연결하세요."; 기본 경로가 다른 장치(USB·이더넷) → 그 장치를 끄라는 안내; Wi-Fi는 연결됐지만 프록시 접속 실패 → 폰 앱 실행 여부·포트·Wi-Fi 확인 안내(주소와 포트 표시); 점검 중 네트워크 변경 → 재확인 중; 점검 통과 → 터널 설정 중. `-v`에서는 이유가 바뀔 때만 로그에 기록합니다.

터널이 켜지면 일반 실행에서도 원래 USB 또는 Wi-Fi 장치와 IPv4 설정을 약 2초 간격으로 확인합니다. 연속 두 번 연결이 사라지거나 주소가 바뀌면 종료하고 설정을 복구합니다. 같은 주소를 유지한 채 다른 Wi-Fi로 전환하면 감지하지 못할 수 있습니다.

## VPN 과 함께 쓰기 (macOS)

VPN 바깥 패킷까지 폰 앱을 거치게 하려면 세 옵션을 같이 쓰고, `tb up` 을 **먼저** 켠 뒤 VPN 을 켭니다.

```sh
sudo tb up --takeover-default --capture-scoped --primary-service -v
# 그다음 VPN 앱 연결
```

2026-12-25, iPhone 15 Pro 핫스팟 + WireGuard 앱(macOS)으로 확인한 결과:
VPN 이 기본 네트워크(utun12)가 되고, 공인 IP 는 VPN 출구, 2분 동안 12/12 성공,
VPN 경유 3 MB 다운로드 5.3 MB/s. 다른 VPN 앱(Tailscale·ProtonVPN 등)은 아직 확인하지 않았습니다.

왜 세 개가 다 필요한가 (실측으로 찾은 원인):

- 옵션 없이: TUN 의 반쪽 경로(`0/1`, `128/1`)가 VPN 의 default 보다 구체적이라 VPN 안쪽 트래픽이
  VPN 을 건너뛰고, VPN 바깥 패킷은 en0 로 나가려다 킬 스위치에 막힙니다 (누출 없이 실패).
- `--takeover-default`: 반쪽 경로 대신 default 를 TUN 으로 바꿔, VPN 이 붙으면 VPN 의 default 가 이깁니다.
- `--capture-scoped`: en0 에 묶인 소켓의 패킷도 pf `route-to` 로 TUN 에 넣습니다. 일반 소켓은 이걸로
  충분하지만, NetworkExtension VPN 은 **묶은 인터페이스로 들어온 응답만** 받아서 TUN 으로 돌아온
  WireGuard 핸드셰이크 응답을 버립니다 (tcpdump 로 확인: 148 B 요청과 92 B 응답이 TUN 에 다 보이는데 5초마다 재시도).
- `--primary-service`: TUN 을 서비스로 등록하고 핫스팟 서비스를 기본 후보에서 빼면, VPN 이 처음부터
  바깥 소켓을 TUN 에 묶어 응답도 TUN 으로 받습니다. macOS 가 이 `PrimaryRank` 값을 실행 중에 지우는 일이
  있어(원인 미상) `tb` 가 0.5초마다 확인해 다시 겁니다 (`-v` 로그에 `[정보] … 다시 설정합니다 (마지막 확인 N ms 전, 누적 K회)`).
  이 값은 **VPN 이 연결 중/연결됨일 때만** 걸고(`scutil --nc list` 로 판단), VPN 을 끄면 자동으로 지웁니다.
  예전에는 항상 걸어 두어 VPN 이 꺼진 상태에서 인터넷이 전부 안 되는 문제가 있었습니다. 예전처럼 항상 걸려면 `--primary-always`.

주의

- `tb` 가 강제 종료(kill -9)되면 핫스팟 서비스가 `PrimaryRank=Never` 로 남아 인터넷이 안 될 수 있습니다.
  `sudo tb down` 으로 지우거나 재부팅하면 풀립니다.
- ZeroTier 처럼 가상 네트워크 서비스(`feth*`)를 만드는 앱이 켜져 있으면, VPN 이 TUN 대신 그쪽을
  물리 인터페이스로 고를 수 있습니다 (한 번 관찰됨, 그때는 VPN 이 TUN 을 골랐음).
- ZeroTier(`zerotier-one`)는 UDP 9993 을 핫스팟 주소에 직접 묶어 쓰고, 피어마다 UDP 흐름(=폰의 SOCKS5 UDP ASSOCIATE)이
  하나씩 생깁니다. 폰은 연결된 UDP 로 중계하므로 **ZeroTier 가 같은 원격 주소로 보낸 흐름의 응답만** 받습니다.
  `tb` 를 켠 직후에는 ZeroTier 의 기존 경로(전에 배운 공인 주소·포트)가 낡아서, 새 경로를 배우는 1~2분 동안
  `zerotier-cli info` 가 OFFLINE 이거나 피어가 `-1` 로 보일 수 있습니다. 2~3분 뒤에도 OFFLINE 이면 아래 진단을 보내 주세요.
  WireGuard 같은 전체 터널 VPN 을 켠 상태에서는 ZeroTier 패킷(출발지 = 핫스팟 주소)이 VPN 서버에서 버려지는 것이
  일반적인 ZeroTier+VPN 문제와 같은 원인일 수 있습니다 (코드로 추정만 했고 실기 미검증).
- VPN 이 IPv4 전용이면 IPv6 는 VPN 을 거치지 않고 TUN → 폰 으로 바로 나갑니다 (폰 데이터인 건 같음).
- 핫스팟 서브넷의 IPv6 주소(폰 자신)로 가는 연결도 TUN 으로 들어가 실패합니다 (예: 포트 62078). 알려진 문제.
- WireGuard 설정에 `PersistentKeepalive = 25` 를 넣으세요. UDP 흐름은 유휴 300초 뒤 닫히고(`--udp-timeout`),
  닫힌 뒤 서버가 먼저 보내는 패킷은 버려집니다. keepalive 가 있으면 흐름이 계속 유지됩니다.
- 핫스팟 서브넷의 IPv6 주소(폰 자신)는 이제 pf 에서 en0 직통으로 통과시킵니다 (위 '알려진 문제' 수정 시도, 실기 미검증).

### 끊김/먹통 진단 (sudo 필요, 직접 실행)

```sh
sudo tb up --wait en0 --port 11080 -v --takeover-default --capture-scoped --primary-service   # 터미널 A
sudo tcpdump -ni utunN udp port 51820        # 터미널 B (utunN 은 tb 가 출력한 TUN 이름)
scutil <<< "show State:/Network/Service/$(scutil <<< 'list State:/Network/Service/[^/]+/IPv4' | grep -o '[0-9A-F-]\{36\}' | head -1)"   # PrimaryRank 확인(서비스 ID 는 networksetup 순서로 확인)
scutil --nc list ; scutil --nwi ; route -n get default ; route -n get 1.1.1.1
```

- VPN 끈 상태: `curl -sI https://1.1.1.1`, `ping -c1 1.1.1.1`(ICMP 는 터널 불가, 실패해도 정상), `dscacheutil -q host -a name example.com`, `scutil --nwi` 의 기본 인터페이스가 TUN 이어야 합니다. 안 되면 `-v` 로그의 `VPN 상태:` 와 `PrimaryRank` 줄을 보내 주세요.
- ZeroTier 진단 (읽기 전용): `zerotier-cli info ; zerotier-cli listpeers ; zerotier-cli -j status | grep -A8 listeningOn` —
  `listpeers` 의 `경로;마지막송신;마지막수신(ms)` 에서 PLANET 수신이 계속 갱신되는지 봅니다.
  sudo 로: `sudo tcpdump -ni utunN udp port 9993`(터널 쪽 송수신 모두 보여야 함), `sudo tcpdump -ni en0 udp port 9993`
  (폰 프록시 포트 외로 나가는 패킷이 보이면 누출), `sudo pfctl -a com.apple/tb-killswitch -sr`.
  송신만 보이고 수신이 없으면 폰 쪽 중계/NAT 문제, 수신이 보이는데 `zerotier-cli` 가 갱신되지 않으면 로컬 전달 문제입니다.
- 끊김 시 로그: `PrimaryRank=Never 가 사라져 … (마지막 확인 N ms 전, 누적 K회)` 가 끊김 순간과 겹치는지, `UDP … 실패`, `TCP … 실패` 가 있는지.
- tcpdump: 핸드셰이크(148 B)에 대한 응답(92 B)이 TUN 에 보이는지, 유휴 때 25초마다 keepalive(32 B)가 오가는지.

## 테스트용 SOCKS5 서버

```sh
cargo run --example socks5_server -- 127.0.0.1:13080 shared   # per-assoc | unspec | shared
tb probe --phone 127.0.0.1 --port 13080
```
