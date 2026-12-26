# TetherBypass — Android

테더링으로 연결된 PC의 트래픽을 폰 OS의 NAT 대신 **폰에서 도는 앱의 소켓**으로 내보내기 위한
SOCKS5 프록시 앱입니다. PC 쪽 TUN 클라이언트가 모든 트래픽을 이 프록시로 보내면, 바깥으로 나가는
연결은 전부 이 앱이 셀룰러 네트워크에 묶어서 직접 여는 평범한 소켓이 됩니다.

- SOCKS5, 인증 없음, `CONNECT` + `UDP ASSOCIATE` (IPv4 / 도메인 / IPv6)
- 순수 Java, 외부 라이브러리·AndroidX·Gradle 없음. minSdk 26, targetSdk = 설치된 최신 플랫폼
- 패키지 `in.minori.haruka.tetherbypass`

## 빌드

Android SDK(`build-tools`, `platforms`)와 JDK만 있으면 됩니다.

```sh
./build.sh                      # → out/tetherbypass.apk (디버그 키로 서명됨)
```

SDK 위치·버전은 자동으로 찾고, `ANDROID_SDK_ROOT`, `BUILD_TOOLS_VERSION`, `ANDROID_PLATFORM`,
`TARGET_SDK`, `MIN_SDK`, `JAVA_HOME` 환경 변수로 바꿀 수 있습니다. 서명 키는 첫 빌드 때
`.keystore/`에 만들어지고 계속 재사용됩니다(지우면 `adb install -r`이 서명 불일치로 실패하므로
기존 앱을 먼저 삭제해야 합니다).

### 장기 배포용 APK

`./build.sh --release`는 `out/tetherbypass-release.apk`를 만듭니다. 기본 키스토어는 `.keystore/release.p12`, 비밀번호 파일은 `~/.config/tetherbypass/android-release.pass`입니다. 다른 위치는 `TB_RELEASE_KEYSTORE`와 `TB_RELEASE_PASSWORD_FILE`로 지정할 수 있습니다. 키 별칭은 `tetherbypass-release`입니다.

Android 개발자 인증에는 배포 APK의 서명 인증서 SHA‑256 지문을 등록합니다. 키스토어와 비밀번호는 비공개로 별도 백업하고 이후 배포에도 같은 키를 사용합니다. 같은 패키지의 디버그 APK가 설치돼 있으면 릴리스 APK로 설치를 전환할 때 기존 디버그 앱을 먼저 제거해야 합니다.

## 설치

```sh
~/Library/Android/sdk/platform-tools/adb install -r out/tetherbypass.apk
# 보안 폴더(사용자 150)가 있는 삼성 기기에서 권한 오류가 나면:
~/Library/Android/sdk/platform-tools/adb install --user 0 -r out/tetherbypass.apk
# 기기가 여러 대 연결돼 있으면 adb -s <serial> ...
```

## 사용

1. 폰에서 모바일 핫스팟 또는 USB 테더링을 켭니다.
2. 앱에서 **시작**. 알림 권한을 허용하면 실행 중 알림(통계, 중지 버튼)이 보입니다.
3. 연결 화면에 표시된 주소와 포트(기본 1080)를 PC 클라이언트의 SOCKS5 서버로 지정합니다.
   다른 휴대폰은 같은 주소와 포트를 [Wi-Fi 수동 HTTP 프록시](../README.md#다른-휴대폰-연결하기)에 입력합니다.
4. 삼성 기기에서는 **배터리 최적화 예외 설정**을 해 두어야 화면이 꺼진 뒤에도 유지됩니다.

**셀룰러 강제 사용**(기본 켬): 셀룰러 네트워크를 명시적으로 요청해서 DNS 조회와 모든 TCP/UDP 소켓을
그 네트워크에 바인딩합니다. 셀룰러가 준비되지 않았으면 Wi‑Fi로 우회하지 않고 연결을 실패시킵니다
(REP 3, network unreachable).

리스너는 와일드카드 주소에 바인딩되지만, 통신사 쪽에서 프록시를 쓰지 못하도록 사설/링크로컬/루프백
주소에서 온 클라이언트만 받습니다(`Socks5Server.setPrivateClientsOnly`).

## 구조

| 경로 | 내용 |
| --- | --- |
| `src/in/minori/haruka/tetherbypass/core/` | 플랫폼 독립 코어(`android.*` import 없음): `Socks5Server`, `Outbound`, `DirectOutbound`, `Stats`, `Main` |
| `src/in/minori/haruka/tetherbypass/` | `ProxyService`(포그라운드 서비스), `CellularOutbound`, `MainActivity`, `NetInfo`, `LogBuffer`, `Fmt` |
| `tools/` | 데스크톱 JVM 실행 스크립트와 Python 테스트 |

## 테스트

코어는 데스크톱 JVM에서 그대로 돕니다.

```sh
tools/run-core.sh 12080                                   # 코어만 컴파일해서 실행
python3 tools/http_proxy_test.py 12080                    # 모바일 HTTP 프록시와 SOCKS5 공존
python3 tools/tcp_test.py       --proxy 127.0.0.1:12080   # CONNECT: 응답 코드, 주소 유형, half-close, 동시성
python3 tools/udp_assoc_test.py --proxy 127.0.0.1:12080   # UDP ASSOCIATE: DNS, full-cone, 종료 처리
curl --socks5-hostname 127.0.0.1:12080 https://example.com

# 유휴 타임아웃(기본 120초)을 줄여서 확인
JAVA_OPTS=-Dtetherbypass.udpIdleMs=6000 tools/run-core.sh 12080
python3 tools/udp_assoc_test.py --proxy 127.0.0.1:12080 --idle 6
```

폰에서 실행 중인 앱도 같은 네트워크에서 같은 방식으로 확인할 수 있습니다
(`tcp_test.py`는 프록시가 이 컴퓨터에 있을 때만 의미가 있습니다).

```sh
python3 tools/udp_assoc_test.py --proxy <폰 주소>:1080 --ipv6
curl --socks5-hostname <폰 주소>:1080 https://api.ipify.org   # 셀룰러 쪽 공인 주소가 나와야 함

# 화면을 끄거나 백그라운드로 보낸 뒤에도 살아 있는지: 10초마다 TCP 1회 + UDP DNS 1회 (한 번에 수백 바이트)
python3 tools/probe_loop.py --proxy <폰 주소>:1080 --interval 10 --duration 600
```

배터리 최적화 예외를 허용하면 삼성 설정의 앱 정보 > 배터리가 **제한 없음**으로 바뀝니다(Galaxy 실기기에서 확인).
