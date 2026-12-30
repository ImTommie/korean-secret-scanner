# 개인정보검출기 (오프라인 소스코드 중요정보·개인정보 점검 도구)

소스코드 안에 남아 있는 **비밀번호·API 키·암호 키·개인정보·내부 인프라 정보**를 찾아내는 도구입니다.
인터넷이 없는 폐쇄망 PC에서 폴더째 복사해서 쓰는 것을 목표로 만들었습니다.

- Python 3.11 이상, **표준 라이브러리만 사용** → `pip install` 불필요
- **인터넷 통신 없음.** 정규식 + 형식 검증(체크섬, 날짜, IP 대역 등)만으로 판단 (키 유효성을 서버에 조회하지 않음)
- GUI(tkinter)와 명령줄(CLI) 모두 지원, 리포트는 HTML / CSV / JSON

## 실행 화면

**데스크톱 앱**: 폴더를 고르고 검사하면 위험한 순서대로 보여줍니다.

![데스크톱 앱 검사 결과](docs/app.png)

화면의 값은 모두 가상 데이터입니다.

## 무엇을 찾나요?

| 분류 | 탐지 항목 | 규칙 수 |
|---|---|---:|
| 👤 개인정보 | 주민등록번호, 휴대전화번호, 카드번호, 여권번호, 사업자번호, 이메일, 이름, IMSI·IMEI | 11 |
| 🔑 비밀번호·인증정보 | 하드코딩된 비밀번호, 설정 파일 비밀값, 인증 헤더, DB 연결 문자열 | 12 |
| ☁️ 클라우드 키·토큰 | AWS, Azure, GCP, GitHub, GitLab, Slack, JWT, 개인키 | 12 |
| 🔐 암호 키 | 코드에 적힌 암호 키, IV, Salt, JWT 서명키, 키스토어 비밀번호 | 24 |
| 📁 민감한 파일 | `.jks`, `.p12`, `.pfx`, `.pem`, `id_rsa`, `.npmrc` 등 | 5 |
| 🖥️ 내부 인프라 | 내부 IP, 서버 IP:포트, 내부 호스트명, 컨테이너 레지스트리 | 5 |
| ⚠️ 취약한 코드 | SSL 검증 끄기, CORS 전체 허용, 기본 계정 | 5 |
| 🧮 암호 알고리즘 | 취약 알고리즘(MD5, SHA-1, DES, RC4, ECB 등)과 사용 현황 | 28 |
| | **합계** | **102** |

## 파일 구성

```text
├─ run_gui.bat          앱 실행 (더블클릭)
├─ run_cli.bat          명령줄 실행
├─ app.pyw / scan.py    앱 / 명령줄 시작 파일
├─ config.toml          제외할 폴더, 확장자, 파일 크기 설정
├─ .secretignore        예외 목록
├─ secret_scanner/      프로그램 본체
│  ├─ core.py           파일 수집, 규칙 적용, 마스킹
│  ├─ validators.py     날짜, 체크섬, IP 대역 검증
│  ├─ gui.py            데스크톱 앱
│  ├─ cli.py            명령줄
│  └─ report.py         HTML, CSV, JSON 리포트
├─ rules/               탐지 규칙 (TOML)
├─ bench/               가상 데이터 생성과 성능 측정
├─ tools/               Python 자동 탐색 스크립트
└─ docs/                README 이미지
```

## 주요 기능

국내 개인정보 형식과 통신 식별번호를 검증하고, 폐쇄망에서 소스코드와 설정 파일을 점검할 수 있습니다.

| 항목 | 내용 |
|---|---|
| 국내 개인정보 | 주민등록번호(생년월일·성별자리 검증), 휴대폰, 카드(Luhn), 사업자번호(체크섬), 여권, 이름(항목명 + 성씨 검증) |
| 통신 식별번호 | IMSI(한국 MCC 450), IMEI(Luhn), MSISDN(+82) |
| 암호 사용 점검 | 하드코딩된 키·IV·Salt, 취약 알고리즘(MD5·SHA-1·DES·RC4·ECB·고정 IV·구 TLS) — KISA 암호 이용 안내서 기준 |
| 폐쇄망 운영 | 외부 의존성 0, 규칙을 코드 수정 없이 TOML 로 추가, 규칙 세트 ID 로 리포트 추적 |
| 결과 표시 | GUI에서 화면 마스킹 선택 가능. 리포트는 탐지한 값을 마스킹하고 해당 줄의 문맥과 파일 위치를 포함 |

## 탐지 성능

가상 데이터 66개 파일에 포함된 정답 302건과 오탐 유도용 180줄을 검사했습니다. 규칙 세트 `67da1cb6`의 활성 규칙은 102개입니다.

| 정답 | 탐지 | 미탐 | 오탐 | 정밀도 | 재현율 | F1 |
|---:|---:|---:|---:|---:|---:|---:|
| 302건 | 302건 | 0건 | 0건 | 100.0% | 100.0% | 100.0% |

같은 파일과 줄에서 탐지값이 정답과 같거나 한쪽이 다른 쪽에 포함되면 탐지 성공으로 계산합니다. **분류가 달랐던 5건도 탐지 성공에 포함**했습니다. 직접 만든 가상 데이터로 평가했으므로 실제 저장소의 탐지율은 달라질 수 있습니다.

[분류별 결과와 측정 환경](bench/RESULTS.md)을 확인하거나 프로젝트 최상위 폴더에서 다음 명령으로 다시 측정할 수 있습니다.

```bash
python -X utf8 bench/run_bench.py
```

실행하면 `bench/corpus/`를 삭제하고 가상 데이터를 다시 생성한 뒤 `bench/RESULTS.md`를 갱신합니다.

### 알려진 한계
- 기본 설정에서 한 줄의 첫 5,000자까지만 검사합니다. `config.toml`의 `max_line_length`로 조절할 수 있습니다.
- 기본 설정에서 5MB를 넘는 파일, 바이너리와 압축 파일은 내용 검사를 건너뜁니다. 일부 민감 파일은 경로와 이름으로 탐지합니다.

## 실행
| 방법 | 명령 |
|---|---|
| 앱(GUI) | `run_gui.bat` 더블클릭 (또는 `pythonw app.pyw`) |
| 명령줄 | `python scan.py "<검사폴더>" -o secret_report.html -o secret_report.csv` |
| 규칙 목록 | `python scan.py --list-rules` |
| CI 연동 | `python scan.py src --fail-on HIGH -q` → HIGH 이상 발견 시 종료코드 1 |

## 다른 PC에서 실행하기

1. 저장소를 복제하거나 GitHub에서 **Code → Download ZIP**을 선택해 압축을 풉니다. 폐쇄망 PC에는 프로젝트 폴더 전체를 복사합니다.
2. Python 3.11 이상을 준비합니다. GUI와 Windows 배치 파일에는 tkinter가 필요합니다.
3. Windows에서는 `run_gui.bat`을 더블클릭합니다. 명령줄에서는 프로젝트 폴더에서 `python scan.py --list-rules`로 규칙이 로드되는지 확인합니다.

## 패턴 추가 (코드 수정 불필요)
`rules/` 폴더의 `*.toml` 파일은 전부 자동으로 로드됩니다. `rules/90_custom.toml` 에 아래 블록을 추가하면 됩니다.

```toml
[[rule]]
id       = "my-token"
name     = "사내 토큰"
severity = "HIGH"                       # CRITICAL/HIGH/MEDIUM/LOW/INFO
pattern  = '''\b(MYT-[A-Za-z0-9]{24})\b''' # 작은따옴표 3개 사이에 정규식을 그대로 작성
```
선택 항목: `secret_group`, `ignore_case`, `min_entropy`, `validator`, `files`, `exclude`, `unique_per_file`, `enabled`, `description`

| 규칙 파일 | 내용 |
|---|---|
| `00_cloud_tokens.toml` | AWS, Azure(Client Secret/Tenant ID), GCP, GitHub, GitLab, Slack, JWT, 개인키 |
| `05_sensitive_files.toml` | 키 파일 자체 (.jks .p12 .pfx .pem .key id_rsa .npmrc .htpasswd …) — 파일 이름으로 탐지 |
| `10_credentials.toml` | 비밀번호, 설정파일 비밀값, curl -u, Basic/Bearer 헤더, DB 연결문자열, Jasypt |
| `15_crypto_keys.toml` | 하드코딩된 암호 키·IV·Salt·JWT 서명키·키스토어 비밀번호 (Java/Python/JS/C#/Go/PHP/SQL/설정/명령어) |
| `20_korea_pii.toml` | 주민번호, 카드, 휴대폰, MSISDN, IMSI, IMEI, 사번, 여권, 사업자번호, 이메일, 이름 |
| `30_infra.toml` | 내부 IP, 서버 IP:포트, 내부 호스트, 컨테이너 레지스트리, OpenShift 라우트 |
| `40_insecure_code.toml` | SSL 검증 무력화, CORS *, 기본 계정 (비밀값은 아닌 취약 코드) |
| `45_crypto_algorithms.toml` | 암호 알고리즘 사용 현황 — 취약(MD5·SHA-1·DES·RC4·ECB 등) MEDIUM / 그 외(SHA-256·AES-GCM 등) INFO |
| `90_custom.toml` | 조직 전용 규칙 **템플릿** (사내 도메인, 사번 형식 등 — 기본 꺼짐, 조직에 맞게 수정 후 사용) |

(각 항목의 설명은 `rules/90_custom.toml` 상단에 있습니다)

앱의 **[규칙 점검]** 버튼이나 `--list-rules` 로 문법 오류를 확인할 수 있습니다.

## 검증 함수 추가 (오탐 줄이기)
`secret_scanner/validators.py` 에 함수를 추가하고, 규칙에 `validator = "이름"` 을 지정합니다.
```python
@register("my_check")
def my_check(value: str) -> bool:
    return value[-1] != "0"
```

## 예외 처리
- 한 줄 무시: 해당 줄에 `secret-scan:ignore` 주석을 추가
- `.secretignore` (도구 폴더 또는 검사 대상 폴더 최상위): `docs/**`, `fp:<fingerprint>`, `rule:<규칙id>`
- 공통 설정(제외 폴더, 확장자, 변수 참조 표시 단어): `config.toml`

## 동작 방식
1. 대상 폴더의 파일 목록을 먼저 만든 뒤(진행률 계산) 제외 폴더·확장자·대용량·바이너리 파일을 거름
2. 한 줄씩 모든 규칙의 정규식을 적용
3. 변수 참조, 엔트로피, 제외 패턴, 형식 검증과 예외 목록을 적용해 탐지 후보를 추림
4. 같은 줄에서 같은 값을 여러 규칙이 잡으면 가장 높은 등급 1건만 남김
5. GUI에서 원문 또는 마스킹된 결과를 확인하고, 필요하면 HTML·CSV·JSON 리포트를 저장합니다.

## 버전 관리

- `python scan.py --version`으로 버전과 배포일을 확인합니다. GUI 오른쪽 아래의 버전 표시를 클릭하면 변경 이력이 열립니다.
- 새 버전은 [버전 정보](secret_scanner/__init__.py)의 `__version__`과 `__release_date__`를 수정하고 [변경 이력](CHANGELOG.md)에 기록합니다.
- 규칙 세트 ID는 `rules/`의 파일 내용으로 계산합니다. 규칙이 바뀌면 ID도 달라집니다.

## 결과 공유 시 주의사항

- GUI는 기본적으로 원문을 표시합니다. 화면을 공유하기 전에 **화면 마스킹**을 켜세요.
- 리포트와 CLI 출력은 탐지한 값을 마스킹합니다. 같은 줄에서 탐지하지 못한 값과 파일 경로는 그대로 남을 수 있습니다. 공유 전에 내용을 확인하고, CLI에서 요약만 필요하면 `-q`를 사용하세요.
- 검사 결과는 `reports/` 폴더나 `secret_report.*` 이름으로 저장하세요. 이 경로와 파일명은 `.gitignore`에 등록되어 있습니다.
- 리포트의 `fingerprint`는 원래 값으로 만든 해시입니다. 주민등록번호나 전화번호처럼 경우의 수가 적은 값은 대입해서 알아낼 수 있으므로 리포트를 외부에 공개하지 마세요.
