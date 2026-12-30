"""
탐지 성능 측정용 가상 데이터 생성기 (표준 라이브러리만 사용)

    python bench/generate.py            → bench/corpus/accuracy, bench/corpus/speed 생성

- 모든 값은 난수로 만든 '가짜' 값입니다. 실제 개인정보·키가 아닙니다.
- 시드가 고정돼 있어 몇 번을 돌려도 같은 데이터가 만들어집니다 (결과 재현 가능).
- accuracy : 정답(labels.json)이 붙은 데이터. 탐지돼야 하는 값(정답)과
             탐지되면 안 되는 함정 값(오탐 유도)을 여러 파일 형식에 섞어 둡니다.
- speed    : 검사 속도 측정용 대량 데이터 (평범한 코드 + 가끔 비밀값).
"""
from __future__ import annotations

import base64
import json
import random
import shutil
import string
from dataclasses import dataclass
from datetime import date, timedelta
from pathlib import Path

SEED = 20261103
OUT = Path(__file__).resolve().parent / "corpus"

# 평가 분류 이름 (run_bench.py 와 동일해야 함)
RRN, CARD, PHONE, EMAIL, NAME, TELECOM = "주민등록번호", "신용카드번호", "휴대전화번호", "이메일", "이름", "통신 식별번호"
CLOUD, CRED, CRYPTO, IP = "클라우드 키·토큰", "비밀번호·인증정보", "암호 키", "내부 IP"


# ------------------------------------------------------------------ 값 생성기
class Gen:
    SURNAMES = "김이박최정강조윤장임한오서신권황안송류홍"
    GIVEN = ["민준", "서연", "지훈", "하은", "도윤", "수아", "예준", "지우", "시우", "서윤",
             "주원", "하윤", "건우", "채원", "현우", "지민", "유진", "준서", "소윤", "은우"]
    DOMAINS = ["mail-test.co.kr", "corp-sample.com", "dev-team.io", "shop-demo.kr", "fakemail.net"]

    def __init__(self, seed: int):
        self.r = random.Random(seed)

    def digits(self, n: int) -> str:
        return "".join(self.r.choice(string.digits) for _ in range(n))

    def alnum(self, n: int, chars: str = string.ascii_letters + string.digits) -> str:
        return "".join(self.r.choice(chars) for _ in range(n))

    # 주민등록번호: 실제 존재 가능한 생년월일 + 성별자리 (체크섬은 2020.10 이후 폐지돼 검사 안 함)
    def rrn(self, hyphen: bool = True) -> str:
        d = date(1950, 1, 1) + timedelta(days=self.r.randrange((date(2005, 12, 31) - date(1950, 1, 1)).days))
        g = self.r.choice("12") if d.year < 2000 else self.r.choice("34")
        front = f"{d:%y%m%d}"
        return f"{front}-{g}{self.digits(6)}" if hyphen else f"{front}{g}{self.digits(6)}"

    def rrn_bad_date(self) -> str:   # 13월, 32일 같은 불가능한 날짜
        yy = self.digits(2)
        mmdd = self.r.choice([f"{self.r.randint(13, 19)}{self.r.randint(1, 28):02d}",
                              f"{self.r.randint(1, 12):02d}{self.r.randint(32, 39)}"])
        return f"{yy}{mmdd}-{self.r.choice('1234')}{self.digits(6)}"

    @staticmethod
    def luhn_digit(body: str) -> str:
        total = 0
        for i, ch in enumerate(reversed(body)):
            n = int(ch)
            if i % 2 == 0:
                n *= 2
                if n > 9:
                    n -= 9
            total += n
        return str((10 - total % 10) % 10)

    def card(self, length: int = 16, prefix: str | None = None) -> str:
        prefix = prefix or self.r.choice(["4", "51", "52", "53", "54", "55"])
        body = prefix + self.digits(length - 1 - len(prefix))
        return body + self.luhn_digit(body)

    def card_bad(self) -> str:       # Luhn 체크섬이 틀린 16자리
        c = self.card()
        return c[:-1] + str((int(c[-1]) + self.r.randint(1, 9)) % 10)

    @staticmethod
    def fmt_card(c: str, sep: str) -> str:
        return sep.join(c[i:i + 4] for i in range(0, len(c), 4)) if sep else c

    def mobile(self, style: int = 0) -> str:
        mid, last = self.digits(4), self.digits(4)
        return [f"010-{mid}-{last}", f"010{mid}{last}", f"+82-10-{mid}-{last}"][style]

    def email(self) -> str:
        local = self.r.choice(["kim", "lee", "park", "choi", "jung", "dev", "admin.ops", "hr_team"])
        return f"{local}{self.r.randint(1, 999)}@{self.r.choice(self.DOMAINS)}"

    def name(self) -> str:
        return self.r.choice(self.SURNAMES) + self.r.choice(self.GIVEN)

    def imsi(self) -> str:
        return "45005" + self.digits(10)

    def imei(self) -> str:
        body = "35" + self.digits(12)
        return body + self.luhn_digit(body)

    def imei_bad(self) -> str:       # Luhn 체크섬이 틀린 15자리
        v = self.imei()
        return v[:-1] + str((int(v[-1]) + self.r.randint(1, 9)) % 10)

    def aws_key(self) -> str:
        return "AKIA" + self.alnum(16, string.ascii_uppercase + string.digits)

    def aws_secret(self) -> str:
        return self.alnum(40, string.ascii_letters + string.digits + "/+")

    def github(self) -> str:
        return "ghp_" + self.alnum(36)

    def slack(self) -> str:
        return f"xoxb-{self.digits(12)}-{self.digits(12)}-{self.alnum(24)}"

    def google(self) -> str:
        return "AIza" + self.alnum(35, string.ascii_letters + string.digits + "-_")

    def jwt(self) -> str:
        def b64(obj: dict) -> str:
            return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).decode().rstrip("=")
        header = b64({"alg": "HS256", "typ": "JWT"})
        payload = b64({"sub": self.digits(8), "role": "user"})
        sig = self.alnum(43, string.ascii_letters + string.digits + "-_")
        return f"{header}.{payload}.{sig}"

    def password(self) -> str:
        # URL·설정파일 안에서도 값이 깨지지 않는 특수문자만 사용 (@ # 공백 따옴표 제외)
        return self.alnum(4, string.ascii_letters) + self.alnum(4, string.digits) + self.r.choice("!*_-.") + self.alnum(3)

    def hexkey(self, n: int = 32) -> str:
        return self.alnum(n, "0123456789abcdef")

    def private_ip(self, port: bool = False) -> str:
        ip = self.r.choice([f"10.{self.r.randint(0, 255)}.{self.r.randint(0, 255)}.{self.r.randint(1, 254)}",
                            f"192.168.{self.r.randint(0, 255)}.{self.r.randint(1, 254)}",
                            f"172.{self.r.randint(16, 31)}.{self.r.randint(0, 255)}.{self.r.randint(1, 254)}"])
        return f"{ip}:{self.r.choice([8080, 3306, 5432, 6379, 9092])}" if port else ip


# ------------------------------------------------------------------ 데이터 파일 조립
@dataclass
class Label:
    file: str
    line: int
    category: str
    value: str
    known_limit: bool = False                       # 현재 버전의 알려진 한계 (미탐 예상)
    note: str = ""


class Corpus:
    FILLER = {
        "java": ["import java.util.List;", "    private final Logger log = LoggerFactory.getLogger(getClass());",
                 "    for (int i = 0; i < items.size(); i++) {", "        return result;", "    }",
                 "    // TODO: 리팩터링 필요", "    @Override", "    public void run() {"],
        "py": ["import os", "def handler(event, context):", "    return {\"status\": 200}",
               "    for item in items:", "        logger.info(\"processing %s\", item)", "# 설정값 로드"],
        "js": ["const timeout = 3000;", "export default function App() {", "  return null;", "}",
               "import React from 'react';", "  console.log('loaded');"],
        "yml": ["server:", "  port: 8080", "spring:", "  application:", "    name: order-service",
                "logging:", "  level:", "    root: INFO"],
        "properties": ["server.port=8080", "spring.application.name=order-service",
                       "logging.level.root=INFO", "spring.jpa.show-sql=false"],
        "sql": ["-- 고객 테이블", "COMMIT;", "SELECT COUNT(*) FROM orders;", "CREATE INDEX idx_order_date ON orders(order_date);"],
        "csv": [], "env": ["NODE_ENV=production", "PORT=3000", "LOG_LEVEL=info"],
        "xml": ["<?xml version=\"1.0\" encoding=\"UTF-8\"?>", "<configuration>", "</configuration>"],
        "md": ["# 운영 가이드", "아래 절차를 따라 배포합니다.", "- 빌드 후 확인"],
        "json": [],
    }

    def __init__(self, root: Path, g: Gen):
        self.root, self.g = root, g
        self.files: dict[str, list[str]] = {}
        self.labels: list[Label] = []
        self.traps = 0

    def _filler(self, name: str):
        ext = name.rsplit(".", 1)[-1] if "." in name else "env"
        pool = self.FILLER.get(ext) or []
        if pool and self.g.r.random() < 0.6:
            self.files.setdefault(name, []).append(self.g.r.choice(pool))

    def pos(self, name: str, text: str, category: str, value: str, **kw):
        """탐지돼야 하는 줄 (정답)"""
        self._filler(name)
        lines = self.files.setdefault(name, [])
        lines.append(text)
        self.labels.append(Label(name, len(lines), category, value, **kw))

    def neg(self, name: str, text: str):
        """탐지되면 안 되는 줄 (함정)"""
        self._filler(name)
        self.files.setdefault(name, []).append(text)
        self.traps += 1

    def write(self, utf16: set[str] = frozenset()):
        for name, lines in self.files.items():
            p = self.root / name
            p.parent.mkdir(parents=True, exist_ok=True)
            data = "\n".join(lines) + "\n"
            p.write_text(data, encoding="utf-16" if name in utf16 else "utf-8")


def build_accuracy(root: Path, g: Gen) -> Corpus:
    c = Corpus(root, g)
    R = g.r

    # ---------------- 주민등록번호
    for _ in range(30):
        v = g.rrn(hyphen=R.random() < 0.7)
        R.choice([
            lambda: c.pos("db/customer_dump.sql", f"INSERT INTO customer (name, rrn) VALUES ('고객', '{v}');", RRN, v),
            lambda: c.pos("data/members.csv", f"{R.randint(1, 9999)},{v},Y", RRN, v),
            lambda: c.pos("src/main/java/com/demo/MemberTest.java", f'        String rrn = "{v}";', RRN, v),
            lambda: c.pos("logs/app.log", f"2026-11-03 10:{R.randint(10, 59)}:00 INFO verify ssn={v}", RRN, v),
        ])()
    for _ in range(25):   # 함정: 날짜가 불가능한 번호, 13자리 타임스탬프, 주문번호
        R.choice([
            lambda: c.neg("db/customer_dump.sql", f"INSERT INTO audit VALUES ('{g.rrn_bad_date()}');"),
            lambda: c.neg("logs/app.log", f"2026-11-03 event ts={R.randint(1_600_000_000_000, 1_799_999_999_999)}"),
            lambda: c.neg("data/members.csv", f"{R.randint(1, 9999)},ORD-{g.digits(6)}-{g.digits(7)},N"),
        ])()

    # ---------------- 신용카드번호 (16자리 + 15자리 AMEX)
    for _ in range(25):
        v = g.fmt_card(g.card(), R.choice(["-", " ", ""]))
        R.choice([
            lambda: c.pos("data/payments.csv", f"{R.randint(1, 999)},{v},paid", CARD, v),
            lambda: c.pos("src/test/payment_test.py", f'    card_no = "{v}"', CARD, v),
            lambda: c.pos("db/customer_dump.sql", f"UPDATE pay SET card='{v}' WHERE id={R.randint(1, 99)};", CARD, v),
        ])()
    for _ in range(5):
        v = g.card(15, R.choice(["34", "37"]))
        c.pos("data/payments.csv", f"{R.randint(1, 999)},{v},paid", CARD, v)
    for _ in range(20):
        v = g.fmt_card(g.card_bad(), R.choice(["-", ""]))
        c.neg("data/payments.csv", f"{R.randint(1, 999)},{v},cancelled")

    # ---------------- 휴대전화번호
    for _ in range(30):
        style = R.choice([0, 0, 1, 2])
        v = g.mobile(style)
        R.choice([
            lambda: c.pos("data/members.csv", f"{R.randint(1, 9999)},{v},Y", PHONE, v),
            lambda: c.pos("src/main/resources/application.yml", f"  sms-sender: \"{v}\"", PHONE, v),
            lambda: c.pos("web/src/api/contact.js", f"  phone: '{v}',", PHONE, v),
        ])()
    for _ in range(15):   # 함정: 지역번호 유선전화, 012 로 시작하는 번호
        R.choice([
            lambda: c.neg("data/members.csv", f"{R.randint(1, 9999)},02-{g.digits(3)}-{g.digits(4)},Y"),
            lambda: c.neg("web/src/api/contact.js", f"  fax: '031-{g.digits(3)}-{g.digits(4)}',"),
            lambda: c.neg("data/members.csv", f"{R.randint(1, 9999)},012{g.digits(8)},N"),
        ])()

    # ---------------- 이메일
    for _ in range(25):
        v = g.email()
        R.choice([
            lambda: c.pos("web/src/api/contact.js", f"  owner: '{v}',", EMAIL, v),
            lambda: c.pos("docs/README.md", f"문의: <a href=\"mailto:{v}\">{v}</a>", EMAIL, v),
            lambda: c.pos("src/main/java/com/demo/MailService.java", f'        sendTo("{v}");', EMAIL, v),
        ])()
    for _ in range(15):   # 함정: 레티나 이미지 파일명, 시스템 계정, 애너테이션, npm 스코프
        R.choice([
            lambda: c.neg("web/src/styles.css", f".logo {{ background: url('img/logo{R.randint(1, 9)}@2x.png'); }}"),
            lambda: c.neg("src/main/java/com/demo/MailService.java", f'        from("noreply@{R.choice(Gen.DOMAINS)}");'),
            lambda: c.neg("web/package.json", f'    "@types/node{R.randint(1, 9)}": "^20.0.0",'),
        ])()

    # ---------------- 이름 (항목명 기반)
    for _ in range(25):
        v = g.name()
        R.choice([
            lambda: c.pos("web/src/mock/users.json", f'  {{"custName": "{v}", "grade": "VIP"}},', NAME, v),
            lambda: c.pos("src/test/fixtures.py", f'    user_name = "{v}"', NAME, v),
            lambda: c.pos("db/customer_dump.sql", f"-- 담당자명: {v}", NAME, v),
        ])()
    for _ in range(20):   # 함정: 화면 라벨 단어, 성씨로 시작하지 않는 단어
        w = R.choice(["고객명", "관리자", "테스트", "등록일시", "미정", "사용자", "주문번호", "상품코드"])
        R.choice([
            lambda: c.neg("web/src/mock/users.json", f'  {{"custName": "{w}", "grade": "-"}},'),
            lambda: c.neg("web/src/i18n/ko.js", f"  name: '{w}',"),
        ])()

    # ---------------- 통신 식별번호
    for _ in range(10):
        v = g.imsi()
        c.pos("logs/telecom.log", f"attach ok imsi={v} cell=0x{g.hexkey(4)}", TELECOM, v)
    for _ in range(10):
        v = g.imei()
        c.pos("logs/telecom.log", f"device imei: {v} model=SM-{g.digits(4)}", TELECOM, v)
    for _ in range(10):   # 함정: 450 으로 시작하지 않는 15자리, Luhn 틀린 IMEI
        R.choice([
            lambda: c.neg("logs/telecom.log", f"session id={R.choice('12346789')}{g.digits(14)}"),
            lambda: c.neg("logs/telecom.log", f"device imei: {g.imei_bad()}"),
        ])()

    # ---------------- 클라우드 키·토큰
    cloud = [
        lambda: (lambda v: c.pos("deploy/terraform.tfvars", f'aws_access_key_id = "{v}"', CLOUD, v))(g.aws_key()),
        lambda: (lambda v: c.pos("src/config/aws.py", f'AWS_SECRET_ACCESS_KEY = "{v}"', CLOUD, v))(g.aws_secret()),
        lambda: (lambda v: c.pos(".github/workflows/build.yml", f"      GH_TOKEN: {v}", CLOUD, v))(g.github()),
        lambda: (lambda v: c.pos("scripts/notify.sh", f'curl -X POST -H "Authorization: Bearer {v}" https://slack.example/api', CLOUD, v))(g.slack()),
        lambda: (lambda v: c.pos("web/src/map.js", f"const MAPS_KEY = '{v}';", CLOUD, v))(g.google()),
        lambda: (lambda v: c.pos("src/test/auth_test.py", f'    token = "{v}"', CLOUD, v))(g.jwt()),
    ]
    for _ in range(36):
        R.choice(cloud)()
    for _ in range(3):
        c.pos(f"deploy/keys/server{R.randint(1, 99)}.txt", "-----BEGIN RSA PRIVATE KEY-----",  # secret-scan:ignore
              CLOUD, "-----BEGIN RSA PRIVATE KEY-----")  # secret-scan:ignore
    for _ in range(15):   # 함정: UUID, 커밋 해시, 공개키
        R.choice([
            lambda: c.neg("deploy/terraform.tfvars", f'request_id = "{g.hexkey(8)}-{g.hexkey(4)}-{g.hexkey(4)}-{g.hexkey(4)}-{g.hexkey(12)}"'),
            lambda: c.neg(".github/workflows/build.yml", f"      COMMIT_SHA: {g.hexkey(40)}"),
            lambda: c.neg("deploy/keys/README.md", "-----BEGIN PUBLIC KEY-----"),
        ])()

    # ---------------- 비밀번호·인증정보
    for _ in range(40):
        v = g.password()
        user = R.choice(["admin", "svc_order", "batch", "app"])
        host = f"db{R.randint(1, 9)}.example.internal"
        R.choice([
            lambda: c.pos("src/main/java/com/demo/DbConfig.java", f'        ds.setPassword("{v}");', CRED, v),
            lambda: c.pos("src/main/java/com/demo/DbConfig.java", f'    private static final String DB_PASSWORD = "{v}";', CRED, v),
            lambda: c.pos("src/main/resources/application.yml", f"    password: {v}", CRED, v),
            lambda: c.pos("src/main/resources/application.properties", f"spring.datasource.password={v}", CRED, v),
            lambda: c.pos(".env", f"DB_PASSWORD={v}", CRED, v),
            lambda: c.pos("src/config/settings.py", f'DATABASES = {{"default": {{"PASSWORD": "{v}"}}}}', CRED, v),
            lambda: c.pos("deploy/docker-compose.yml", f"      - REDIS_URL=redis://{user}:{v}@{host}:6379", CRED, v),
            lambda: (lambda b: c.pos("scripts/call_api.sh", f'curl -H "Authorization: Basic {b}" https://api.example/v1', CRED, b))(
                base64.b64encode(f"{user}:{v}".encode()).decode()),
        ])()
    for _ in range(30):   # 함정: 환경변수·템플릿 참조, null, 숫자 설정
        R.choice([
            lambda: c.neg("src/main/resources/application.yml", "    password: ${DB_PASSWORD}"),
            lambda: c.neg("src/config/settings.py", 'DB_PASSWORD = os.environ["DB_PASSWORD"]'),
            lambda: c.neg("web/src/api/client.js", "const password = process.env.API_PASSWORD;"),
            lambda: c.neg("deploy/helm/values.yaml", "  password: \"{{ .Values.db.password }}\""),
            lambda: c.neg("src/main/resources/application.properties", "app.password.min-length=8"),
            lambda: c.neg("src/main/java/com/demo/DbConfig.java", '        ds.setPassword(null);'),
        ])()

    # ---------------- 암호 키
    for _ in range(25):
        v = g.hexkey(R.choice([16, 32]))
        R.choice([
            lambda: c.pos("src/main/java/com/demo/CryptoUtil.java",
                          f'        SecretKeySpec spec = new SecretKeySpec("{v}".getBytes(), "AES");', CRYPTO, v),
            lambda: c.pos("src/main/java/com/demo/CryptoUtil.java", f'    private static final String AES_KEY = "{v}";', CRYPTO, v),
            lambda: c.pos("src/crypto/cipher.py", f"cipher = AES.new(b'{v}', AES.MODE_GCM)", CRYPTO, v),
            lambda: c.pos("src/main/resources/application.yml", f"  encrypt-key: {v}", CRYPTO, v),
        ])()
    for _ in range(10):   # 함정: 키 '이름' 상수, 알고리즘 이름
        R.choice([
            lambda: c.neg("src/main/java/com/demo/CryptoUtil.java", '    private static final String KEY_ALIAS = "AES_KEY_NAME";'),
            lambda: c.neg("src/crypto/cipher.py", 'ALGORITHM = "AES-256-GCM"'),
        ])()

    # ---------------- 내부 IP
    for _ in range(30):
        v = g.private_ip(port=R.random() < 0.4)
        R.choice([
            lambda: c.pos(f"deploy/k8s/svc{R.randint(1, 30)}.yml", f"    host: {v}", IP, v),
            lambda: c.pos(f"src/main/resources/application-{R.choice(['dev', 'stg', 'prd'])}{R.randint(1, 9)}.properties",
                          f"redis.host={v}", IP, v),
            lambda: c.pos(f"scripts/hosts{R.randint(1, 30)}.txt", f"{v}  app-server", IP, v),
        ])()
    for _ in range(20):   # 함정: 루프백, 0.0.0.0, 서브넷 마스크, 공인 DNS, 버전 표기
        R.choice([
            lambda: c.neg("deploy/k8s/common.yml", "    bind: 0.0.0.0"),
            lambda: c.neg("src/main/resources/application.properties", "management.server.address=127.0.0.1"),
            lambda: c.neg("scripts/network.txt", "netmask 255.255.255.0"),
            lambda: c.neg("scripts/network.txt", "nameserver 8.8.8.8"),
            lambda: c.neg("docs/README.md", f"지원 버전: v{R.randint(1, 4)}.{R.randint(0, 9)}.{R.randint(0, 9)}"),
        ])()

    # ---------------- UTF-16 으로 저장된 SQL (SSMS 내보내기 형식) — v1.1.1 부터 지원
    for _ in range(5):
        v = g.rrn()
        c.pos("db/export_utf16.sql", f"INSERT INTO customer VALUES (N'고객', N'{v}');", RRN, v)
    for _ in range(3):
        v = g.mobile()
        c.pos("db/export_utf16.sql", f"INSERT INTO contact VALUES (N'{v}');", PHONE, v)
    return c


def build_speed(root: Path, g: Gen, n_files: int = 2000, lines_per_file: int = 150) -> int:
    """평범한 코드 위주의 대량 파일 (100줄에 1줄꼴로 비밀값)"""
    R = g.r
    pool = [l for v in Corpus.FILLER.values() for l in v]
    secrets = [lambda: f'    password = "{g.password()}"', lambda: f"  host: {g.private_ip()}",  # secret-scan:ignore
               lambda: f"  owner: '{g.email()}'", lambda: f'aws_key = "{g.aws_key()}"']
    exts = ["java", "py", "js", "yml", "properties", "sql", "xml"]
    total = 0
    for i in range(n_files):
        lines = [R.choice(secrets)() if R.random() < 0.01 else R.choice(pool) for _ in range(lines_per_file)]
        p = root / f"module{i // 100:02d}" / f"file{i:04d}.{R.choice(exts)}"
        p.parent.mkdir(parents=True, exist_ok=True)
        data = "\n".join(lines) + "\n"
        p.write_text(data, encoding="utf-8")
        total += len(data.encode("utf-8"))
    return total


def main() -> dict:
    if OUT.exists():
        shutil.rmtree(OUT)
    g = Gen(SEED)
    acc = build_accuracy(OUT / "accuracy", g)
    acc.write(utf16={"db/export_utf16.sql"})
    (OUT / "labels.json").write_text(json.dumps({
        "seed": SEED, "traps": acc.traps,
        "labels": [l.__dict__ for l in acc.labels]}, ensure_ascii=False, indent=1), encoding="utf-8")
    speed_bytes = build_speed(OUT / "speed", Gen(SEED + 1))
    info = {"accuracy_files": len(acc.files), "labels": len(acc.labels), "traps": acc.traps,
            "speed_files": 2000, "speed_bytes": speed_bytes}
    print("가상 데이터 생성 완료:", info)
    return info


if __name__ == "__main__":
    main()
