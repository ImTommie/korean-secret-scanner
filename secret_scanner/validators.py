"""
값 검증 함수 모음 (오탐 감소용)

새 검증 함수 추가 방법:
    @register("함수이름")
    def my_check(value: str) -> bool:
        return True   # True = 진짜로 탐지, False = 무시

그리고 규칙(.toml)에  validator = "함수이름"  을 적으면 됩니다.
"""
from __future__ import annotations

import re
from datetime import date
from typing import Callable

VALIDATORS: dict[str, Callable[[str], bool]] = {}


def register(name: str):
    def deco(fn: Callable[[str], bool]):
        VALIDATORS[name] = fn
        return fn
    return deco


def _digits(value: str) -> str:
    return re.sub(r"\D", "", value)


@register("luhn")
def luhn(value: str) -> bool:
    """신용카드번호 Luhn 체크섬"""
    d = _digits(value)
    if not 13 <= len(d) <= 19:
        return False
    total = 0
    for i, ch in enumerate(reversed(d)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


@register("kr_rrn")
def kr_rrn(value: str) -> bool:
    """
    주민/외국인등록번호: 생년월일 유효성 + 성별자리 검사.
    ※ 2020.10 이후 발급 번호는 체크섬 규칙이 없어 체크섬 검증은 하지 않습니다.
    """
    d = _digits(value)
    if len(d) != 13:
        return False
    yy, mm, dd, g = int(d[0:2]), int(d[2:4]), int(d[4:6]), int(d[6])
    century = {1: 1900, 2: 1900, 5: 1900, 6: 1900,
               3: 2000, 4: 2000, 7: 2000, 8: 2000}.get(g)
    if century is None:
        return False
    try:
        birth = date(century + yy, mm, dd)
    except ValueError:
        return False
    return birth <= date.today()


@register("kr_bizno")
def kr_bizno(value: str) -> bool:
    """사업자등록번호 체크섬"""
    d = [int(c) for c in _digits(value)]
    if len(d) != 10:
        return False
    w = [1, 3, 7, 1, 3, 7, 1, 3, 5]
    s = sum(a * b for a, b in zip(d[:9], w)) + (d[8] * 5) // 10
    return (10 - s % 10) % 10 == d[9]


_FILE_TLDS = {"png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "js", "css", "map",
              "json", "html", "xml", "java", "py", "md", "txt", "jar", "zip"}
_SYSTEM_LOCALS = {"noreply", "no-reply", "donotreply", "do-not-reply", "mailer-daemon",
                  "postmaster", "git", "root"}


@register("email")
def email(value: str) -> bool:
    """이미지 파일명(icon@2x.png), 시스템 계정(noreply@), 버전표기 등 제외"""
    local, _, domain = value.rpartition("@")
    tld = domain.rsplit(".", 1)[-1].lower()
    if tld in _FILE_TLDS or local.lower() in _SYSTEM_LOCALS:
        return False
    if re.fullmatch(r"\d+(x|\.\d+)*", local):        # 2x, 1.2.3 같은 형태
        return False
    return True


# 이름처럼 보이지만 아닌 흔한 단어 (필요하면 추가)
_NOT_NAMES = {
    "이름", "성명", "고객", "회원", "사용자", "관리자", "담당자", "테스트", "없음",
    "미정", "기타", "전체", "정상", "오류", "성공", "실패", "확인", "취소", "등록", "수정",
    "삭제", "조회", "저장", "검색", "이상", "이하", "주소", "전화", "번호", "정보", "내용",
    "제목", "구분", "상태", "유형", "기본", "공통", "신규", "변경", "처리", "완료", "대기",
    "남자", "여자", "남성", "여성", "고객명", "회원명", "부서", "직급", "대표", "이사",
}


KR_SURNAMES_2 = {"남궁", "황보", "제갈", "선우", "독고", "사공", "서문"}
KR_SURNAMES_1 = set(
    "김이박최정강조윤장임한오서신권황안송류유홍전고문양손배백허남심노하곽성차주우구민진나지엄"
    "채원천방공현함변염여추도소석선설마길연위표명기반왕금옥육인맹제모탁국어은편용예경봉사부"
    "라탁빈간견경계곡단당동두로뢰목묘복빙승시아애야엽영온요우운웅음이전점종좌중지창초태판평필하학해형호화후")


@register("kr_name")
def kr_name(value: str) -> bool:
    """한글 이름 판정: 첫 글자가 성씨 + 흔한 일반 단어(화면 라벨)가 아님"""
    if value in _NOT_NAMES or len(set(value)) <= 1:
        return False
    if value[:2] in KR_SURNAMES_2:
        return 3 <= len(value) <= 4
    if value[0] not in KR_SURNAMES_1:
        return False
    # 화면 라벨에 흔한 어미로 끝나면 제외 (예: 모듈명, 등록일시)
    return not value.endswith(("명", "일시", "번호", "코드", "상태", "여부", "유형"))


# ------------------------------------------------------------------ 숫자 더미값 판정
def _is_dummy_digits(d: str) -> bool:
    """12345678, 0000, 1111 같은 예시용 숫자 패턴"""
    if len(set(d)) <= 2:
        return True
    for seq in ("0123456789", "1234567890", "9876543210"):
        if any(d[i:i + 6] in seq for i in range(len(d) - 5)):
            return True
    return False


# 아래 두 검증은 기본 규칙에서 쓰지 않습니다 (예시값도 전부 탐지하는 정책).
# 예시번호를 다시 빼고 싶으면 규칙에  validator = "not_dummy_phone" / "not_dummy_number"  추가
@register("not_dummy_phone")
def not_dummy_phone(value: str) -> bool:
    """휴대폰/MSISDN: 가입자 번호(뒤 8자리)가 12345678, 0000 류면 False"""
    tail = _digits(value)[-8:]
    return not _is_dummy_digits(tail) and len(set(tail[-4:])) > 1


@register("not_dummy_number")
def not_dummy_number(value: str) -> bool:
    return not _is_dummy_digits(_digits(value))


@register("imsi")
def imsi(value: str) -> bool:
    """IMSI 형식: 15자리, MCC 450(한국)"""
    d = _digits(value)
    return len(d) == 15 and d.startswith("450")


# ------------------------------------------------------------------ IP
def _ip_octets(value: str):
    ip = value.split(":")[0]
    parts = ip.split(".")
    if len(parts) != 4 or not all(p.isdigit() and int(p) <= 255 for p in parts):
        return None
    if any(len(p) > 1 and p.startswith("0") for p in parts):   # 01.02.03.04 같은 버전/날짜
        return None
    return [int(p) for p in parts]


def _is_private(o) -> bool:
    return (o[0] == 10 or (o[0] == 172 and 16 <= o[1] <= 31) or (o[0] == 192 and o[1] == 168)
            or (o[0] == 100 and 64 <= o[1] <= 127))           # 100.64/10: 통신사 CGNAT


def _is_special(o) -> bool:
    """루프백(127), 0.0.0.0, 브로드캐스트, 멀티캐스트(224+), 링크로컬(169.254) — 서버 주소가 아닌 것"""
    return o[0] in (0, 127, 255) or o[0] >= 224 or o[:2] == [169, 254]


@register("ip_private")
def ip_private(value: str) -> bool:
    o = _ip_octets(value)
    return bool(o) and _is_private(o)


@register("ip_nonprivate")
def ip_nonprivate(value: str) -> bool:
    """사설대역이 아닌 IP (예: 사설대역 밖의 공인 IP로 운영되는 내부 서버). 루프백/예시 대역 제외"""
    o = _ip_octets(value)
    return bool(o) and not _is_private(o) and not _is_special(o)


# ------------------------------------------------------------------ 인증 헤더
@register("basic_auth")
def basic_auth(value: str) -> bool:
    """Authorization: Basic xxx → base64 디코딩 시 'id:pw' 형태인지"""
    import base64
    import binascii
    try:
        dec = base64.b64decode(value + "=" * (-len(value) % 4), validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return False
    return ":" in dec and len(dec) >= 3


@register("not_all_same")
def not_all_same(value: str) -> bool:
    """같은 문자 반복(예: 00000000, aaaaaa)이면 무시"""
    return len(set(value)) > 2
