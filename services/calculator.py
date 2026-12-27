"""
services/calculator.py - Meister V2 배점 엔진, 동적 급간, SSOT 집계 및 기준 복제 서비스.

- `decimal.Decimal` + `ROUND_HALF_UP` 고정소수점 연산 강제
- 8종 `rule_config` / `scoring_type` 양방향 지원 + 문자열 `rule_config` 방어적 `json.loads` (Bug 6 해결)
- `area_grade_thresholds` 동적 S/A/B 급간 판정
- 단일 인증(`calculate_student_certification`) & 3년 누적 졸업 인증(`calculate_cumulative_certification`)
- `copy_criteria_from_year` V2 단일 트랜잭션 복제 (`is_temporary = FALSE` 필터링, Bug 7 해결)
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from typing import Any

from core.audit import record_audit_log
from core.database import safe_close_connection
from core.exceptions import AppException, ErrorCode
from schemas.volunteer_statistics import GRADUATION_HOURS
from services.promotion_roster import freeze_promotion_source

try:
    from asyncmy.cursors import DictCursor
except (ImportError, ModuleNotFoundError):  # pragma: no cover
    DictCursor = None  # type: ignore

SCORING_TYPE_FIXED = 1
SCORING_TYPE_TIERED_DECAY = 2
SCORING_TYPE_LOOKUP_TABLE = 3
SCORING_TYPE_HOURLY_ACCUMULATED = 4
SCORING_TYPE_COUNT_BASED = 5
SCORING_TYPE_WEIGHTED_SUM = 6
SCORING_TYPE_PERCENTILE_RANK = 7
SCORING_TYPE_MANUAL_RUBRIC = 8

SCORING_TYPE_NAMES: dict[int, str] = {
    1: "FIXED",
    2: "TIERED_DECAY",
    3: "LOOKUP_TABLE",
    4: "HOURLY_ACCUMULATED",
    5: "COUNT_BASED",
    6: "WEIGHTED_SUM",
    7: "PERCENTILE_RANK",
    8: "MANUAL_RUBRIC",
}

_RULE_TYPE_ALIASES: dict[str, str] = {
    "FIXED": "FIXED",
    "고정점수형": "FIXED",
    "TIERED_DECAY": SCORING_TYPE_NAMES[SCORING_TYPE_TIERED_DECAY],
    "TIERED_PASS": SCORING_TYPE_NAMES[SCORING_TYPE_TIERED_DECAY],
    "등급환산형": SCORING_TYPE_NAMES[SCORING_TYPE_TIERED_DECAY],
    "LOOKUP_TABLE": "LOOKUP_TABLE",
    "SCORE_BRACKET": "LOOKUP_TABLE",
    "LEVEL_BASE": "LOOKUP_TABLE",
    "구간점수형": "LOOKUP_TABLE",
    "HOURLY_ACCUMULATED": "HOURLY_ACCUMULATED",
    "시간계산형": "HOURLY_ACCUMULATED",
    "COUNT_BASED": "COUNT_BASED",
    "COUNT_MULTIPLY": "COUNT_BASED",
    "DEDUCTION": "COUNT_BASED",
    "감점형": "COUNT_BASED",
    "WEIGHTED_SUM": "WEIGHTED_SUM",
    "BEST_WITH_BONUS": "BEST_WITH_BONUS",
    "가산점형": "WEIGHTED_SUM",
    "PERCENTILE_RANK": "PERCENTILE_RANK",
    "SUM_CAP": "SUM_CAP",
    "최대점제한형": "SUM_CAP",
    "MANUAL_RUBRIC": "MANUAL_RUBRIC",
    "BEST_ONLY": "BEST_ONLY",
    "최상위인정형": "BEST_ONLY",
}

_ZERO = Decimal(0)
_HUNDRED = Decimal(100)


def _safe_default_decimal(default: Any) -> Decimal:
    if isinstance(default, Decimal) and default.is_finite():
        return default
    if default is None:
        return _ZERO
    try:
        d = Decimal(str(default))
        return d if d.is_finite() else _ZERO
    except (InvalidOperation, ValueError, TypeError):
        return _ZERO


def to_decimal(value: Any, default: Any = "0") -> Decimal:
    """임의 수치를 안전하게 Decimal로 변환합니다 (비유한/None/잘못된 default 방어)."""
    fallback = _safe_default_decimal(default)
    if value is None or value == "":
        return fallback
    if isinstance(value, bool):
        return fallback
    if isinstance(value, Decimal):
        return value if value.is_finite() else fallback
    try:
        d = Decimal(str(value).strip())
        return d if d.is_finite() else fallback
    except (InvalidOperation, ValueError, TypeError):
        return fallback


def round_decimal(value: Any, places: int = 1) -> float:
    """ROUND_HALF_UP 기반 반올림 후 float 반환 (API 직렬화 계약 호환)."""
    d = to_decimal(value)
    quant = Decimal(10) ** (-places)
    return float(d.quantize(quant, rounding=ROUND_HALF_UP))


def round_decimal_raw(value: Decimal, places: int = 1) -> Decimal:
    quant = Decimal(10) ** (-places)
    return value.quantize(quant, rounding=ROUND_HALF_UP)


def parse_rule_config(rule_config: Any) -> dict[str, Any]:
    """
    Bug 6 방어적 파싱:
    DB JSON 컬럼이 `str`/`bytes`로 반환되더라도 안전하게 `dict`로 파싱합니다.
    """
    if rule_config is None:
        return {}
    if isinstance(rule_config, dict):
        return dict(rule_config)
    if isinstance(rule_config, (bytes, bytearray)):
        try:
            rule_config = rule_config.decode("utf-8")
        except UnicodeDecodeError:
            return {}
    if isinstance(rule_config, str):
        raw = rule_config.strip()
        if not raw:
            return {}
        try:
            parsed = json.loads(raw)
            return parsed if isinstance(parsed, dict) else {}
        except (json.JSONDecodeError, TypeError):
            return {}
    return {}


def parse_grade(text: str) -> str | None:
    if not text or not isinstance(text, str):
        return None
    stripped = text.strip()
    if not stripped:
        return None
    # 1) 숫자 등급 (예: "1등급", "2 등급")
    m_num = re.search(r"([1-9])\s*등급", stripped)
    if m_num:
        return f"{m_num.group(1)}등급"
    # 2) 영문 등급 명시 (예: "S등급", "Grade A", "등급: B")
    m_labeled = re.search(
        r"(?:([SABCDsabcd])\s*등급|(?:등급|grade|rank)\s*[:=]?\s*([SABCDsabcd])\b)",
        stripped,
        re.IGNORECASE,
    )
    if m_labeled:
        letter = m_labeled.group(1) or m_labeled.group(2)
        if letter:
            return letter.upper()
    # 3) 단독 영문 등급 토큰 (소문자 관사 'a' 오탐 방지를 위해 대문자 또는 단일 문자 입력만 허용)
    if re.fullmatch(r"[SABCDsabcd]", stripped):
        return stripped.upper()
    m_upper = re.search(r"(?<![A-Za-z])([SABCD])(?![A-Za-z])", stripped)
    if m_upper:
        return m_upper.group(1)
    return None


def parse_numeric_score(text: str) -> Decimal | None:
    if not text or not isinstance(text, str):
        return None
    # 날짜·학년/반/번/차수·학기 등 비점수 숫자 제거
    clean = re.sub(r"\d{4}[-./]\d{1,2}[-./]\d{1,2}", "", text)
    clean = re.sub(r"\d+\s*(?:학년|반|번|학기|기|차|년|월|일)", "", clean)
    # 1) 단위(점/점수/회/건)가 명시된 수치 우선 추출
    unit_matches = re.findall(r"(\d+(?:\.\d+)?)\s*(?:점수|점|회|건)", clean)
    if unit_matches:
        nums = [to_decimal(x) for x in unit_matches if to_decimal(x) <= Decimal(2000)]
        if nums:
            return nums[-1]
    # 2) 폴백: 일반 수치 추출
    matches = re.findall(r"\b(\d+(?:\.\d+)?)\b", clean)
    if matches:
        nums = [to_decimal(x) for x in matches if to_decimal(x) <= Decimal(2000)]
        if nums:
            return nums[-1]
    return None


def parse_hours(text: str) -> Decimal | None:
    if not text:
        return None
    m = re.search(r"(\d+(?:\.\d+)?)\s*(?:시간|hr|hours|h)\b", text, re.IGNORECASE)
    if m:
        return to_decimal(m.group(1))
    clean = re.sub(r"\d{4}[-./]\d{1,2}[-./]\d{1,2}", "", text)
    nums = re.findall(r"\b(\d+(?:\.\d+)?)\b", clean)
    if nums:
        return to_decimal(nums[0])
    return None


def _match_range_condition(val: Decimal, condition: str) -> bool:
    if not condition:
        return False
    cond = condition.strip().replace(" ", "").replace("점", "")
    # 1) 복합 구간 (예: "70~89", "70-89", "70이상~89이하", "70초과~89미만", "70이상89이하", "70<=x<=89") 우선 평가
    m_tilde = re.search(r"(\d+(?:\.\d+)?)(?:이상|초과)?[~-](\d+(?:\.\d+)?)(?:이하|미만)?", cond)
    if m_tilde:
        low, high = to_decimal(m_tilde.group(1)), to_decimal(m_tilde.group(2))
        low_ok = val > low if "초과" in cond else val >= low
        high_ok = val < high if "미만" in cond else val <= high
        return low_ok and high_ok
    m_compound_ko = re.search(r"(\d+(?:\.\d+)?)(?:이상|초과)(\d+(?:\.\d+)?)(?:이하|미만)", cond)
    if m_compound_ko:
        low, high = to_decimal(m_compound_ko.group(1)), to_decimal(m_compound_ko.group(2))
        low_ok = val > low if "초과" in cond else val >= low
        high_ok = val < high if "미만" in cond else val <= high
        return low_ok and high_ok
    m_compound_sym = re.search(r"(\d+(?:\.\d+)?)(<=|<)[A-Za-z]*(<=|<)(\d+(?:\.\d+)?)", cond)
    if m_compound_sym:
        low, op1, op2, high = (
            to_decimal(m_compound_sym.group(1)),
            m_compound_sym.group(2),
            m_compound_sym.group(3),
            to_decimal(m_compound_sym.group(4)),
        )
        low_ok = val >= low if op1 == "<=" else val > low
        high_ok = val <= high if op2 == "<=" else val < high
        return low_ok and high_ok

    # 2) 단일 하한/상한 조건
    if ">=" in cond or "이상" in cond:
        m_num = re.search(r"(\d+(?:\.\d+)?)", cond)
        return bool(m_num and val >= to_decimal(m_num.group(1)))
    if ">" in cond or "초과" in cond:
        m_num = re.search(r"(\d+(?:\.\d+)?)", cond)
        return bool(m_num and val > to_decimal(m_num.group(1)))
    if "<=" in cond or "이하" in cond:
        m_num = re.search(r"(\d+(?:\.\d+)?)", cond)
        return bool(m_num and val <= to_decimal(m_num.group(1)))
    if "<" in cond or "미만" in cond:
        m_num = re.search(r"(\d+(?:\.\d+)?)", cond)
        return bool(m_num and val < to_decimal(m_num.group(1)))

    try:
        return Decimal(cond) == val
    except InvalidOperation:
        return False


def _clamp(value: Decimal, max_limit: Decimal | None) -> Decimal:
    clamped = max(_ZERO, value)
    if max_limit is not None:
        clamped = min(clamped, max_limit)
    return clamped


def _resolve_rule_type(config: dict[str, Any], scoring_type: int | None) -> str:
    raw_type = str(config.get("type") or "").strip().upper()
    if raw_type in _RULE_TYPE_ALIASES:
        return _RULE_TYPE_ALIASES[raw_type]
    if raw_type:
        return raw_type
    if scoring_type is not None and int(scoring_type) in SCORING_TYPE_NAMES:
        return SCORING_TYPE_NAMES[int(scoring_type)]
    return "FIXED"


def calculate_recommended_score(
    scoring_type: int | None,
    item_max_score: Any,
    detail_text: str | None = None,
    scoring_rules: list[dict[str, Any]] | None = None,
    rule_config: Any = None,
    *,
    numeric_value: Any = None,
    achieved_value: str | None = None,
    values_map: dict[str, Any] | None = None,
    percentile: Any = None,
) -> float:
    """
    8종 `rule_config` / `scoring_type`에 따라 단일 증빙 추천 점수를 Decimal 정밀도로 산출합니다.
    """
    max_score_d = to_decimal(item_max_score, "100") if item_max_score is not None else _HUNDRED
    config = parse_rule_config(rule_config)
    rules = scoring_rules or []
    rule_type = _resolve_rule_type(config, scoring_type)
    text_input = achieved_value or detail_text or ""

    if rule_type == "FIXED":
        if "score" in config or "fixed_score" in config:
            fixed_d = to_decimal(config.get("score", config.get("fixed_score")), "0")
            return round_decimal(_clamp(fixed_d, max_score_d), 1)
        if rules:
            if text_input:
                clean = text_input.strip().lower()
                for r in rules:
                    cond = str(r.get("condition_value") or "").strip().lower()
                    if cond and cond in clean:
                        return round_decimal(_clamp(to_decimal(r.get("score"), "0"), max_score_d), 1)
            return 0.0
        if numeric_value is not None:
            return round_decimal(_clamp(to_decimal(numeric_value, "0"), max_score_d), 1)
        return 0.0

    if rule_type == "TIERED_DECAY":
        # DATA-01: 단일 제출 추천 점수는 원점수를 반환하고, 다건 감쇄율(rates)은 evaluate_composite_rule에서만 1회 적용(이중 감쇄 방지)
        if numeric_value is not None:
            base = to_decimal(numeric_value)
            return round_decimal(_clamp(base, max_score_d), 1)
        grade = parse_grade(text_input)
        if grade and rules:
            for r in rules:
                cond = str(r.get("condition_value") or r.get("grade_label") or "").strip().upper()
                if cond == grade.upper():
                    return round_decimal(_clamp(to_decimal(r.get("score"), "0"), max_score_d), 1)
        if config.get("base_score") is not None:
            base_score = to_decimal(config.get("base_score"), "0")
            return round_decimal(_clamp(base_score, max_score_d), 1)
        return 0.0

    if rule_type == "LOOKUP_TABLE":
        num_val = to_decimal(numeric_value) if numeric_value is not None else parse_numeric_score(text_input)
        table = config.get("table") or config.get("brackets") or []
        if num_val is not None and isinstance(table, list) and table:
            sorted_rows = sorted(
                table,
                key=lambda row: (
                    to_decimal(row.get("min", row.get("min_value")), "-999999"),
                    to_decimal(row.get("score"), "0"),
                ),
                reverse=True,
            )
            for entry in sorted_rows:
                raw_min = entry.get("min", entry.get("min_value"))
                raw_max = entry.get("max", entry.get("max_value"))
                if raw_min is None and raw_max is None:
                    continue
                min_v = to_decimal(raw_min) if raw_min is not None else None
                max_v = to_decimal(raw_max) if raw_max is not None else None
                if min_v is not None and max_v is not None and min_v > max_v:
                    continue
                if (min_v is None or num_val >= min_v) and (max_v is None or num_val <= max_v):
                    return round_decimal(_clamp(to_decimal(entry.get("score"), "0"), max_score_d), 1)
            return 0.0
        if num_val is not None and rules:
            # DATA-01: 미정렬 rules의 상위 구간 오매칭 방지를 위해 하한/배점 내림차순 정렬
            def _rule_sort_key(r: dict[str, Any]) -> tuple[Decimal, Decimal]:
                if r.get("min_value") is not None:
                    return (to_decimal(r.get("min_value"), "0"), to_decimal(r.get("score"), "0"))
                cond_str = str(r.get("condition_value") or "")
                m_first = re.search(r"(\d+(?:\.\d+)?)", cond_str)
                thresh = to_decimal(m_first.group(1), "0") if m_first else _ZERO
                return (thresh, to_decimal(r.get("score"), "0"))

            sorted_rules = sorted(rules, key=_rule_sort_key, reverse=True)
            for r in sorted_rules:
                cond = str(r.get("condition_value") or "")
                raw_min = r.get("min_value")
                raw_max = r.get("max_value")
                if raw_min is not None or raw_max is not None:
                    min_v = to_decimal(raw_min) if raw_min is not None else None
                    max_v = to_decimal(raw_max) if raw_max is not None else None
                    if min_v is not None and max_v is not None and min_v > max_v:
                        continue
                    if (min_v is None or num_val >= min_v) and (max_v is None or num_val <= max_v):
                        return round_decimal(_clamp(to_decimal(r.get("score"), "0"), max_score_d), 1)
                if cond and _match_range_condition(num_val, cond):
                    return round_decimal(_clamp(to_decimal(r.get("score"), "0"), max_score_d), 1)
            return 0.0
        return 0.0

    if rule_type == "HOURLY_ACCUMULATED":
        hours = to_decimal(numeric_value) if numeric_value is not None else (parse_hours(text_input) or _ZERO)
        hours = max(_ZERO, hours)
        unit_score = to_decimal(
            config.get("unit_score", config.get("unit_rate")),
            str(rules[0].get("score")) if rules else "1",
        )
        rule_max = to_decimal(config["max_score"]) if config.get("max_score") is not None else max_score_d
        effective_cap = min(rule_max, max_score_d)
        return round_decimal(_clamp(hours * unit_score, effective_cap), 1)

    if rule_type == "COUNT_BASED":
        if numeric_value is not None:
            count_val = to_decimal(numeric_value)
        else:
            parsed = parse_numeric_score(text_input)
            count_val = parsed if parsed is not None else Decimal(1)
        # VULN-11: 음수 입력 시 감점이 가산으로 반전되는 버그 방어
        count_val = max(_ZERO, count_val)
        if "penalty_per_unit" in config:
            penalty = max(_ZERO, to_decimal(config["penalty_per_unit"], "2"))
            base = to_decimal(config.get("base_score"), str(max_score_d))
            return round_decimal(_clamp(base - (count_val * penalty), max_score_d), 1)
        unit_score = to_decimal(
            config.get("unit_score", config.get("score_per_count")),
            str(rules[0].get("score")) if rules else "1",
        )
        rule_max = to_decimal(config["max_score"]) if config.get("max_score") is not None else max_score_d
        effective_cap = min(rule_max, max_score_d)
        return round_decimal(_clamp(count_val * unit_score, effective_cap), 1)

    if rule_type in ("WEIGHTED_SUM", "BEST_WITH_BONUS"):
        weights = config.get("weights")
        if isinstance(weights, dict) and isinstance(values_map, dict):
            weighted_total = _ZERO
            for key, weight in weights.items():
                weighted_total += to_decimal(values_map.get(key, 0)) * to_decimal(weight, "0")
            return round_decimal(_clamp(weighted_total, max_score_d), 1)
        base = to_decimal(config.get("base_score"), "0")
        bonus = to_decimal(config.get("bonus"), str(rules[0].get("score")) if rules else "0")
        return round_decimal(_clamp(base + bonus, max_score_d), 1)

    if rule_type == "PERCENTILE_RANK":
        # DATA-01: 백분위 입력 누락 시 만점(100.0) 부여 금지 -> 0.0 반환
        raw_pct = percentile if percentile is not None else numeric_value
        if raw_pct is None or str(raw_pct).strip() == "":
            return 0.0
        pct_val = to_decimal(raw_pct, "-1")
        if pct_val <= _ZERO:
            return 0.0
        cutoffs = config.get("cutoffs") or []
        scores_cfg = config.get("scores") or []
        if isinstance(cutoffs, list) and isinstance(scores_cfg, list) and cutoffs and scores_cfg:
            paired = sorted(
                ((to_decimal(c), to_decimal(scores_cfg[i])) for i, c in enumerate(cutoffs) if i < len(scores_cfg)),
                key=lambda x: x[0],
            )
            for cutoff_d, score_d in paired:
                if pct_val <= cutoff_d:
                    return round_decimal(_clamp(score_d, max_score_d), 1)
            if len(scores_cfg) > len(cutoffs):
                return round_decimal(_clamp(to_decimal(scores_cfg[-1]), max_score_d), 1)
            return 0.0
        return 0.0

    if rule_type == "SUM_CAP":
        if numeric_value is not None:
            return round_decimal(_clamp(to_decimal(numeric_value), max_score_d), 1)
        parsed = parse_numeric_score(text_input)
        if parsed is not None:
            return round_decimal(_clamp(parsed, max_score_d), 1)
        return 0.0

    if rule_type in ("MANUAL_RUBRIC", "BEST_ONLY"):
        rubric = config.get("rubric") or []
        if isinstance(rubric, list) and rubric and text_input:
            clean = text_input.strip().lower()
            for item in rubric:
                lvl = str(item.get("level") or item.get("grade") or "").strip().lower()
                if lvl and lvl == clean:
                    return round_decimal(_clamp(to_decimal(item.get("score"), "0"), max_score_d), 1)
        if numeric_value is not None:
            return round_decimal(_clamp(to_decimal(numeric_value), max_score_d), 1)
        parsed = parse_numeric_score(text_input)
        if parsed is not None:
            return round_decimal(_clamp(parsed, max_score_d), 1)
        return 0.0

    # 미정의/미매칭 유형은 Fail-Closed(0.0) 처리
    return 0.0


def calculate_area_grade(
    score: Any,
    max_score: Any,
    thresholds: dict[str, Any] | None = None,
    *,
    strict_thresholds: bool = False,
) -> str:
    """
    `area_grade_thresholds` 기반 동적 S/A/B 등급 판정.

    - 판정 규칙: 백분율(`pct = (score / max_score) * 100 >= *_threshold_pct`, 필수)과
      선택적 절대점수 하한(`*_min_score`가 NULL이 아니면 `score >= *_min_score`)을
      **AND 조건으로 동시 충족**할 때 해당 등급을 부여하며 `S -> A -> B -> 미달성` 순으로 판정합니다.
    - 호환성: `strict_thresholds=False`(기본값, Part D/기존 호출부 호환)에서는 미지정 급간에
      `90/80/70` 기본값을 폴백하고, `strict_thresholds=True`에서는 누락 시 `409 CONFLICT`로 fail-closed 합니다.
    """
    score_d = to_decimal(score)
    max_d = to_decimal(max_score)
    if max_d <= _ZERO:
        return "미달성"

    t = thresholds or {}
    if t.get("s_min_score") is not None and t.get("a_min_score") is not None and t.get("b_min_score") is not None:
        try:
            s_min = Decimal(str(t["s_min_score"]))
            a_min = Decimal(str(t["a_min_score"]))
            b_min = Decimal(str(t["b_min_score"]))
            if not all(x.is_finite() for x in (s_min, a_min, b_min)) or not (_ZERO <= b_min < a_min < s_min):
                raise ValueError
        except (InvalidOperation, ValueError, TypeError) as exc:
            raise AppException(ErrorCode.CONFLICT, "영역별 원점수 등급 급간 설정이 올바르지 않습니다.") from exc
        if score_d >= s_min:
            return "S"
        if score_d >= a_min:
            return "A"
        if score_d >= b_min:
            return "B"
        return "미달성"

    pct = (score_d / max_d) * _HUNDRED

    if strict_thresholds and any(t.get(k) is None for k in ("s_threshold_pct", "a_threshold_pct", "b_threshold_pct")):
        raise AppException(ErrorCode.CONFLICT, "영역별 등급 급간 설정이 누락되었습니다.")

    try:
        s_pct = Decimal(str(t["s_threshold_pct"])) if t.get("s_threshold_pct") is not None else Decimal(90)
        a_pct = Decimal(str(t["a_threshold_pct"])) if t.get("a_threshold_pct") is not None else Decimal(80)
        b_pct = Decimal(str(t["b_threshold_pct"])) if t.get("b_threshold_pct") is not None else Decimal(70)
        if not all(x.is_finite() for x in (s_pct, a_pct, b_pct)) or not (_ZERO <= b_pct < a_pct < s_pct <= _HUNDRED):
            raise ValueError
    except (InvalidOperation, ValueError, TypeError) as exc:
        raise AppException(ErrorCode.CONFLICT, "영역별 등급 급간 설정이 올바르지 않습니다.") from exc

    s_min = to_decimal(t["s_min_score"]) if t.get("s_min_score") is not None else None
    a_min = to_decimal(t["a_min_score"]) if t.get("a_min_score") is not None else None
    b_min = to_decimal(t["b_min_score"]) if t.get("b_min_score") is not None else None

    if pct >= s_pct and (s_min is None or score_d >= s_min):
        return "S"
    if pct >= a_pct and (a_min is None or score_d >= a_min):
        return "A"
    if pct >= b_pct and (b_min is None or score_d >= b_min):
        return "B"
    return "미달성"


def calculate_area_status(
    grade: str,
    pending_count: int,
    pass_grades: Sequence[str] = ("S", "A", "B"),
) -> str:
    """영역 진행 상태 판정 (`달성` | `검토중` | `보완 필요`)."""
    if grade in pass_grades:
        return "달성"
    if pending_count > 0:
        return "검토중"
    return "보완 필요"


def evaluate_composite_rule(
    scores: Sequence[Any],
    rule_config: Any = None,
    item_max_limit: Any = None,
    scoring_type: int | None = None,
) -> float:
    """
    항목 또는 통합 그룹의 다건 점수를 Decimal 정밀도로 집계합니다.
    - `rule_config`가 JSON 문자열인 경우에도 선행 파싱합니다 (Bug 6 해결).
    - 지원 유형: `BEST_WITH_BONUS`, `TIERED_DECAY`, `BEST_ONLY`, `SUM_CAP`,
      `COUNT_BASED`, `HOURLY_ACCUMULATED`, `WEIGHTED_SUM`, `LOOKUP_TABLE`, `PERCENTILE_RANK`, `MANUAL_RUBRIC`, `FIXED`.
    """
    if not scores:
        return 0.0

    raw_dec_scores = [to_decimal(s) for s in scores]
    dec_scores = sorted(raw_dec_scores, reverse=True)
    max_limit_d = to_decimal(item_max_limit) if item_max_limit is not None else None
    config = parse_rule_config(rule_config)
    rule_type = _resolve_rule_type(config, scoring_type) if config else ""

    if not rule_type and scoring_type == SCORING_TYPE_MANUAL_RUBRIC:
        rule_type = "BEST_ONLY"
    elif not rule_type and scoring_type == SCORING_TYPE_TIERED_DECAY:
        rule_type = "TIERED_DECAY"

    if rule_type == "BEST_WITH_BONUS":
        # DATA-01: 0점 이하 제출물은 추가 가산점 건수에서 제외
        positive_scores = [s for s in dec_scores if s > _ZERO]
        if not positive_scores:
            return 0.0
        best = positive_scores[0]
        extra_count = Decimal(len(positive_scores) - 1)
        bonus_per_extra = to_decimal(config.get("bonus_per_extra"), "2")
        bonus_cap = to_decimal(config.get("bonus_cap"), "4")
        extra_bonus = min(extra_count * bonus_per_extra, bonus_cap)
        return round_decimal(_clamp(best + extra_bonus, max_limit_d), 1)

    if rule_type == "TIERED_DECAY":
        rates = config.get("rates") or config.get("decay_rates") or [1.0, 0.5, 0.25]
        total = _ZERO
        for idx, sc in enumerate(dec_scores):
            rate = to_decimal(rates[idx], "0") if idx < len(rates) else _ZERO
            total += sc * rate
        return round_decimal(_clamp(total, max_limit_d), 1)

    if rule_type == "BEST_ONLY":
        return round_decimal(_clamp(dec_scores[0], max_limit_d), 1)

    if rule_type == "WEIGHTED_SUM" and isinstance(config.get("weights"), list):
        # DATA-01: 위치별 가중치 보존을 위해 정렬 전 원본 순서(raw_dec_scores) 적용
        weights = config["weights"]
        total = _ZERO
        for idx, sc in enumerate(raw_dec_scores):
            w = to_decimal(weights[idx], "1") if idx < len(weights) else _ZERO
            total += sc * w
        return round_decimal(_clamp(total, max_limit_d), 1)

    # SUM_CAP 및 일반 누적 합산 (Bug 6: 기산정 감점 결과 granted_score 이중 감점 금지)
    total_sum = sum(dec_scores, _ZERO)
    if config.get("max_score") is not None:
        cfg_cap = to_decimal(config["max_score"])
        max_limit_d = min(max_limit_d, cfg_cap) if max_limit_d is not None else cfg_cap
    return round_decimal(_clamp(total_sum, max_limit_d), 1)


def _extract_pass_grades(policy: dict[str, Any] | None) -> tuple[str, ...]:
    if not policy:
        return ("S", "A", "B")
    minimum = str(policy.get("required_min_area_grade") or "B").strip().upper()
    allowed = {"S": ("S",), "A": ("S", "A"), "B": ("S", "A", "B")}.get(minimum)
    if allowed is None:
        raise AppException(ErrorCode.CONFLICT, "인증 정책의 등급이 올바르지 않습니다.")
    raw = policy.get("pass_grades_json")
    if raw is None:
        return allowed
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise AppException(ErrorCode.CONFLICT, "인증 정책의 통과 등급 목록이 손상되었습니다.") from exc
    if not isinstance(raw, (list, tuple)) or not raw:
        raise AppException(ErrorCode.CONFLICT, "인증 정책의 통과 등급 목록이 비어 있거나 올바르지 않습니다.")
    declared = tuple(str(g).strip().upper() for g in raw)
    if any(g not in ("S", "A", "B") for g in declared):
        raise AppException(ErrorCode.CONFLICT, "인증 정책의 등급이 올바르지 않습니다.")
    result = tuple(g for g in allowed if g in declared)
    if not result:
        raise AppException(ErrorCode.CONFLICT, "인증 정책의 최소 등급과 통과 등급이 충돌합니다.")
    return result


def calculate_student_certification(
    areas: list[dict[str, Any]],
    submissions: list[dict[str, Any]],
    merits: list[dict[str, Any]],
    *,
    thresholds_by_area: dict[int, dict[str, Any]] | None = None,
    policy: dict[str, Any] | None = None,
    item_groups: dict[int, dict[str, Any]] | None = None,
    student_grade: int | None = None,
    is_cumulative: bool = False,
    strict_thresholds: bool = False,
) -> dict[str, Any]:
    """
    학생 인증 영역, 제출물, 상벌점, 동적 급간, 정책을 단일 진실 공급원(SSOT)으로 집계합니다.
    `is_cumulative=True`일 때는 학년도별로 다른 `area_id`/`item_id`/`group_id`를
    기준 학년도의 영역명(`area_name`), 그룹명(`group_name`), 항목 키(`canonical_item_key`/`item_name`)로 정규화합니다.
    """
    valid_area_ids = {int(a["area_id"]) for a in areas if a.get("area_id") is not None}
    area_id_by_name = {
        str(a["name"]).strip(): int(a["area_id"])
        for a in areas
        if a.get("area_id") is not None and a.get("name")
    }
    group_id_by_name = {
        str(g["name"]).strip(): int(gid)
        for gid, g in (item_groups or {}).items()
        if g and g.get("name")
    }

    area_item_scores: dict[int, dict[Any, list[tuple[Any, Decimal]]]] = {}
    area_item_meta: dict[Any, dict[str, Any]] = {}
    area_pending_counts: dict[int, int] = {}
    total_pending_count = 0

    for sub in submissions:
        if sub.get("is_deleted"):
            continue
        raw_aid = sub.get("area_id")
        aid = int(raw_aid) if raw_aid is not None else None
        if is_cumulative and (aid is None or aid not in valid_area_ids):
            area_name_key = str(sub.get("area_name") or "").strip()
            if area_name_key in area_id_by_name:
                aid = area_id_by_name[area_name_key]

        if is_cumulative and aid not in valid_area_ids and int(sub.get("status_code") or 1) in (3, 7, 8):
            raise AppException(ErrorCode.CONFLICT, "과거 실적의 영역 연결을 확인해야 합니다.")

        iid = sub.get("item_id")
        st_code = int(sub.get("status_code") or 1)
        g_score = to_decimal(sub.get("granted_score"), "0")
        sc_type = sub.get("scoring_type", 1)
        item_max = sub.get("item_max_score")
        group_id = sub.get("group_id")
        if is_cumulative and (group_id is None or (item_groups is not None and group_id not in item_groups)):
            group_name_key = str(sub.get("group_name") or "").strip()
            if group_name_key in group_id_by_name:
                group_id = group_id_by_name[group_name_key]

        target_grade = sub.get("target_grade")
        max_count_per_year = sub.get("max_count_per_year")
        max_score_per_grade = sub.get("max_score_per_grade")
        bucket_key = sub.get("activity_year_id")
        if bucket_key is None:
            bucket_key = sub.get("grade")

        # DATA-01: target_grade가 지정된 항목은 해당 학년 학생에게만 인정
        if student_grade is not None and target_grade is not None and int(target_grade) not in (0, int(student_grade)):
            continue

        canonical_key = str(sub.get("canonical_item_key") or "").strip()
        item_name_key = str(sub.get("item_name") or "").strip()
        if is_cumulative:
            if canonical_key:
                item_key: Any = f"key:{canonical_key}"
            elif item_name_key and aid is not None:
                item_key = f"name:{aid}:{item_name_key}"
            else:
                item_key = iid
        else:
            item_key = iid

        if item_key and st_code in (3, 7, 8):
            prev_meta = area_item_meta.get(item_key)
            if prev_meta is None:
                area_item_meta[item_key] = {
                    "scoring_type": sc_type,
                    "item_max_score": item_max,
                    "rule_config": sub.get("rule_config"),
                    "group_id": group_id,
                    "group_name": str(sub.get("group_name") or (item_groups or {}).get(group_id, {}).get("name") or "").strip(),
                    "max_count_per_year": max_count_per_year,
                    "max_score_per_grade": max_score_per_grade,
                }
            else:
                if is_cumulative:
                    incoming = {
                        "scoring_type": sc_type, "item_max_score": item_max,
                        "rule_config": sub.get("rule_config"),
                        "group_name": str(sub.get("group_name") or (item_groups or {}).get(group_id, {}).get("name") or "").strip(),
                        "max_count_per_year": max_count_per_year, "max_score_per_grade": max_score_per_grade,
                    }
                    for key, value in incoming.items():
                        previous = prev_meta.get(key)
                        if key == "rule_config":
                            equal = parse_rule_config(previous) == parse_rule_config(value)
                        elif key in ("item_max_score", "max_count_per_year", "max_score_per_grade"):
                            equal = previous is None or value is None or to_decimal(previous) == to_decimal(value)
                        else:
                            equal = previous == value
                        if previous is not None and value is not None and not equal:
                            raise AppException(ErrorCode.CONFLICT, "연도별 항목 기준이 달라 누적 기준을 확인해야 합니다.")
                if prev_meta.get("item_max_score") is None and item_max is not None:
                    prev_meta["item_max_score"] = item_max
                if prev_meta.get("rule_config") is None and sub.get("rule_config") is not None:
                    prev_meta["rule_config"] = sub.get("rule_config")
                if prev_meta.get("group_id") is None and group_id is not None:
                    prev_meta["group_id"] = group_id
                if prev_meta.get("max_count_per_year") is None and max_count_per_year is not None:
                    prev_meta["max_count_per_year"] = max_count_per_year
                if prev_meta.get("max_score_per_grade") is None and max_score_per_grade is not None:
                    prev_meta["max_score_per_grade"] = max_score_per_grade

        # DATA-01: status_code=6 (이의신청 검토중)도 pendingCount에 포함
        if st_code in (1, 2, 6):
            total_pending_count += 1
            if aid:
                area_pending_counts[aid] = area_pending_counts.get(aid, 0) + 1
        elif st_code in (3, 7, 8) and aid and item_key:
            area_item_scores.setdefault(aid, {}).setdefault(item_key, []).append((bucket_key, g_score))

    area_merit_points: dict[str, Decimal] = {}
    total_merit_score = _ZERO
    merit_totals = calculate_merit_totals(merits)
    active_merits = merit_totals["merits"]
    active_demerits = merit_totals["demerits"]
    for m in merits:
        if m.get("is_deleted") or not m.get("is_reflected", True):
            continue
        m_type_norm = str(m.get("type") or "-").strip().upper()
        pts = abs(to_decimal(m.get("points"), "0"))
        rel_area = str(m.get("related_area") or "").strip()

        # DATA-01: 대소문자 정규화("demerit" 포함)로 벌점 오가산 방지
        if m_type_norm in ("-", "벌점", "DEMERIT"):
            signed_pts = -pts
        else:
            signed_pts = pts

        total_merit_score += signed_pts
        if rel_area:
            area_merit_points[rel_area] = area_merit_points.get(rel_area, _ZERO) + signed_pts

    net_demerits = merit_totals["net"]

    pass_grades = _extract_pass_grades(policy)
    min_total_score = (
        to_decimal(policy["min_total_score"]) if policy and policy.get("min_total_score") is not None else None
    )
    configured_count = policy.get("min_achieved_area_count") if policy else None
    if configured_count is not None and (isinstance(configured_count, bool) or configured_count != 5):
        raise AppException(ErrorCode.CONFLICT, "인증 정책은 전 영역 달성 기준(NULL 또는 5)만 허용합니다.")
    min_achieved_area_count = 5

    area_results: list[dict[str, Any]] = []
    total_score = _ZERO
    achieved_area_count = 0
    is_all_s = bool(areas)
    unmet_areas: list[dict[str, Any]] = []

    for area in areas:
        aid = int(area["area_id"])
        aname = area["name"]
        amax = to_decimal(area["max_score"], "0")
        items_dict = area_item_scores.get(aid, {})

        ungrouped_sum = _ZERO
        grouped_scores: dict[int, list[Decimal]] = {}

        for iid, bucketed_scores in items_dict.items():
            meta = area_item_meta.get(iid, {})
            max_cnt = meta.get("max_count_per_year")
            effective_max = meta.get("item_max_score")
            per_grade_cap = meta.get("max_score_per_grade")

            distinct_buckets = {bk for bk, _ in bucketed_scores if bk is not None}
            if is_cumulative and len(distinct_buckets) > 1:
                # 3년 누적 집계: 학년도/학년별 상한(max_count_per_year, max_score_per_grade) 적용 후 3년 누적 상한(item_max_score) 적용
                item_cfg = parse_rule_config(meta.get("rule_config"))
                item_rule_type = _resolve_rule_type(item_cfg, meta.get("scoring_type")) if item_cfg else ""
                if not item_rule_type and meta.get("scoring_type") == SCORING_TYPE_MANUAL_RUBRIC:
                    item_rule_type = "BEST_ONLY"
                elif not item_rule_type and meta.get("scoring_type") == SCORING_TYPE_TIERED_DECAY:
                    item_rule_type = "TIERED_DECAY"

                by_bucket: dict[Any, list[Decimal]] = {}
                for bk, sc in bucketed_scores:
                    by_bucket.setdefault(bk, []).append(sc)
                per_bucket_totals: list[Decimal] = []
                capped_bucket_scores: list[Decimal] = []
                bk_cap = to_decimal(per_grade_cap) if per_grade_cap is not None else None
                for bk_scores in by_bucket.values():
                    eff_bk = list(bk_scores)
                    if max_cnt is not None and int(max_cnt) > 0 and len(eff_bk) > int(max_cnt):
                        eff_bk = sorted(eff_bk, reverse=True)[: int(max_cnt)]
                    if bk_cap is not None:
                        capped_bucket_scores.extend(_clamp(s, bk_cap) for s in eff_bk)
                    else:
                        capped_bucket_scores.extend(eff_bk)
                    bk_score = to_decimal(
                        evaluate_composite_rule(
                            eff_bk,
                            meta.get("rule_config"),
                            bk_cap,
                            meta.get("scoring_type"),
                        )
                    )
                    per_bucket_totals.append(bk_score)

                total_cap = to_decimal(effective_max) if effective_max is not None else None
                if item_rule_type == "BEST_ONLY":
                    best_val = max(per_bucket_totals, default=_ZERO)
                    item_score = round_decimal_raw(_clamp(best_val, total_cap), 1)
                elif item_rule_type == "BEST_WITH_BONUS":
                    item_score = to_decimal(
                        evaluate_composite_rule(
                            capped_bucket_scores,
                            meta.get("rule_config"),
                            total_cap,
                            meta.get("scoring_type"),
                        )
                    )
                else:
                    item_score = round_decimal_raw(_clamp(sum(per_bucket_totals, _ZERO), total_cap), 1)
            else:
                effective_scores = [sc for _, sc in bucketed_scores]
                if max_cnt is not None and int(max_cnt) > 0 and len(effective_scores) > int(max_cnt):
                    effective_scores = sorted(effective_scores, reverse=True)[: int(max_cnt)]

                if per_grade_cap is not None:
                    per_grade_d = to_decimal(per_grade_cap)
                    if effective_max is None:
                        effective_max = per_grade_d
                    else:
                        effective_max = min(to_decimal(effective_max), per_grade_d)

                item_score = to_decimal(
                    evaluate_composite_rule(
                        effective_scores,
                        meta.get("rule_config"),
                        effective_max,
                        meta.get("scoring_type"),
                    )
                )
            gid = meta.get("group_id")
            if gid is not None and item_groups and gid in item_groups:
                grouped_scores.setdefault(gid, []).append(item_score)
            else:
                ungrouped_sum += item_score

        grouped_sum = _ZERO
        for gid, g_scores in grouped_scores.items():
            g_meta = (item_groups or {}).get(gid, {})
            agg_type = g_meta.get("aggregation_type") or "SUM_CAP"
            g_cfg = parse_rule_config(g_meta.get("rule_config"))
            if "type" not in g_cfg:
                g_cfg["type"] = agg_type
            grouped_sum += to_decimal(
                evaluate_composite_rule(
                    g_scores,
                    g_cfg,
                    g_meta.get("max_score"),
                )
            )

        area_raw_score = ungrouped_sum + grouped_sum
        merit_adj = area_merit_points.get(aname, _ZERO)
        final_score_d = round_decimal_raw(_clamp(area_raw_score + merit_adj, amax), 1)
        final_score = float(final_score_d)

        threshold_row = (thresholds_by_area or {}).get(aid) or area.get("thresholds")
        grade_str = calculate_area_grade(
            final_score_d, amax, thresholds=threshold_row, strict_thresholds=strict_thresholds
        )
        pending_cnt = area_pending_counts.get(aid, 0)
        status_str = calculate_area_status(grade_str, pending_cnt, pass_grades=pass_grades)

        if grade_str != "S":
            is_all_s = False

        if grade_str in pass_grades:
            achieved_area_count += 1
        else:
            unmet_areas.append(
                {
                    "areaId": aid,
                    "area": aname,
                    "grade": grade_str,
                    "score": final_score,
                    "maxScore": float(amax),
                }
            )

        total_score += final_score_d
        area_results.append(
            {
                "areaId": aid,
                "area": aname,
                "score": final_score,
                "maxScore": float(amax),
                "grade": grade_str,
                "status": status_str,
                "pendingCount": pending_cnt,
            }
        )

    total_score_rounded = round_decimal(total_score, 1)
    # 일부 영역만 조회되거나 같은 영역이 중복돼도 전 영역 달성으로 판정하지 않는다.
    complete = (
        len(areas) == 5 and len({row["areaId"] for row in area_results}) == 5
        and len({str(area["name"]).strip() for area in areas if str(area.get("name") or "").strip()}) == 5
    )
    meets_area_policy = complete and achieved_area_count == 5 and achieved_area_count >= min_achieved_area_count
    meets_total_policy = min_total_score is None or total_score >= min_total_score
    all_areas_achieved = meets_area_policy and meets_total_policy

    if not areas:
        cert_status = "보완 필요"
    elif all_areas_achieved:
        cert_status = "인증 가능"
    elif total_pending_count > 0:
        cert_status = "검토중"
    else:
        cert_status = "보완 필요"

    return {
        "areas": area_results,
        "totalScore": total_score_rounded,
        "certStatus": cert_status,
        "pendingCount": total_pending_count,
        "totalMeritScore": round_decimal(total_merit_score, 1),
        "pointTotal": round_decimal(total_merit_score, 1),
        "activeMerits": round_decimal(active_merits, 1),
        "activeDemerits": round_decimal(active_demerits, 1),
        "netDemerits": round_decimal(net_demerits, 1),
        "isAllS": complete and is_all_s,
        "canPrintEvaluation": bool(all_areas_achieved),
        "unmetAreas": unmet_areas,
    }


def _normalize_cumulative_thresholds(
    thresholds_by_area: dict[Any, dict[str, Any]] | None, *, strict: bool = False,
) -> dict[int, dict[str, Any]] | None:
    """3년 누적 판정 시 기준 학년도 공통 급간(`grade=0`)을 우선 적용하도록 매핑을 정규화합니다."""
    if not thresholds_by_area:
        return thresholds_by_area  # type: ignore[return-value]
    normalized: dict[int, dict[str, Any]] = {}
    grade_rank: dict[int, int] = {}
    for key, row in thresholds_by_area.items():
        if isinstance(key, tuple) and len(key) == 2:
            aid = int(key[0])
            grd = int(key[1])
        else:
            aid = int(key)
            grd = int(row.get("grade")) if isinstance(row, dict) and row.get("grade") is not None else 0
        if strict and grd != 0:
            continue
        rank = 0 if grd == 0 else grd
        if aid not in normalized or rank < grade_rank[aid]:
            normalized[aid] = row
            grade_rank[aid] = rank
    return normalized


def calculate_merit_totals(merits: list[dict[str, Any]]) -> dict[str, Decimal]:
    """알림/인증이 공유하는 반영 상벌점 원액. 표시 반올림 이전 Decimal SSOT."""
    plus, minus = _ZERO, _ZERO
    for row in merits:
        if row.get("is_deleted") or not row.get("is_reflected", True):
            continue
        value = abs(to_decimal(row.get("points")))
        if str(row.get("type") or "-").strip().upper() in ("-", "벌점", "DEMERIT"):
            minus += value
        else:
            plus += value
    return {"merits": plus, "demerits": minus, "net": max(_ZERO, minus-plus)}


def calculate_cumulative_certification(
    areas: list[dict[str, Any]],
    submissions: list[dict[str, Any]],
    merits: list[dict[str, Any]],
    volunteer_records: list[dict[str, Any]] | None = None,
    *,
    thresholds_by_area: dict[Any, dict[str, Any]] | None = None,
    policy: dict[str, Any] | None = None,
    item_groups: dict[int, dict[str, Any]] | None = None,
    required_volunteer_hours: Any = GRADUATION_HOURS,
    strict_thresholds: bool = False,
) -> dict[str, Any]:
    """
    3년 누적 졸업 인증 판정 (5대 영역 기준 + 3년 누적 봉사 기준 시간 + 순벌점 기준).

    - 기준 학년도 `certification_areas` + `area_grade_thresholds.grade = 0` 공통 급간을 우선 적용합니다.
    - 학년도별 상이한 `area_id`/`item_id`/`group_id`는 `area_name`/`canonical_item_key`/`item_name`/`group_name`으로 정규화해 합산합니다.
    """
    normalized_thresholds = _normalize_cumulative_thresholds(thresholds_by_area, strict=strict_thresholds)
    cert_result = calculate_student_certification(
        areas=areas,
        submissions=submissions,
        merits=merits,
        thresholds_by_area=normalized_thresholds,
        policy=policy,
        item_groups=item_groups,
        is_cumulative=True,
        strict_thresholds=strict_thresholds,
    )

    cumulative_hours = _ZERO
    for vol in volunteer_records or []:
        if vol.get("is_deleted"):
            continue
        if vol.get("status") != "APPROVED":
            continue
        if not vol.get("is_counted_as_volunteer", True):
            continue
        if vol.get("is_disciplinary", False):
            continue
        cumulative_hours += to_decimal(vol.get("approved_hours"), "0")

    required_hours_d = to_decimal(required_volunteer_hours, GRADUATION_HOURS)
    volunteer_ok = cumulative_hours >= required_hours_d
    # DATA-01: 총벌점(activeDemerits)이 아닌 순벌점(netDemerits = max(0, 벌점 - 상점)) 기준으로 졸업 인증 판정
    demerit_ok = to_decimal(cert_result.get("netDemerits"), "0") <= _ZERO
    areas_ok = bool(cert_result.get("canPrintEvaluation"))

    graduation_cert_eligible = areas_ok and volunteer_ok and demerit_ok
    cert_result["cumulativeVolunteerHours"] = round_decimal(cumulative_hours, 1)
    cert_result["requiredVolunteerHours"] = round_decimal(required_hours_d, 1)
    cert_result["volunteerRequirementMet"] = volunteer_ok
    cert_result["demeritRequirementMet"] = demerit_ok
    cert_result["graduationCertEligible"] = graduation_cert_eligible
    return cert_result


async def copy_criteria_from_year(
    conn: Any,
    source_year: int,
    target_year: int,
    actor_uuid: str | None = None,
    *,
    actor: Any | None = None,
    ip_address: str | None = None,
    prepare_promotion: bool = False,
) -> dict[str, Any]:
    """
    V2 단일 트랜잭션 기준표 복제 (Bug 7 해결):
    - 폐지된 `certification_area_teachers`/`evaluation_item_teachers` 제외
    - 일회용 임시 항목(`is_temporary = TRUE`)은 절대 복제하지 않음
    """
    if int(source_year) == int(target_year):
        raise AppException(ErrorCode.VALIDATION_ERROR, "원본 학년도와 대상 학년도는 같을 수 없습니다.")

    cursor_kwargs = {"cursor": DictCursor} if DictCursor is not None else {}
    await conn.autocommit(False)
    try:
        async with conn.cursor(**cursor_kwargs) as cur:
            # 항상 연도 오름차순으로 잠가 반대 방향 복제의 데드락을 방지한다.
            locked = {}
            for year in sorted((source_year, target_year)):
                if year == source_year:
                    await cur.execute(
                        "SELECT year_id, status FROM academic_years WHERE year = %s LIMIT 1 FOR SHARE", (year,)
                    )
                else:
                    if prepare_promotion:
                        await cur.execute(
                            "INSERT INTO academic_years(year,status,is_activated) VALUES (%s,'GRACE_PERIOD',FALSE)",
                            (target_year,),
                        )
                    await cur.execute(
                        "SELECT year_id, status FROM academic_years WHERE year = %s LIMIT 1 FOR UPDATE", (year,)
                    )
                row = await cur.fetchone()
                if not row:
                    raise AppException(ErrorCode.NOT_FOUND, f"학년도({year})를 찾을 수 없습니다.")
                locked[year] = row
            if prepare_promotion and locked[source_year]["status"] != "ACTIVE":
                raise AppException(ErrorCode.INACTIVE_YEAR)
            src_year_id = int(locked[source_year]["year_id"])
            tgt_row = locked[target_year]
            if tgt_row["status"] == "CLOSED":
                raise AppException(ErrorCode.INACTIVE_YEAR)
            tgt_year_id = int(tgt_row["year_id"])

            await cur.execute(
                "SELECT area_id FROM certification_areas WHERE year_id = %s LIMIT 1",
                (tgt_year_id,),
            )
            if await cur.fetchone():
                raise AppException(ErrorCode.CONFLICT, f"{target_year}학년에 이미 인증 기준이 존재합니다.")

            await cur.execute(
                "SELECT policy_id FROM certification_policies WHERE year_id = %s LIMIT 1",
                (tgt_year_id,),
            )
            if await cur.fetchone():
                raise AppException(ErrorCode.CONFLICT, f"{target_year}학년에 이미 인증 정책이 존재합니다.")

            await cur.execute(
                """
                SELECT area_id, grade, name, ratio_pct, max_score, display_order, description
                FROM certification_areas
                WHERE year_id = %s
                ORDER BY display_order ASC, area_id ASC
                """,
                (src_year_id,),
            )
            src_areas = await cur.fetchall() or []
            if not src_areas:
                raise AppException(ErrorCode.NOT_FOUND, f"원본 학년도({source_year})에 복제할 기준이 없습니다.")

            if prepare_promotion:
                await freeze_promotion_source(cur, src_year_id, tgt_year_id, actor_uuid)

            # 1. certification_policies 복제
            await cur.execute(
                """
                SELECT min_total_score, required_min_area_grade, min_achieved_area_count,
                       pass_grades_json, rule_description
                FROM certification_policies
                WHERE year_id = %s
                LIMIT 1
                """,
                (src_year_id,),
            )
            pol = await cur.fetchone()
            if pol:
                pass_json = (
                    pol["pass_grades_json"]
                    if isinstance(pol["pass_grades_json"], str) or pol["pass_grades_json"] is None
                    else json.dumps(pol["pass_grades_json"], ensure_ascii=False)
                )
                await cur.execute(
                    """
                    INSERT INTO certification_policies (
                        year_id, min_total_score, required_min_area_grade,
                        min_achieved_area_count, pass_grades_json, rule_description
                    ) VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    (
                        tgt_year_id,
                        pol["min_total_score"],
                        pol["required_min_area_grade"],
                        pol["min_achieved_area_count"],
                        pass_json,
                        pol["rule_description"],
                    ),
                )

            # 2. certification_areas 복제
            area_map: dict[int, int] = {}
            for area in src_areas:
                await cur.execute(
                    """
                    INSERT INTO certification_areas (year_id, grade, name, ratio_pct, max_score, display_order, description)
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        tgt_year_id,
                        area["grade"],
                        area["name"],
                        area["ratio_pct"],
                        area["max_score"],
                        area["display_order"],
                        area.get("description"),
                    ),
                )
                area_map[int(area["area_id"])] = int(cur.lastrowid)

            # 3. area_grade_thresholds 복제
            copied_thresholds_count = 0
            await cur.execute(
                """
                SELECT grade, area_id, s_threshold_pct, a_threshold_pct, b_threshold_pct,
                       s_min_score, a_min_score, b_min_score
                FROM area_grade_thresholds
                WHERE year_id = %s
                """,
                (src_year_id,),
            )
            for th in await cur.fetchall() or []:
                new_area_id = area_map.get(int(th["area_id"]))
                if new_area_id is None:
                    continue
                await cur.execute(
                    """
                    INSERT INTO area_grade_thresholds (
                        year_id, grade, area_id,
                        s_threshold_pct, a_threshold_pct, b_threshold_pct,
                        s_min_score, a_min_score, b_min_score
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        tgt_year_id,
                        th["grade"],
                        new_area_id,
                        th["s_threshold_pct"],
                        th["a_threshold_pct"],
                        th["b_threshold_pct"],
                        th["s_min_score"],
                        th["a_min_score"],
                        th["b_min_score"],
                    ),
                )
                copied_thresholds_count += 1

            # 4. evaluation_item_groups 복제
            group_map: dict[int, int] = {}
            copied_groups_count = 0
            for old_area_id, new_area_id in area_map.items():
                await cur.execute(
                    """
                    SELECT group_id, name, max_score, aggregation_type, rule_config
                    FROM evaluation_item_groups
                    WHERE area_id = %s
                    """,
                    (old_area_id,),
                )
                for grp in await cur.fetchall() or []:
                    cfg_str = (
                        grp["rule_config"]
                        if isinstance(grp["rule_config"], str) or grp["rule_config"] is None
                        else json.dumps(grp["rule_config"], ensure_ascii=False)
                    )
                    await cur.execute(
                        """
                        INSERT INTO evaluation_item_groups (area_id, name, max_score, aggregation_type, rule_config)
                        VALUES (%s, %s, %s, %s, %s)
                        """,
                        (new_area_id, grp["name"], grp["max_score"], grp["aggregation_type"], cfg_str),
                    )
                    group_map[int(grp["group_id"])] = int(cur.lastrowid)
                    copied_groups_count += 1

            # 5. evaluation_items (`is_temporary = FALSE` 필터링) + 하위 과목/규칙 복제
            copied_items_count = 0
            copied_subjects_count = 0
            copied_rules_count = 0
            for old_area_id, new_area_id in area_map.items():
                await cur.execute(
                    """
                    SELECT item_id, group_id, name, target_grade, target_semester,
                           max_score, max_score_per_grade, unit_type, max_count_per_year,
                           display_order, scoring_type, aggregation_scope, requires_evidence,
                           rule_config, is_active
                    FROM evaluation_items
                    WHERE area_id = %s AND is_temporary = FALSE
                    ORDER BY display_order ASC, item_id ASC
                    """,
                    (old_area_id,),
                )
                for item in await cur.fetchall() or []:
                    new_group_id = group_map.get(int(item["group_id"])) if item.get("group_id") else None
                    cfg_str = (
                        item["rule_config"]
                        if isinstance(item["rule_config"], str) or item["rule_config"] is None
                        else json.dumps(item["rule_config"], ensure_ascii=False)
                    )
                    await cur.execute(
                        """
                        INSERT INTO evaluation_items (
                            area_id, group_id, name, target_grade, target_semester,
                            max_score, max_score_per_grade, unit_type, max_count_per_year,
                            display_order, scoring_type, aggregation_scope, requires_evidence,
                            rule_config, is_temporary, is_consumed, is_active
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, FALSE, FALSE, %s)
                        """,
                        (
                            new_area_id,
                            new_group_id,
                            item["name"],
                            item["target_grade"],
                            item["target_semester"],
                            item["max_score"],
                            item["max_score_per_grade"],
                            item["unit_type"],
                            item["max_count_per_year"],
                            item["display_order"],
                            item["scoring_type"],
                            item["aggregation_scope"],
                            item["requires_evidence"],
                            cfg_str,
                            item["is_active"],
                        ),
                    )
                    new_item_id = int(cur.lastrowid)
                    copied_items_count += 1

                    await cur.execute(
                        """
                        SELECT target_grade, subject_group, subject_name, is_active
                        FROM evaluation_target_subjects
                        WHERE item_id = %s
                        """,
                        (item["item_id"],),
                    )
                    for subj in await cur.fetchall() or []:
                        await cur.execute(
                            """
                            INSERT INTO evaluation_target_subjects (
                                item_id, target_grade, subject_group, subject_name, is_active
                            ) VALUES (%s, %s, %s, %s, %s)
                            """,
                            (
                                new_item_id,
                                subj["target_grade"],
                                subj["subject_group"],
                                subj["subject_name"],
                                subj["is_active"],
                            ),
                        )
                        copied_subjects_count += 1

                    await cur.execute(
                        """
                        SELECT rule_type, condition_value, min_value, max_value, grade_label,
                               target_grade, target_semester, extra_tag, score, sort_order
                        FROM scoring_rules
                        WHERE item_id = %s
                        """,
                        (item["item_id"],),
                    )
                    for rule in await cur.fetchall() or []:
                        await cur.execute(
                            """
                            INSERT INTO scoring_rules (
                                item_id, rule_type, condition_value, min_value, max_value, grade_label,
                                target_grade, target_semester, extra_tag, score, sort_order
                            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                            """,
                            (
                                new_item_id,
                                rule["rule_type"],
                                rule["condition_value"],
                                rule["min_value"],
                                rule["max_value"],
                                rule["grade_label"],
                                rule["target_grade"],
                                rule["target_semester"],
                                rule["extra_tag"],
                                rule["score"],
                                rule["sort_order"],
                            ),
                        )
                        copied_rules_count += 1

            await cur.execute(
                "UPDATE academic_years SET copied_from_year_id = %s WHERE year_id = %s",
                (src_year_id, tgt_year_id),
            )

        audit_actor = actor if actor is not None else ({"uuid": actor_uuid, "role": "system"} if actor_uuid else None)
        await record_audit_log(
            conn, actor=audit_actor, action_type="PROMOTION_PREPARE" if prepare_promotion else "COPY_CRITERIA",
            target_type="academic_years",
            target_id=target_year, ip_address=ip_address,
            details={"source_year": source_year, "target_year": target_year}, raise_on_error=True,
        )
        await conn.commit()
    except BaseException:
        try:
            await conn.rollback()
        except Exception:  # noqa: BLE001
            # 어떤 롤백 오류라도 연결 재사용을 막아야 한다. DB는 연결 종료 시 롤백한다.
            safe_close_connection(conn)
        raise
    finally:
        try:
            await conn.autocommit(True)
        except Exception:  # noqa: BLE001
            safe_close_connection(conn)

    return {
        "source_year": source_year,
        "target_year": target_year,
        "actor_uuid": actor_uuid,
        "copied_areas_count": len(area_map),
        "copied_thresholds_count": copied_thresholds_count,
        "copied_groups_count": copied_groups_count,
        "copied_items_count": copied_items_count,
        "copied_subjects_count": copied_subjects_count,
        "copied_rules_count": copied_rules_count,
        "copied_teacher_mappings_count": 0,
    }
