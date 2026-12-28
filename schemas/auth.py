"""Part A(Platform & Auth) 요청/응답 DTO 스키마."""

from __future__ import annotations

from datetime import date, datetime
from typing import Literal

from pydantic import AliasChoices, BaseModel, Field, field_validator, model_validator

from schemas.common import KST, StrictBaseModel


def _normalize_roster_fields(
    *,
    student_number: str | None,
    grade: int | None,
    class_no: int | None,
    number: int | None,
) -> tuple[int | None, int | None, int | None]:
    if student_number is not None:
        parsed_grade = int(student_number[0])
        parsed_class = int(student_number[1])
        parsed_number = int(student_number[2:])
        if parsed_class < 1 or parsed_number < 1:
            raise ValueError("학번(GCCN)의 반과 번호는 1 이상이어야 합니다.")
        if grade is not None and grade != parsed_grade:
            raise ValueError("학번과 학년 정보가 일치하지 않습니다.")
        if class_no is not None and class_no != parsed_class:
            raise ValueError("학번과 반 정보가 일치하지 않습니다.")
        if number is not None and number != parsed_number:
            raise ValueError("학번과 번호 정보가 일치하지 않습니다.")
        return parsed_grade, parsed_class, parsed_number
    parts = (grade, class_no, number)
    if any(p is not None for p in parts) and not all(p is not None for p in parts):
        raise ValueError("학년, 반, 번호는 모두 함께 입력하거나 모두 생략해야 합니다.")
    return grade, class_no, number


class LoginRequest(StrictBaseModel):
    """[AUTH-01] 사용자 로그인 요청."""

    username: str = Field(..., min_length=1, max_length=320, description="로그인 계정 ID 또는 이메일")
    password: str = Field(..., min_length=1, max_length=128, description="비밀번호")


class RefreshRequest(StrictBaseModel):
    """[AUTH-02] Refresh Token Rotation(RTR) 요청."""

    refresh_token: str = Field(..., min_length=1, description="리프레시 토큰")


class LogoutRequest(StrictBaseModel):
    """[AUTH-03] 선택적 리프레시 토큰 포함 로그아웃 요청."""

    refresh_token: str | None = Field(default=None, description="함께 폐기할 리프레시 토큰 (선택)")


class SendOtpRequest(StrictBaseModel):
    """[AUTH-05] 이메일 OTP 발송 요청."""

    email: str = Field(..., min_length=5, max_length=320, description="수신 이메일 주소")
    purpose: Literal["forgot_password", "email_change", "register"] = Field(
        ..., description="OTP 발급 목적"
    )
    invitation_code: str | None = Field(
        default=None,
        min_length=3,
        max_length=64,
        description="회원가입(purpose=register) OTP 발송 시 선택적 초대 코드 사전 검증",
    )
    admin_registration_code: str | None = Field(
        default=None, max_length=128, description="관리자 코드 단독 가입 시 사전 검증 코드"
    )
    name: str | None = Field(default=None, min_length=1, max_length=20, description="명단 가입 시 성명")
    student_number: str | None = Field(
        default=None, pattern=r"^[1-3][0-9]{3}$", description="학생 명단 가입 시 4자리 학번(GCCN)"
    )
    grade: int | None = Field(default=None, ge=1, le=3)
    class_no: int | None = Field(default=None, ge=1, le=99)
    number: int | None = Field(default=None, ge=1, le=99)
    roster_role: Literal["student", "teacher"] | None = None

    @model_validator(mode="after")
    def validate_roster_fields(self) -> SendOtpRequest:
        self.grade, self.class_no, self.number = _normalize_roster_fields(
            student_number=self.student_number,
            grade=self.grade,
            class_no=self.class_no,
            number=self.number,
        )
        return self


class VerifyOtpRequest(StrictBaseModel):
    """[AUTH-06] 이메일 OTP 인증번호 검증 요청."""

    email: str = Field(..., min_length=5, max_length=320, description="이메일 주소")
    code: str = Field(..., min_length=6, max_length=6, pattern=r"^[0-9]{6}$", description="6자리 숫자 인증번호")
    purpose: Literal["forgot_password", "email_change", "register"] = Field(
        ..., description="OTP 검증 목적"
    )


class ForgotPasswordRequest(StrictBaseModel):
    """[AUTH-07] 비밀번호 찾기 재설정 요청."""

    email: str = Field(..., min_length=5, max_length=320, description="계정 이메일")
    reset_token: str = Field(..., min_length=1, description="OTP 검증으로 발급된 1회성 재설정 토큰")
    new_password: str = Field(..., min_length=8, max_length=72, description="새 비밀번호")


class RegisterRequest(StrictBaseModel):
    """[AUTH-08] 초대 코드/관리자 코드/사전 등록 명단 기반 회원가입 요청 (단일 DB 트랜잭션)."""

    invitation_code: str | None = Field(default=None, min_length=3, max_length=40, description="초대 코드")
    id: str | None = Field(
        default=None,
        min_length=3,
        max_length=50,
        pattern=r"^[A-Za-z0-9_.-]+$",
        description="로그인 아이디 (생략 시 이메일 기반으로 자동 생성)",
    )
    password: str = Field(..., min_length=8, max_length=72, description="비밀번호")
    name: str = Field(..., min_length=1, max_length=20, description="실명")
    email: str = Field(..., min_length=5, max_length=255, description="이메일 주소")
    register_token: str = Field(..., min_length=1, description="OTP(purpose=register) 검증으로 발급된 1회성 가입 토큰")
    terms_agreed: Literal[True] = Field(..., description="이용약관 필수 동의")
    terms_version: str = Field(..., min_length=1, max_length=20, description="동의한 이용약관 버전 또는 시행일")
    privacy_agreed: Literal[True] = Field(..., description="개인정보 수집·이용 필수 동의")
    privacy_version: str = Field(..., min_length=1, max_length=20, description="동의한 개인정보처리방침 버전 또는 시행일")
    admin_registration_code: str | None = Field(
        default=None, max_length=128, description="관리자(role=2) 가입 시 관리자 등록 코드"
    )
    student_number: str | None = Field(
        default=None, pattern=r"^[1-3][0-9]{3}$", description="학생 명단 가입 시 4자리 학번(GCCN)"
    )
    grade: int | None = Field(default=None, ge=1, le=3)
    class_no: int | None = Field(default=None, ge=1, le=99)
    number: int | None = Field(default=None, ge=1, le=99)
    roster_role: Literal["student", "teacher"] | None = None

    @field_validator("id", mode="before")
    @classmethod
    def blank_id_to_none(cls, value: str | None) -> str | None:
        if isinstance(value, str) and not value.strip():
            return None
        return value.strip() if isinstance(value, str) else value

    @model_validator(mode="after")
    def validate_roster_fields(self) -> RegisterRequest:
        self.grade, self.class_no, self.number = _normalize_roster_fields(
            student_number=self.student_number,
            grade=self.grade,
            class_no=self.class_no,
            number=self.number,
        )
        return self


class ForceChangePasswordRequest(StrictBaseModel):
    """[AUTH-09] 강제 비밀번호 변경 요청."""

    current_password: str = Field(..., min_length=1, max_length=128, description="현재(임시) 비밀번호")
    new_password: str = Field(..., min_length=8, max_length=72, description="새 비밀번호")


class ChangeEmailRequest(StrictBaseModel):
    """[AUTH-10] 내 이메일 주소 변경 요청."""

    new_email: str = Field(..., min_length=5, max_length=255, description="새 이메일 주소")
    password: str = Field(..., min_length=1, max_length=128, description="현재 비밀번호 확인")
    email_change_token: str = Field(..., min_length=1, description="OTP 검증으로 발급된 이메일 변경 토큰")


class ChangePasswordRequest(StrictBaseModel):
    """[AUTH-11] 마이페이지 일반 비밀번호 변경 요청."""

    current_password: str = Field(..., min_length=1, max_length=128, description="현재 비밀번호")
    new_password: str = Field(..., min_length=8, max_length=72, description="새 비밀번호")


class UploadTicketRequest(StrictBaseModel):
    """[STOR-02] 60초 일회용 다운로드 티켓 발급 요청."""

    file_path: str = Field(..., min_length=1, max_length=500, description="다운로드 대상 스토리지 상대 경로")
    reason: str | None = Field(
        default=None,
        max_length=200,
        description="다운로드 사유 (개인정보의 안전성 확보조치 기준 제8조 제2항)",
    )


class StorageGcRequest(StrictBaseModel):
    """[STOR-GC] 스토리지 고아 파일 정리 요청."""

    max_age_seconds: int = Field(default=3600, ge=60, le=31536000, description="미참조 경과 기준(초, 기본 1시간)")
    grace_period_hours: int | None = Field(
        default=None, ge=1, le=8760, description="미참조 경과 기준(시간, 지정 시 max_age_seconds보다 우선)"
    )
    dry_run: bool = Field(default=True, description="시뮬레이션 모드 여부 (기본 True — 안전 기본값)")


class SystemPurgeRequest(StrictBaseModel):
    """[SYS-PURGE] 소프트 삭제 만료 데이터 영구 정리 요청."""

    retention_days: int = Field(default=730, ge=1, le=3650, description="보관 일수 기준 (기본 2년)")
    target: Literal["all", "soft_deleted", "expired_students"] = Field(
        default="all", description="파기 대상 범위 (all | soft_deleted | expired_students)"
    )
    dry_run: bool = Field(default=True, description="시뮬레이션 모드 여부 (기본 True — 안전 기본값)")


class GraduatePurgeRequest(StrictBaseModel):
    """[GRAD-02] 보존 기한 만료 졸업생/전출생 PII 전용 파기 요청."""

    dry_run: bool = Field(default=True, description="시뮬레이션 모드 여부 (기본 True — 안전 기본값)")
    cutoff_date: date | None = Field(
        default=None,
        validation_alias=AliasChoices("cutoff_date", "retention_cutoff_date"),
        description="보관 기한 만료 판정 기준일(YYYY-MM-DD, 미지정 시 서버 현재 날짜, 미래 날짜 불가)",
    )

    @field_validator("cutoff_date")
    @classmethod
    def reject_future_cutoff_date(cls, value: date | None) -> date | None:
        if value is not None and value > datetime.now(KST).date():
            raise ValueError("만료 판정 기준일(cutoff_date)은 오늘 이후의 미래 날짜를 지정할 수 없습니다.")
        return value


class AdminResetPasswordRequest(StrictBaseModel):
    """[AUTH-12] 관리자 비밀번호 강제 초기화 옵션."""

    notify_email: bool = Field(default=True, description="초기화 후 대상 사용자 이메일로 임시 비밀번호 안내 발송 여부")
    include_temp_password_in_email: bool = Field(
        default=False,
        description="이메일 본문에 임시 비밀번호 포함 여부 (false 설정 시 평문 비밀번호 미전송 안내 메일만 발송)",
    )


class UploadFileResponse(BaseModel):
    """[STOR-01] 파일 업로드 응답 DTO."""

    file_path: str
    original_filename: str
    file_size: int
    content_type: str


class UploadTicketResponse(BaseModel):
    """[STOR-02] 60초 일회용 다운로드 티켓 응답 DTO."""

    ticket: str
    download_url: str
    expires_in: int
