# 부산소프트웨어마이스터고등학교 마이스터 역량인증제 V2 백엔드 API 계약서
**Master Backend API Contract Specification**

- **문서 버전**: v2.0.0
- **작성 기준일자**: 2026-11-16
- **적용 시스템**: 부산소프트웨어마이스터고등학교 마이스터 역량인증제 통합 운영 플랫폼
- **기본 경로(Base URL)**: `/api/v2`
- **통신 프로토콜**: HTTPS / RESTful API / Server-Sent Events (SSE)
- **데이터 교환 형식**: JSON (`application/json`), Multipart Form-Data (`multipart/form-data`)
- **문자 인코딩**: UTF-8
- **기본 타임존**: Asia/Seoul (KST, UTC+09:00, ISO-8601 표준 포맷 표기)

---

## 📋 목차 (Table of Contents)

- [파트 A — 공통 인프라 · 인증/보안 · 스토리지 (Platform & Auth)](#파트-a--공통-인프라--인증보안--스토리지-platform--auth)
  - [1. 공통 코어 아키텍처 규격](#1-공통-코어-아키텍처-규격)
  - [2. 인증/보안 및 세션 관리 규격](#2-인증보안-및-세션-관리-규격)
  - [3. 공통 RBAC 인가 가드 및 권한 통제 모델](#3-공통-rbac-인가-가드-및-권한-통제-모델)
  - [4. 파일 스토리지 및 60초 일회용 다운로드 티켓 프로토콜](#4-파일-스토리지-및-60초-일회용-다운로드-티켓-프로토콜)
  - [5. 통합 시스템 감사 로그 규격](#5-통합-시스템-감사-로그-규격)
  - [6. 파트 A 엔드포인트 상세 명세](#6-파트-a-엔드포인트-상세-명세)
  - [7. 파트 A 해야 할 일 목록 (TODO / 구현 체크리스트)](#7-파트-a-해야-할-일-목록-todo--구현-체크리스트)
- [파트 B — 평가 기준 · 배점 엔진 · 역량 인증/심의 (Certification Core)](#파트-b--평가-기준--배점-엔진--역량-인증심의-certification-core)
- [파트 C — 봉사시간 통합 · 상벌점(그린마일리지) · 알림 (Volunteer & Points)](#파트-c--봉사시간-통합--상벌점그린마일리지--알림-volunteer--points)
- [파트 D — 학적/진급 · NEIS · 비동기 배치 · 통계 · AI (Admin Ops & AI)](#파트-d--학적진급--neis--비동기-배치--통계--ai-admin-ops--ai)

---

# 파트 A — 공통 인프라 · 인증/보안 · 스토리지 (Platform & Auth)

## 1. 공통 코어 아키텍처 규격

### 1.1 Base URL 및 통신 프로토콜 규격
- 모든 V2 백엔드 API는 **`/api/v2`** 를 루트 경로로 사용합니다.
- 레거시 클라이언트(V1)와의 네임스페이스 충돌을 방지하며, HTTP Status Code와 비즈니스 결과 코드를 명확히 분리하여 반환합니다.

### 1.2 `SrFormat` 표준 응답 봉투 및 직렬화 규칙
모든 API 응답은 `BE/sr_format.py`의 구조를 고도화한 `SrFormat` JSON Envelope으로 래핑됩니다. 신규 V2 클라이언트와 레거시 호환성을 완벽히 보장하기 위해 최상위 필드를 표준화합니다.

#### 표준 필드 구조
| 필드명 | 데이터 타입 | 필수 여부 | 설명 |
| :--- | :---: | :---: | :--- |
| `status` | integer | 필수 | HTTP Status Code (200, 201, 400, 401, 403, 404, 409, 500 등) |
| `code` | string | 필수 | 비즈니스 결과 코드 (`SUCCESS` 또는 표준 에러 코드 사전 준수) |
| `message` | string | 필수 | 사용자 및 프론트엔드 안내 메시지 (한국어) |
| `data` | object \| array \| null | 필수 | 실제 응답 데이터 페이로드 (실패 시 `null`) |
| `metadata` | object \| null | 선택 | 페이징 정보, 집계 요약, 서버 시간 메타데이터 (단건 조회 등 불필요 시 `null`) |
| `status_code` | integer | 필수 | [하위 호환] HTTP Status Code |
| `success` | boolean | 필수 | [하위 호환] 요청 성공 여부 (`true` / `false`) |
| `error` | object \| null | 필수 | [하위 호환] 에러 상세 객체 `{ "code": "...", "message": "..." }` (성공 시 `null`) |

#### 성공 응답 JSON 예시
```json
{
  "status": 200,
  "code": "SUCCESS",
  "message": "요청이 성공적으로 처리되었습니다.",
  "data": {
    "user_uuid": "550e8400-e29b-41d4-a716-446655440000",
    "name": "홍길동",
    "role": "student"
  },
  "metadata": {
    "server_time": "2026-11-16T13:30:00+09:00"
  },
  "status_code": 200,
  "success": true,
  "error": null
}
```

#### 실패 응답 JSON 예시
```json
{
  "status": 403,
  "code": "FORBIDDEN_CLASS_ACCESS",
  "message": "담당 학급 학생의 데이터에만 접근할 수 있습니다.",
  "data": null,
  "metadata": {
    "server_time": "2026-11-16T13:30:00+09:00"
  },
  "status_code": 403,
  "success": false,
  "error": {
    "code": "FORBIDDEN_CLASS_ACCESS",
    "message": "담당 학급 학생의 데이터에만 접근할 수 있습니다."
  }
}
```

### 1.3 데이터베이스 커넥션 풀 & Redis 인프라 규격
1. **RDBMS (MySQL 8.0+)**:
   - 풀 설정: `pool_size = 20`, `max_overflow = 30`, `pool_recycle = 1800`, `pool_pre_ping = True`
   - 격리 수준: `READ COMMITTED` (낙관적 락 동시성 제어 및 데드락 방지)
2. **In-Memory Cache & Lock (Redis 7.0+)**:
   - 커넥션 풀: `max_connections = 50`, `socket_timeout = 3.0s`, `socket_connect_timeout = 2.0s`
   - 용도: 세션 토큰 화이트리스트/블랙리스트, OTP 발송 쿨다운, 60초 다운로드 티켓 원자적 소비, 동시성 분산 락 (`Redlock`), SSE Pub/Sub 브로커

### 1.4 Fail-Closed (HTTP 503) 및 서킷 브레이커 장애 격리 원칙
기존 백엔드의 `SafeRedisWrapper`가 Redis 장애 시 `None`을 반환하여 JWT 블랙리스트 검증을 무조건 통과시키던 치명적 결함(Bug 3, Bug 4)을 전면 제거합니다.
- **Fail-Closed 정책 강제**: 인증/인가, 다운로드 티켓 소비, 동시성 락 등 보안/정합성 필수 작업 중 Redis 연결 실패 또는 서킷 브레이커 `OPEN` 상태 감지 시, Fail-Open(우회 통과)을 엄격히 금지하고 즉시 **HTTP 503 `SERVICE_UNAVAILABLE`** 에러를 반환하여 안전하게 차단합니다.
- **서킷 브레이커 파라미터**: 5초 내 연속 5회 타임아웃/실패 발생 시 `OPEN` 상태로 전이 (30초간 Redis 호출 차단 후 `HALF-OPEN` 복구 시도).

### 1.5 페이징, 정렬 및 메타데이터 표준 규격
- **Request Query Parameters**:
  - `page`: int (기본값: `1`, 최소값: `1`)
  - `size`: int (기본값: `20`, 최소값: `1`, 최대값: `100`)
  - `sort_by`: string (정렬 기준 컬럼, e.g. `"created_at"`, `"occurred_at"`, `"student_number"`)
  - `sort_direction`: string (`"asc"` | `"desc"`, 기본값: `"desc"`)
- **Response `metadata` 스키마**:
  ```json
  {
    "page": 1,
    "size": 20,
    "total_elements": 105,
    "total_pages": 6,
    "has_next": true,
    "has_prev": false,
    "server_time": "2026-11-16T13:30:00+09:00"
  }
  ```

### 1.6 24종 표준 에러 코드 전체 사전 및 HTTP 매핑 표

| HTTP 상태 | 비즈니스 에러 코드 (`code`) | 상세 원인 및 프론트엔드 대응 지침 |
| :---: | :--- | :--- |
| `400` | `VALIDATION_ERROR` | 요청 Body, Query, Path 파라미터 누락 또는 유효성 검증 실패 |
| `400` | `INVALID_SCORE` | 부여 점수가 평가 항목의 유효 범위(`0 <= score <= max_score`)를 벗어남 |
| `400` | `INVALID_POINT_SIGN` | 상점에 음수 점수 전달, 벌점에 양수 점수 전달 등 유형과 부호 모순 |
| `400` | `INVALID_FILE_TYPE` | 19종 화이트리스트에 없는 파일 확장자이거나 첫 32바이트 바이너리 매직바이트 위조 감지 |
| `400` | `FILE_TOO_LARGE` | 업로드 파일 용량이 50MB(52,428,800 Bytes)를 초과함 |
| `400` | `INACTIVE_YEAR` | 비활성(CLOSED) 상태인 학학년도에 신규 증빙 제출 또는 평가 실적 수정을 시도함 |
| `400` | `INVALID_PASSWORD_FORMAT` | 비밀번호 복잡도 미충족 (영문 대소문자, 숫자, 특수문자 조합 8자 이상 필요) |
| `400` | `INVALID_OTP_CODE` | 전송된 이메일 OTP 6자리 인증번호가 일치하지 않음 |
| `400` | `OTP_MAX_ATTEMPTS_EXCEEDED` | OTP 인증 시도 5회 초과로 해당 OTP가 자동 무효화됨 (재발송 필요) |
| `400` | `EMAIL_COOLDOWN_ACTIVE` | OTP 발송 후 60초 재발송 대기시간(쿨다운)이 경과하지 않음 |
| `400` | `VOLUNTEER_DAILY_LIMIT_EXCEEDED` | 일일 봉사시간 인정 상한 초과 (평일 기본 2시간/사유제출 8시간, 휴일 8시간) |
| `400` | `VOLUNTEER_ASSISTANT_SEMESTER_LIMIT_EXCEEDED` | 교내 도우미 봉사활동 학기당 20시간 상한 초과 |
| `401` | `UNAUTHORIZED` | 인증 헤더 누락, 토큰 만료, 잘못된 서명 또는 Redis 로그아웃 블랙리스트 토큰 |
| `401` | `INVALID_DOWNLOAD_TICKET` | 60초 일회용 다운로드 티켓이 만료되었거나 이미 소비되었거나 경로가 불일치함 |
| `401` | `TOKEN_REVOKED` | 비밀번호 변경, 계정 초기화 등으로 발급된 모든 세션 토큰이 일괄 무효화됨 |
| `403` | `FORBIDDEN` | 사용자 역할(`role`) 권한 부족 또는 타인 리소스 무단 접근(IDOR 차단) |
| `403` | `FORBIDDEN_CLASS_ACCESS` | 정담임/부담임 교사가 담당 학급 외 타 학급 학생의 데이터에 접근 또는 승인 시도함 (Bug 8 해결) |
| `403` | `FORBIDDEN_EVALUATOR` | 학생 제출 건 승인 권한(해당 학생 정담임/부담임 전용) 또는 위임 권한이 없는 사용자의 심사 시도 |
| `403` | `MUST_CHANGE_PASSWORD` | 최초 로그인 또는 비밀번호 초기화 계정으로, 강제 변경 전 타 API 호출 차단 |
| `404` | `NOT_FOUND` | 요청한 리소스(사용자, 제출물, 상벌점, 학년도, 봉사기록 등)가 존재하지 않음 |
| `409` | `CONFLICT` | 낙관적 락 충돌 (`version` 불일치), 이미 처리된 상태 전이 모순 |
| `409` | `DUPLICATE_LOGIN_ID` | 이미 사용 중인 로그인 계정 아이디 또는 이메일 주소 |
| `429` | `RATE_LIMIT_EXCEEDED` | 로그인(20회/분), OTP(10회/분), AI 챗봇(15회/분) 호출 빈도 제한 초과 |
| `503` | `SERVICE_UNAVAILABLE` | Redis 장애, DB 풀 고갈 또는 서킷 브레이커 OPEN에 따른 안전한 Fail-Closed 요청 차단 |

### 1.7 `schema_v2.sql` DDL 및 데이터베이스 스키마 요약
V2 마이스터 역량인증제는 18개 기존 테이블에 4개 신규 테이블(`volunteer_plans`, `volunteer_records`, `merit_rules`, `area_grade_thresholds`)을 추가하고, 기존 테이블에 낙관적 락(`version`), 강제비밀번호변경(`must_change_password`), 졸업보관기한(`retention_until`) 컬럼을 반영합니다.

```sql
-- [신규/수정 핵심 DDL 요약]
-- 1. 사용자 테이블 확장
ALTER TABLE users ADD COLUMN must_change_password BOOLEAN NOT NULL DEFAULT FALSE COMMENT '최초/초기화 비밀번호 강제 변경 여부';
ALTER TABLE users ADD COLUMN is_deleted BOOLEAN NOT NULL DEFAULT FALSE COMMENT '소프트 삭제 여부';

-- 2. 학생 학적 테이블 확장
ALTER TABLE students ADD COLUMN retention_until DATE NULL COMMENT '졸업생 2년 보관 만료일';
ALTER TABLE students ADD COLUMN enrollment_status ENUM('ENROLLED', 'LEAVE', 'DROPOUT', 'TRANSFERRED_OUT', 'GRADUATED') NOT NULL DEFAULT 'ENROLLED' COMMENT '학적 상태';

-- 2-1. 교원 테이블 단순화 (부서/교과 제거)
ALTER TABLE teachers DROP COLUMN department;
ALTER TABLE teachers DROP COLUMN subject;
ALTER TABLE teachers MODIFY COLUMN position ENUM('정담임', '부담임', '일반교사') NOT NULL DEFAULT '일반교사' COMMENT '직책 (부서/교과전담 폐지)';

-- 2-2. 교사 위임 권한 테이블 신설 (admin 지정 교사 전용 권한)
CREATE TABLE teacher_delegated_permissions (
    delegation_id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    teacher_id INT NOT NULL,
    permission_code ENUM('EXCEL_UPLOAD', 'BATCH_CONFIRM', 'COMMITTEE_DELIBERATE') NOT NULL COMMENT '관리자 위임 권한 코드',
    granted_by_uuid CHAR(36) NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uk_teacher_permission (teacher_id, permission_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 3. 증빙 제출 및 평가항목 테이블 확장 (낙관적 락 및 일회용 임시 항목 지원)
ALTER TABLE submissions ADD COLUMN version INT NOT NULL DEFAULT 1 COMMENT '낙관적 락 동시성 제어 버전';
ALTER TABLE submissions ADD COLUMN approval_stage ENUM('DRAFT', 'SUBMITTED', 'TEACHER_CONFIRMED', 'COMMITTEE_APPROVED', 'AWARDED', 'REJECTED') NOT NULL DEFAULT 'SUBMITTED' COMMENT '공식 4단계 인증 승인 상태';
ALTER TABLE evaluation_items ADD COLUMN is_temporary BOOLEAN NOT NULL DEFAULT FALSE COMMENT '교사 임의 부여용 일회용 임시 항목 여부';
ALTER TABLE evaluation_items ADD COLUMN created_by_teacher_id INT NULL COMMENT '임시 항목 생성 교사 ID';
ALTER TABLE evaluation_items ADD COLUMN is_consumed BOOLEAN NOT NULL DEFAULT FALSE COMMENT '일회용 임시 항목 사용 완료 여부';

-- 4. 학교 생활규정 상벌점 마스터 테이블 신설
CREATE TABLE merit_rules (
    rule_id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    rule_code VARCHAR(20) NOT NULL UNIQUE COMMENT '규정 코드 (MR-01, DM-01 등)',
    category VARCHAR(50) NOT NULL COMMENT '항목 분류',
    name VARCHAR(200) NOT NULL COMMENT '규정 항목명',
    type ENUM('MERIT', 'DEMERIT') NOT NULL COMMENT '상점 / 벌점 구분',
    default_points DECIMAL(5,2) NOT NULL COMMENT '기본 배점',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 5. 동적 등급(S/A/B) 커트라인 테이블 신설
CREATE TABLE area_grade_thresholds (
    threshold_id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    year_id INT NOT NULL,
    grade TINYINT NOT NULL,
    area_id INT NOT NULL,
    s_threshold_pct DECIMAL(5,2) NOT NULL DEFAULT 90.00,
    a_threshold_pct DECIMAL(5,2) NOT NULL DEFAULT 80.00,
    b_threshold_pct DECIMAL(5,2) NOT NULL DEFAULT 70.00,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uk_year_grade_area (year_id, grade, area_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
```

---

## 2. 인증/보안 및 세션 관리 규격

### 2.1 JWT Access (240m) & Refresh Token (14d, RTR) 아키텍처
1. **Access Token**:
   - 유효기간: **240분 (4시간)**, 알고리즘: HMAC-SHA256 (`HS256`)
   - 페이로드 클레임:
     ```json
     {
       "sub": "550e8400-e29b-41d4-a716-446655440000",
       "id": "student01",
       "role": "student",
       "role_code": 0,
       "jti": "d3b07384-d113-4c92-a164-9276d4948a3a",
       "purpose": "access",
       "iat": 1773667800,
       "exp": 1773682200
     }
     ```
2. **Refresh Token**:
   - 유효기간: **14일**, Redis 키 `refresh_token:{user_uuid}:{jti}` 관리
   - **RTR (Refresh Token Rotation)**: `/api/v2/auth/refresh` 호출 시 기존 Refresh Token을 즉시 삭제하고, 새로운 Access Token과 새로운 Refresh Token 세트를 원자적으로 재발급합니다. 동일한 Refresh Token으로 재요청 발생 시 토큰 탈취로 간주하고 해당 사용자의 모든 세션을 전면 무효화합니다.

### 2.2 로그아웃 및 JTI Fail-Closed 블랙리스트, 전역 토큰 폐기 흐름
1. **단일 로그아웃 (`POST /api/v2/auth/logout`)**:
   - 클라이언트의 Access Token 남은 유효 시간(`exp - now`) 동안 Redis `blacklist:{jti} = "1"`을 등록합니다.
   - 해당 사용자의 세션 Refresh Token을 Redis에서 삭제합니다.
2. **전역 세션 무효화 (비밀번호 변경/관리자 초기화)**:
   - Redis에 `user_token_revoked_at:{user_uuid} = <현재 타임스탬프>`를 저장합니다.
   - 모든 인가 가드는 JWT `iat`가 `user_token_revoked_at`보다 이전인 경우 즉시 **HTTP 401 `TOKEN_REVOKED`** 를 반환합니다.
   - Redis 연결 장애 시 Fail-Closed 정책에 따라 **HTTP 503 `SERVICE_UNAVAILABLE`** 로 요청을 차단합니다.

### 2.3 이메일 OTP 발송/검증 규격
1. **발송 쿨다운**: 이메일 주소당 60초 쿨다운 적용 (Redis 키 `otp_cooldown:{email}`). 60초 내 재발송 시 **HTTP 400 `EMAIL_COOLDOWN_ACTIVE`**.
2. **인증번호 생성**: 6자리 난수(`^[0-9]{6}$`), 유효시간 5분 (300초).
3. **시도 횟수 제한**: 최대 5회 실패 시 해당 OTP 레코드를 즉시 삭제하고 **HTTP 400 `OTP_MAX_ATTEMPTS_EXCEEDED`** 반환.
4. **검증 완료 토큰**: 검증 성공 시 10분 유효기간의 1회성 `reset_token` 발급.

### 2.4 단일 DB 트랜잭션 회원가입 (`users` + `students`/`teachers` + `academic_records`)
Bug 9(초대 가입 시 학적 생성 누락으로 인한 404 결함)을 원천 해소하기 위해, `POST /api/v2/auth/register`는 반드시 단일 데이터베이스 트랜잭션(`autocommit=False`) 내에서 다음 3단계를 수행합니다:
1. `invitations` 유효성 검증 및 사용 처리 (`is_used = TRUE`)
2. `users` 레코드 INSERT (`password_hash`, `must_change_password = FALSE`)
3. 역할에 따라 `students` 및 당해 연도 `student_academic_records` 동시 생성 (교사인 경우 `teachers` 레코드 생성)
- 어느 하나라도 실패할 경우 전체 롤백되어 고아 계정이 발생하지 않습니다.

### 2.5 `must_change_password` 강제 변경 가드
1. **발동 조건**:
   - 최초 초대 가입 후 기본 비밀번호 상태인 경우
   - 관리자가 임시 비밀번호로 초기화한 경우 (`users.must_change_password = TRUE`)
2. **인가 차단 메커니즘**:
   - `must_change_password == TRUE`인 계정이 다음 3개 허용 엔드포인트를 제외한 다른 모든 API 호출 시, 미들웨어에서 가로채 **HTTP 403 `MUST_CHANGE_PASSWORD`** 에러를 즉시 반환합니다.
   - **허용 화이트리스트**:
     - `PATCH /api/v2/auth/force-change-password`
     - `GET /api/v2/auth/me`
     - `POST /api/v2/auth/logout`
3. **해제**:
   - `force-change-password` 완료 시 플래그가 `FALSE`로 변경되고 새 세션 토큰 세트가 발급됩니다.

---

## 3. 공통 RBAC 인가 가드 및 권한 통제 모델

### 3.1 3계층 역할 체계
- `student` (코드 `0`): 본인의 증빙/성적/봉사/상벌점 데이터만 조회/수정 가능 (타인 ID 요청 시 IDOR 차단 `403 FORBIDDEN`).
- `teacher` (코드 `1`): 담당 학급(정담임/부담임) 및 교사 공통 임의 부여/상벌점 권한, `admin` 위임 권한(`teacher_delegated_permissions`) 행사.
- `admin` (코드 `2`): 시스템 전권 (기준 설정, 진급 마법사, 교사 권한 위임, 감사 로그, 통계, GC 등). 단, 상벌점 신규 부여(`PNT-02`)는 교사 전용이며, 상벌점 수정/삭제는 원칙적으로 부여 교사 본인만 가능하고 부여 교사가 `is_deleted = TRUE` 또는 `teachers_id IS NULL`인 경우에만 `admin`으로 권한이 이관됩니다.

### 3.2 교원 직책 매핑 (부서/교과 전면 폐지)
기존의 교원 부서(`department`) 및 담당 교과(`subject`) 체계와 부장·위원·교과전담 직책을 전면 삭제하고, 관련 권한을 교사 전체(`role == "teacher"`) 또는 관리자 위임 권한(`admin` 지정 교사)으로 이관·통합합니다.
- **직책 (`teachers.position`)**:
  - `정담임`: 배정된 학년/반(`grade`, `class`) 학생 조회, 봉사/상벌점 조회, 학생 제출 건 심사·승인·반려 전용 권한.
  - `부담임`: 배정된 학년/반(`grade`, `class`) 학생 조회, 봉사/상벌점 조회, 학생 제출 건 심사·승인·반려 전용 권한.
  - `일반교사`: 비담임 교사. 학생 제출 건 승인·반려는 불가하나, 전교생 대상 평가 항목 임의 직접 부여(`SUB-11`, `SUB-12`), 일회용 임시 항목 제작(`YRC-07-A`), 상벌점 부여(`PNT-02`) 및 본인 부여분 수정·삭제 가능.

### 3.3 정담임/부담임 학급 격리 가드 (Class Scope Isolation, Bug 8 해결)
담임 교사가 쿼리 파라미터(`?grade=2&class_no=2` 또는 `?all=true`)를 조작하여 타 학급 학생의 데이터에 접근하거나 타 학급 학생의 제출물을 승인하는 보안 결함을 완벽히 차단합니다:
- 교사의 직책이 `정담임` 또는 `부담임`인 경우, 학급 학생 조회·상세 조회·상벌점 목록·학생 제출 건 승인 시 **토큰에 바인딩된 교사의 담당 학년/반(`grade`, `class`)으로 강제 바인딩**합니다.
- 만약 클라이언트가 명시적으로 타 학급의 학생 ID 또는 학급 번호를 파라미터로 요청하거나 타 학급 제출 건을 승인 시도한 경우, 서버는 이를 무시하지 않고 즉시 **HTTP 403 `FORBIDDEN_CLASS_ACCESS`** 로 응답하여 권한 침해 시도를 차단하고 보안 감사 로그를 기록합니다.

### 3.4 학생 제출 건 심사 및 교사 임의 부여 권한 분리 규칙
학생이 직접 제출한 증빙물 심사와 교사가 능동적으로 부여하는 실적 등록 권한을 명확히 분리합니다:
1. **학생 제출 건 심사 (`approve`, `reject`)**: 해당 학생이 소속된 학급의 **`정담임` / `부담임` 전용**입니다. 타 학급 담임·비담임(`일반교사`)·`admin`은 학생 제출 건을 승인/반려할 수 없으며 시도 시 **`403 FORBIDDEN_CLASS_ACCESS`** 또는 **`403 FORBIDDEN_EVALUATOR`** 로 차단됩니다.
2. **점수 수정 (`SUB-08`) 및 삭제 (`SUB-05`) 본인 권한**:
   - **승인·부여 건 점수 수정 (`SUB-08`)**: 부여 교사 본인(`registered_by_uuid` 또는 승인한 `reviewer_id`), 해당 학생의 `정담임`/`부담임`, 관리자(`admin`)가 수행할 수 있습니다 (이의신청 심사 `appeal/review`는 해당 정담임/부담임 및 `admin` 허용).
   - **삭제 (`SUB-05`)**: 학생 제출 미승인 건(`1, 4, 5`)은 학생 본인/`admin`, 교사 직접 부여 건(`data_source = 'TEACHER_DIRECT'`, `status_code = 3`)은 **부여 교사 본인** 및 관리자(`admin`, 부여 교사 `is_deleted = TRUE` 또는 `registered_by_uuid IS NULL` 시 이관)가 삭제할 수 있습니다. 단, 인증위 심의 완료(`7`)·수여 완료(`8`) 건은 삭제 불가합니다.
3. **교사 임의 직접 부여 (`SUB-11`, `SUB-12`)**: **모든 교사(`role == "teacher"`)** 가 학급·부서·교과 제한 없이 전체 평가 항목 또는 교사가 직접 제작한 일회용 임시 항목(`YRC-07-A`)을 대상으로 학생에게 점수를 임의 부여할 수 있으며, **부여 즉시 인정 완료(`status_code = 3`, `TEACHER_CONFIRMED`)** 처리됩니다.
4. **일괄 Excel 업로드 · 2단계 일괄 확정 · 인증위 심의 (`SUB-13`, `SUB-14`, `SUB-15`)**: **`admin` 및 `admin`이 지정한 교사(`teacher_delegated_permissions`)** 만 수행할 수 있습니다.

---

## 4. 파일 스토리지 및 60초 일회용 다운로드 티켓 프로토콜

### 4.1 50MB 용량 제한, 19종 확장자 및 매직바이트 검증
- **최대 파일 크기**: **50MB** (52,428,800 Bytes).
- **청크 스트리밍 버퍼**: 64KB 단위로 스트리밍 검증하며 50MB 초과 즉시 연결 중단 및 임시 파일 삭제.
- **19종 허용 확장자 화이트리스트**:
  - 이미지: `.jpg`, `.jpeg`, `.png`, `.gif`, `.webp`, `.heic`, `.heif`
  - 영상: `.mp4`, `.mov`, `.avi`, `.webm`
  - 문서/압축: `.pdf`, `.zip`, `.hwp`, `.hwpx`, `.docx`, `.xlsx`, `.pptx`, `.txt`
- **첫 32바이트 바이너리 매직바이트 검증**:
  - PDF: `%PDF-` (`0x25 0x50 0x44 0x46 0x2D`)
  - ZIP / HWPX / Office: `PK\x03\x04` (`0x50 0x4B 0x03 0x04`)
  - HWP (한글 표준): `\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1` (OLE2 서명)
  - PNG: `\x89PNG\r\n\x1a\n`
  - JPEG: `\xFF\xD8\xFF`
  - 확장자와 첫 32바이트 시그니처가 불일치할 경우 즉시 디스크에서 삭제하고 **HTTP 400 `INVALID_FILE_TYPE`** 반환.

### 4.2 디렉터리 트래버설 방어 및 저장 구조
- 저장 경로: `/uploads/{subfolder}/{YYYY}/{MM}/{uuid4}.{ext}`
- 원본 파일명 특수문자 정제(`secure_filename`) 및 경로 조작 문자(`../`, `..\`) 완전 차단.

### 4.3 Redis Lua 원자적 1회 소비 60초 일회용 다운로드 티켓
민감한 학생 개인정보 및 증빙 파일의 URL 무단 공유를 방어하기 위해 60초 1회성 서명 티켓 방식을 강제합니다.
1. **티켓 발급 (`POST /api/v2/uploads/ticket` 또는 `/submissions/{id}/download-ticket`)**:
   - 권한 확인 후 Redis에 키 `download_ticket:{ticket_id}`를 생성하고 TTL 60초 설정.
   - 페이로드: `{ "user_uuid": "...", "file_path": "...", "created_at": ... }`
2. **티켓 소비 (`GET /uploads/{file_path}?ticket={ticket_id}`)**:
   - 다음 Redis Lua 스크립트를 통해 파일 경로 일치를 검증하고 즉시 원자적 삭제(`DEL`) 수행:
     ```lua
     local val = redis.call('GET', KEYS[1])
     if not val then return nil end
     redis.call('DEL', KEYS[1])
     return val
     ```
   - 단 1회 다운로드 성공 후 동일 티켓 재요청 또는 만료 시 즉시 **HTTP 401 `INVALID_DOWNLOAD_TICKET`** 거부 (Race Condition 완벽 방어).

### 4.4 스토리지 고아 파일 가비지 컬렉션 (GC)
- 업로드 완료 후 1시간 이상 경과하였으나 `submissions`, `volunteer_plans`, `volunteer_records` DB 테이블 어디에도 바인딩되지 않은 임시 파일은 백그라운드 스케줄러(`admin/storage/gc`)를 통해 자동 영구 삭제.

---

## 5. 통합 시스템 감사 로그 규격
- **대상 테이블**: `system_audit_logs`
- **기록 대상 행위**:
  - 로그인/로그아웃, 비밀번호 강제 변경, 비밀번호 초기화
  - 증빙 심사 승인, 반려, 점수 수정, 이의신청 인용/기각
  - 상벌점 부여, 수정, 삭제 (부여 교사 본인 / 퇴직·삭제 시 관리자 이관)
  - 진급 확정, 학적 변동, 교사 권한 재배정
  - 봉사시간 사전 계획 승인, 확인서 심사, 엑셀 대량 반영
- **저장 필드**: `actor_uuid`, `actor_id`, `actor_name`, `actor_role`, `action_type`, `target_type`, `target_id`, `target_name`, `ip_address`, `details` (JSON diff: 이전 값/이후 값), `created_at`

---

## 6. 파트 A 엔드포인트 상세 명세

### [AUTH-01] 사용자 로그인
- **Method & Path**: `POST /api/v2/auth/login`
- **인가(RBAC)**: Public (IP 기반 Rate Limit: 분당 20회)
- **Request Headers**:
  - `Content-Type: application/json`
- **Request Body JSON Schema**:
  ```json
  {
    "type": "object",
    "properties": {
      "username": { "type": "string", "description": "로그인 계정 ID 또는 이메일" },
      "password": { "type": "string", "description": "비밀번호" }
    },
    "required": ["username", "password"]
  }
  ```
- **Request Body Example**:
  ```json
  {
    "username": "student01@bssm.hs.kr",
    "password": "Password123!"
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "로그인되었습니다.",
    "data": {
      "access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI1NTBlODQwMC1lMjliLTQxZDQtYTcxNi00NDY2NTU0NDAwMDAiLCJpZCI6InN0dWRlbnQwMSIsInJvbGUiOiJzdHVkZW50Iiwicm9sZV9jb2RlIjowLCJqdGkiOiJkM2IwNzM4NC1kMTEzLTRjOTItYTE2NC05Mjc2ZDQ5NDhhM2EiLCJwdXJwb3NlIjoiYWNjZXNzIiwiaWF0IjoxNzczNjY3ODAwLCJleHAiOjE3NzM2ODIyMDB9.sample_signature",
      "refresh_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.sample_refresh_token",
      "token_type": "Bearer",
      "expires_in": 14400,
      "user": {
        "uuid": "550e8400-e29b-41d4-a716-446655440000",
        "id": "student01",
        "name": "홍길동",
        "email": "student01@bssm.hs.kr",
        "role": "student",
        "role_code": 0,
        "must_change_password": false,
        "grade": 2,
        "class_no": 1,
        "number": 5
      }
    },
    "metadata": {
      "server_time": "2026-11-16T13:30:00+09:00"
    },
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 아이디 또는 비밀번호 불일치 (DUMMY_HASH 타이밍 공격 방어)
  - `429 RATE_LIMIT_EXCEEDED`: 분당 로그인 20회 초과
  - `503 SERVICE_UNAVAILABLE`: Redis 장애 시 Fail-Closed 차단

---

### [AUTH-02] 세션 토큰 갱신 (RTR)
- **Method & Path**: `POST /api/v2/auth/refresh`
- **인가(RBAC)**: Public (유효한 Refresh Token 보유자)
- **Request Body JSON Schema & Example**:
  ```json
  {
    "refresh_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.sample_refresh_token"
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "토큰이 갱신되었습니다.",
    "data": {
      "access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.new_access_token",
      "refresh_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.new_refresh_token",
      "token_type": "Bearer",
      "expires_in": 14400
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 유효하지 않거나 이미 소비된 Refresh Token
  - `401 TOKEN_REVOKED`: 전역 토큰 폐기 이력 감지

---

### [AUTH-03] 로그아웃
- **Method & Path**: `POST /api/v2/auth/logout`
- **인가(RBAC)**: Bearer JWT 필수 (로그인 사용자 전원)
- **Request Headers**:
  - `Authorization: Bearer <access_token>`
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "성공적으로 로그아웃되었습니다.",
    "data": null,
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 요청 파라미터 유효성 검증 실패 또는 필수 값 누락
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 리소스 접근 권한 부족 또는 타인 리소스 IDOR 차단
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [AUTH-04] 내 정보 조회
- **Method & Path**: `GET /api/v2/auth/me`
- **인가(RBAC)**: Bearer JWT 필수 (`must_change_password=TRUE` 상태에서도 접근 허용)
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "사용자 프로필을 조회했습니다.",
    "data": {
      "uuid": "550e8400-e29b-41d4-a716-446655440001",
      "id": "teacher01",
      "name": "김교사",
      "email": "teacher01@bssm.hs.kr",
      "role": "teacher",
      "role_code": 1,
      "must_change_password": false,
      "teacher_id": 11,
      "position": "정담임",
      "delegated_permissions": ["BATCH_CONFIRM"],
      "grade": 2,
      "class_no": 1
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 리소스 접근 권한 부족 또는 타인 리소스 IDOR 차단
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [AUTH-05] 이메일 OTP 발송
- **Method & Path**: `POST /api/v2/auth/send-otp`
- **인가(RBAC)**: Public (`purpose == "email_change"`인 경우만 Bearer JWT 필수)
- **`purpose == "register"` 분기 규칙 (A안 확장)**:
  1. `invitation_code` 포함: 기존 V2 초대 코드 검증 로직 유지.
  2. `admin_registration_code` 단독 포함: `ADMIN_ALLOWED_IPS` 및 상수시간 비교 검증(`403` + 감사로그), 활성 중복 이메일 거부(`409`).
  3. 학생 명단 필드(`student_number` 4자리 `GCCN` 또는 `grade`+`class_no`+`number`): 활성 학년도 `students JOIN student_academic_records LEFT JOIN users` 대조(`LOWER(email)`, 학년/반/번호, 선택 `name`). `uuid IS NULL` 또는 `!is_deleted && password == '!UNSET_INVITE_ONLY!'`만 허용(`404` 미일치 / `409` 기가입).
  4. 교원 명단 필드(`roster_role: "teacher"` 또는 학생 필드 없는 `name`): `teachers LEFT JOIN users` 대조(`LOWER(email)`, 선택 `name`). 동일 `uuid IS NULL` / `'!UNSET_INVITE_ONLY!'` 규칙 적용.
  5. 코드/명단 필드 모두 미포함: 기존 하위호환 동작 유지.
- **Request Body Optional Fields (A안)**: `invitation_code`, `admin_registration_code`, `name`, `student_number` (`^[1-3][0-9]{3}$`), `grade` (`1..3`), `class_no` (`1..99`), `number` (`1..99`), `roster_role` (`"student" | "teacher"`).
- **Request Body JSON Schema & Example**:
  ```json
  {
    "email": "student01@bssm.hs.kr",
    "purpose": "forgot_password"
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "인증번호가 이메일로 발송되었습니다. (유효시간: 5분)",
    "data": {
      "cooldown_seconds": 60,
      "expires_in": 300
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 EMAIL_COOLDOWN_ACTIVE`: 60초 대기시간 미경과
  - `404 USER_NOT_FOUND`: 등록되지 않은 이메일

---

### [AUTH-06] 이메일 OTP 인증번호 검증
- **Method & Path**: `POST /api/v2/auth/verify-otp`
- **인가(RBAC)**: Public
- **Request Body Example**:
  ```json
  {
    "email": "student01@bssm.hs.kr",
    "code": "582914",
    "purpose": "forgot_password"
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "인증번호가 확인되었습니다.",
    "data": {
      "verified": true,
      "reset_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.reset_token_sample",
      "expires_in": 600
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 INVALID_OTP_CODE`: 6자리 불일치
  - `400 OTP_MAX_ATTEMPTS_EXCEEDED`: 5회 초과 시 번호 자동 삭제

---

### [AUTH-07] 비밀번호 찾기 재설정
- **Method & Path**: `POST /api/v2/auth/forgot-password`
- **인가(RBAC)**: Public (`reset_token` 검증)
- **Request Body Example**:
  ```json
  {
    "email": "student01@bssm.hs.kr",
    "reset_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.reset_token_sample",
    "new_password": "NewSecurePassword123!"
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "비밀번호가 재설정되었습니다. 새 비밀번호로 로그인해주세요.",
    "data": null,
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 INVALID_PASSWORD_FORMAT`: 비밀번호 복잡도 미충족
  - `401 UNAUTHORIZED`: `reset_token` 위조 또는 만료

---

### [AUTH-08] 회원가입 (초대 코드 / DB 명단 매칭 / 단독 관리자 코드, 단일 트랜잭션)
- **Method & Path**: `POST /api/v2/auth/register`
- **인가(RBAC)**: Public
- **가입 분기 규칙 (A안 확장, `invitation_code`는 선택 필드)**:
  1. **초대 코드 모드 (`invitation_code` 포함)**: 기존 V2 로직 100% 유지 (`admin` 역할 초대 시 `admin_registration_code` 2차 검증 포함).
  2. **단독 관리자 코드 모드 (`admin_registration_code`만 포함)**: `ADMIN_ALLOWED_IPS` 및 상수시간 비교 검증(`403` + 감사로그), 중복 `id`/`email` 거부(`409`), 일회용 `register_token` 소비 후 `users (role=2, must_change_password=FALSE)` + `user_policy_consents` + 감사로그 생성.
  3. **DB 명단 매칭 모드 (코드 없음)**:
     - 학생(`student_number` 4자리 `GCCN` 또는 `grade`+`class_no`+`number` 또는 `roster_role="student"`): 활성 학년도 `students JOIN student_academic_records` 행을 `FOR UPDATE` 잠금하여 `email`(또는 `@pending.local` 플레이스홀더 이메일), `name`(끝 동명이인 접미사 `(1)` 정규화 제거), 학년/반/번호 대조.
     - 교원(`roster_role="teacher"` 또는 학생 필드 없음): `teachers` 행을 `FOR UPDATE` 잠금하여 `email`, `name` 대조.
     - `uuid IS NULL`: 중복 `id`/`email` 검증 후 `users (role=0|1, must_change_password=FALSE)` 생성 및 `students`/`teachers.uuid` 원자적 갱신(`rowcount == 1`).
     - `uuid IS NOT NULL` && `password == '!UNSET_INVITE_ONLY!'` (`INVITE_ONLY_MARKER`): `id`(미입력 시 기존 non-placeholder 유지 또는 이메일 기반 자동 생성) 중복 검증 후 `users`의 `id`, `email`(플레이스홀더인 경우), `password`, `must_change_password=FALSE`, `password_changed_at=NOW()`를 원자적으로 활성화(`rowcount == 1`, `students.email` 동기화, `user_policy_consents` `ON DUPLICATE KEY UPDATE`).
     - 미일치 시 `404 NOT_FOUND`, 기가입/비활성 계정은 `409 CONFLICT`.
- **Request Body Optional Fields (A안 · 이메일 우선 가입)**: `id`(선택 · 미입력 시 이메일 로컬파트 기반 자동 생성), `invitation_code`, `admin_registration_code`, `student_number` (`^[1-3][0-9]{3}$`), `grade` (`1..3`), `class_no` (`1..99`), `number` (`1..99`), `roster_role` (`"student" | "teacher"`).
- **Request Body Example (초대 코드 모드)**:
  ```json
  {
    "invitation_code": "INV-2026-BSSM-STUDENT-A1B2",
    "id": "newstudent01",
    "password": "Password123!",
    "name": "이학생",
    "email": "newstudent01@bssm.hs.kr",
    "register_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.register_token_sample",
    "terms_agreed": true,
    "terms_version": "2026-12-21",
    "privacy_agreed": true,
    "privacy_version": "2026-12-21"
  }
  ```
- **Request Body Example (DB 학생 명단 매칭 모드)**:
  ```json
  {
    "roster_role": "student",
    "student_number": "2107",
    "id": "student2107",
    "password": "Password123!",
    "name": "김민준",
    "email": "student2107@bssm.hs.kr",
    "register_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.register_token_sample",
    "terms_agreed": true,
    "terms_version": "2026-12-21",
    "privacy_agreed": true,
    "privacy_version": "2026-12-21"
  }
  ```
- **동의 이력 저장**: 단일 트랜잭션 내에서 `user_policy_consents` 테이블에 `TERMS`, `PRIVACY` 각 1건씩 기록 (`terms_agreed` / `privacy_agreed`는 `true` 필수)
- **Response Body (`201 Created`)**:
  ```json
  {
    "status": 201,
    "code": "SUCCESS",
    "message": "회원가입이 완료되었습니다. 로그인해주세요.",
    "data": {
      "uuid": "550e8400-e29b-41d4-a716-446655440099",
      "id": "newstudent01",
      "email": "newstudent01@bssm.hs.kr"
    },
    "metadata": null,
    "status_code": 201,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `404 NOT_FOUND`: 유효하지 않거나 만료된 초대 코드
  - `409 DUPLICATE_LOGIN_ID`: 이미 존재하는 ID 또는 이메일

---

### [AUTH-09] 강제 비밀번호 변경 (`must_change_password`)
- **Method & Path**: `PATCH /api/v2/auth/force-change-password`
- **인가(RBAC)**: Bearer JWT 필수 (`must_change_password=TRUE` 상태 전용)
- **Request Body Example**:
  ```json
  {
    "current_password": "InitialTempPassword123!",
    "new_password": "MyNewPassword2026!"
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "비밀번호가 안전하게 변경되었습니다. 정상 서비스를 이용하실 수 있습니다.",
    "data": {
      "access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.new_clean_token",
      "refresh_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.new_clean_refresh",
      "must_change_password": false
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 요청 파라미터 유효성 검증 실패 또는 필수 값 누락
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 리소스 접근 권한 부족 또는 타인 리소스 IDOR 차단
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [AUTH-10] 이메일 주소 변경
- **Method & Path**: `PATCH /api/v2/auth/email`
- **인가(RBAC)**: Bearer JWT 필수 (로그인 사용자 전원)
- **Request Body Example**:
  ```json
  {
    "new_email": "updated@bssm.hs.kr",
    "password": "CurrentPassword123!",
    "email_change_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.email_token"
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "이메일이 변경되었습니다. 모든 기기에서 로그아웃되었으니 다시 로그인해주세요.",
    "data": null,
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 요청 파라미터 유효성 검증 실패 또는 필수 값 누락
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 리소스 접근 권한 부족 또는 타인 리소스 IDOR 차단
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [AUTH-11] 마이페이지 일반 비밀번호 변경
- **Method & Path**: `PATCH /api/v2/auth/password`
- **인가(RBAC)**: Bearer JWT 필수
- **Request Body Example**:
  ```json
  {
    "current_password": "OldPassword123!",
    "new_password": "NewSecretPassword123!"
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "비밀번호가 변경되었습니다. 모든 기기에서 세션이 무효화되었습니다.",
    "data": null,
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 요청 파라미터 유효성 검증 실패 또는 필수 값 누락
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 리소스 접근 권한 부족 또는 타인 리소스 IDOR 차단
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [AUTH-12] 관리자 비밀번호 강제 초기화
- **Method & Path**: `POST /api/v2/admin/users/{user_uuid}/reset-password`
- **인가(RBAC)**: 관리자 전용 (`role == "admin"`)
- **Path Parameters**:
  - `user_uuid` (string, UUID4): 초기화 대상 사용자 식별자
- **Request Body Example (선택)**:
  ```json
  {
    "notify_email": true
  }
  ```
  - `notify_email` (boolean, 선택, 기본 `true`): 대상 사용자 이메일이 유효할 때 임시 비밀번호 안내 메일 발송 여부 (발송 실패 시에도 비밀번호 초기화·토큰 폐기는 유지되며 `email_notified: false` 반환)
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "비밀번호가 성공적으로 초기화되었습니다.",
    "data": {
      "user_uuid": "550e8400-e29b-41d4-a716-446655440000",
      "login_id": "student01",
      "temp_password": "Tmp_8f3A!9k2",
      "must_change_password": true,
      "email_notified": true
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 요청 파라미터 유효성 검증 실패 또는 필수 값 누락
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 관리자 전용 권한 필요
  - `404 NOT_FOUND`: 요청한 대상 리소스가 존재하지 않음
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [STOR-01] 증빙 파일 업로드
- **Method & Path**: `POST /api/v2/uploads`
- **인가(RBAC)**: Bearer JWT 필수 (로그인 사용자 전원)
- **Request Headers**:
  - `Content-Type: multipart/form-data`
- **Form Parameters**:
  - `file`: binary (최대 50MB, 19종 허용 확장자, 매직바이트 검증)
  - `category`: string (`"submissions"` | `"volunteer_plans"` | `"volunteer_records"`)
- **Response Body (`201 Created`)**:
  ```json
  {
    "status": 201,
    "code": "SUCCESS",
    "message": "파일이 성공적으로 업로드되었습니다.",
    "data": {
      "file_path": "submissions/2026/04/b18c6420-f5a6-4b2a-8c81-81d3bf5408a2.pdf",
      "original_filename": "정보처리기능사_합격확인서.pdf",
      "file_size": 2048576,
      "content_type": "application/pdf"
    },
    "metadata": null,
    "status_code": 201,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 INVALID_FILE_TYPE`: 19종 확장자 외 파일 또는 매직바이트 불일치
  - `400 FILE_TOO_LARGE`: 50MB 용량 초과

---

### [STOR-02] 60초 일회용 다운로드 티켓 발급
- **Method & Path**: `POST /api/v2/uploads/ticket`
- **인가(RBAC)**: Bearer JWT 필수 (해당 파일 소유자, 담당 교사, 관리자)
- **Request Body Example**:
  ```json
  {
    "file_path": "submissions/2026/04/b18c6420-f5a6-4b2a-8c81-81d3bf5408a2.pdf"
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "다운로드 티켓이 발급되었습니다. (유효시간: 60초, 1회용)",
    "data": {
      "ticket": "9f8a3c2e1b4d5e6f7a8b9c0d1e2f3a4b",
      "download_url": "/uploads/submissions/2026/04/b18c6420-f5a6-4b2a-8c81-81d3bf5408a2.pdf?ticket=9f8a3c2e1b4d5e6f7a8b9c0d1e2f3a4b",
      "expires_in": 60
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 요청 파라미터 유효성 검증 실패 또는 필수 값 누락
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 관리자 전용 권한 필요
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [STOR-03] 티켓 기반 파일 스트리밍 서빙
- **Method & Path**: `GET /api/v2/uploads/{file_path}`
- **인가(RBAC)**: Public (`ticket` 쿼리 파라미터 검증 및 Redis 1회성 소비)
- **Path Parameters**:
  - `file_path`: string (스토리지 상대 파일 경로, 예: `submissions/2026/03/cert_101.pdf`)
- **Query Parameters**:
  - `ticket`: string (32자리 60초 일회용 다운로드 티켓)
- **Response Body (`200 OK`)**: 파일 바이너리 스트림 (Content-Type: `application/pdf`, `image/png`, `image/jpeg` 등)
- **Error Responses**:
  - `400 VALIDATION_ERROR`: `ticket` 파라미터 누락 또는 형식 오류
  - `401 INVALID_DOWNLOAD_TICKET`: 티켓 만료(60초 경과), 이미 소비됨, 또는 경로 불일치
  - `404 NOT_FOUND`: 스토리지에 실제 파일이 존재하지 않음
  - `503 SERVICE_UNAVAILABLE`: Redis 장애로 인한 티켓 검증 불가 Fail-Closed 차단

### [AUDIT-01] 통합 감사 로그 목록 조회
- **Method & Path**: `GET /api/v2/admin/audit-logs`
- **인가(RBAC)**: 관리자 전용 (`role == "admin"`)
- **Query Parameters**:
  - `action_type`: string (선택, e.g. `"SUBMISSION_APPROVE"`, `"MERIT_GRANT"`, `"PASSWORD_RESET"`)
  - `actor_role`: string (선택, `"student"` | `"teacher"` | `"admin"`)
  - `keyword`: string (선택, 행위자 이름/ID 검색)
  - `start_date`: string (YYYY-MM-DD)
  - `end_date`: string (YYYY-MM-DD)
  - `page`: int (기본 1), `size`: int (기본 20)
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "감사 로그를 조회했습니다.",
    "data": [
      {
        "log_id": 1042,
        "actor_uuid": "550e8400-e29b-41d4-a716-446655440001",
        "actor_id": "teacher01",
        "actor_name": "김교사",
        "actor_role": "teacher",
        "action_type": "SUBMISSION_APPROVE",
        "target_type": "submissions",
        "target_id": "205",
        "target_name": "정보처리기능사 취득",
        "ip_address": "10.0.1.45",
        "details": {
          "old_status": "SUBMITTED",
          "new_status": "TEACHER_CONFIRMED",
          "granted_score": 50.0
        },
        "created_at": "2026-11-16T13:28:10+09:00"
      }
    ],
    "metadata": {
      "page": 1,
      "size": 20,
      "total_elements": 1,
      "total_pages": 1,
      "has_next": false,
      "has_prev": false,
      "server_time": "2026-11-16T13:30:00+09:00"
    },
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 관리자 전용 권한 필요
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


## 7. 파트 A 해야 할 일 목록 (TODO / 구현 체크리스트)

- [ ] **A-1. 공통 코어 응답 래퍼 (`SrFormat`) 구현**:
  - [ ] `SrFormat` Pydantic v2 제네릭 모델 정의 (`status`, `code`, `message`, `data`, `metadata` 표준 필드 및 하위 호환 필드 `status_code`, `success`, `error` 동시 직렬화 지원)
  - [ ] 전역 예외 핸들러(`GlobalExceptionHandler`) 등록: 24종 표준 에러 코드 매핑 및 유효성 검사 에러(`RequestValidationError`) 정밀 포맷팅
- [ ] **A-2. Redis Fail-Closed 서킷 브레이커 복원 (Bug 3, Bug 4 해결)**:
  - [ ] `SafeRedisWrapper`의 에러 은폐(`return None`) 제거 및 예외 전파 구조 개편
  - [ ] 인증 미들웨어 및 권한 검사 의존성에서 Redis 오류 시 명시적으로 `503 SERVICE_UNAVAILABLE`을 반환하는 Fail-Closed 방어 로직 적용
- [ ] **A-3. JWT 인증 및 Refresh Token RTR 구현**:
  - [ ] Access Token(240분) 및 Refresh Token(14일) 발급 유틸리티 작성
  - [ ] RTR 회전 로직 구현: 토큰 갱신 시 기존 Refresh Token 즉시 폐기 및 재발급, 재사용 감지 시 전역 무효화
  - [ ] 로그아웃 시 JTI 블랙리스트 등록 및 Redis TTL 관리
  - [ ] 비밀번호 변경/초기화 시 `user_token_revoked_at` 타임스탬프 전역 무효화 가드 구현
- [ ] **A-4. `must_change_password` 전역 인가 가드 구현**:
  - [ ] `users.must_change_password` 플래그 관리
  - [ ] 최초 로그인 또는 관리자 초기화 계정 대상 3개 허용 경로 외 접근 시 `403 MUST_CHANGE_PASSWORD` 차단 의존성 구현
  - [ ] `PATCH /api/v2/auth/force-change-password` 구현 및 세션 갱신 처리
- [ ] **A-5. 회원가입 단일 트랜잭션 보장 (Bug 9 해결)**:
  - [ ] `POST /api/v2/auth/register`에서 `users`, `students`/`teachers`, `student_academic_records` 생성을 단일 DB 트랜잭션으로 묶어 원자성 보장
- [ ] **A-6. 정담임/부담임 학급 격리 가드 구현 (Bug 8 해결)**:
  - [ ] `get_current_teacher_scope` 의존성 개발: 일반 담임의 요청 시 토큰 바인딩 학년/반 강제 적용
  - [ ] 타 학급 쿼리 파라미터 변조 시도 시 `403 FORBIDDEN_CLASS_ACCESS` 에러 반환 및 감사 로그 기록
- [ ] **A-7. 학생 제출 건 담임 전용 심사 및 교사 위임 권한 엔진 구축**:
  - [ ] 학생 제출 건 `approve` / `reject` 시 해당 학생 소속 학급의 `정담임`/`부담임` 여부 검증 (타 학급 및 비담임·admin 차단)
  - [ ] `teacher_delegated_permissions` 기반 관리자 위임 권한 검증 (`EXCEL_UPLOAD`, `BATCH_CONFIRM`, `COMMITTEE_DELIBERATE`)
  - [ ] 권한 불일치 시 `403 FORBIDDEN_CLASS_ACCESS` 또는 `403 FORBIDDEN_EVALUATOR` 차단
- [ ] **A-8. 파일 업로드 50MB / 19종 확장자 / 매직바이트 스트리밍 검증**:
  - [ ] 64KB 단위 버퍼 스트리밍 및 50MB 용량 초과 차단
  - [ ] 첫 32바이트 바이너리 시그니처 화이트리스트 검사 엔진 구현
  - [ ] 디렉터리 트래버설 방지 저장 경로 체계 구축
- [ ] **A-9. Redis 원자적 1회 소비 60초 일회용 다운로드 티켓 엔진**:
  - [ ] 60초 TTL 티켓 발급 API 구현
  - [ ] Redis Lua 스크립트 기반 원자적 검증 및 즉시 삭제(`GETDEL`) 서빙 라우터 구현
- [ ] **A-10. 스토리지 고아 파일 GC 및 통합 감사 로그 연동**:
  - [ ] 1시간 이상 미참조된 고아 파일 백그라운드 청소 스케줄러 구현
  - [ ] `system_audit_logs` 통합 기록 인터셉터 개발


---

# 파트 B — 평가 기준 · 배점 엔진 · 역량 인증/심의 (Certification Core)

## 1. 학년도 관리 & 평가 기준 복제 규격 (Bug 7 해결)

### 1.1 학년도 상태 머신 및 라이프사이클
1. **운영 상태 (`status`)**:
   - `ACTIVE` (운영 중): 당해 학년도로서 증빙 제출, 교사 심사, 봉사시간 등록, 상벌점 부여 가능. 시스템 내 단 1개 학년도만 `ACTIVE` 가능.
   - `GRACE_PERIOD` (유예/마감 준비): 신규 학년도 준비 기간 또는 직전 학년도 이의신청 처리 기간. 제출은 제한되며 심사/조정만 허용.
   - `CLOSED` (마감 완료): 읽기 전용 보관 상태. 어떠한 점수, 제출물, 상벌점 변경도 일체 불가 (`400 INACTIVE_YEAR` 거부).
2. **이전 학년도 기준 복제 (`POST /api/v2/years/{target_year}/copy-from/{source_year}`)**:
   - **Bug 7 완벽 해결**: 기존 백엔드에서 이전 학년도 기준 복제 시 누락되던 폼 기반 JSON 설정(`rule_config`), 학년·영역별 동적 커트라인 급간(`area_grade_thresholds`), 평가항목 메타데이터를 단일 트랜잭션 내에서 누락 없이 일괄 복제합니다 (일회용 임시 항목 `is_temporary = TRUE`는 복제에서 제외).
   - 미정의 logger 호출 및 필드 누락 결함을 완전히 수정하여 복제 안정성을 보장합니다.

---

## 2. 2026학년도 공식 5개 영역 및 배점 비율 (총 900점 만점)

- 빈 2026학년도에 `python -m scripts.seed_criteria_2026`을 실행하면 B 이상 정책과 5영역, 공통 및 학년별 급간이 생성된다. 기존 정책이나 영역은 덮어쓰지 않는다.


부산소프트웨어마이스터고등학교 2026학년도 학교교육계획서에 규정된 공식 5개 평가 영역과 영역별 배점 비율은 다음과 같습니다:

| 영역 번호 | 영역명 (`area_name`) | 배점 비율 | 배점 만점 | 주요 평가 항목 및 증빙 지표 |
| :---: | :--- | :---: | :---: | :--- |
| **1영역** | **직업기초능력** | **10%** | **90점** | 직업기초능력평가 등급, 직무역량평가 |
| **2영역** | **전문기술역량** | **30%** | **270점** | 전공 국가기술자격증(정보처리, 전자 등), 산학협력 프로젝트, 전공 알고리즘 역량, 전공 대회 입상 |
| **3영역** | **인성/직업의식** | **20%** | **180점** | 3년 누적 봉사활동(85시간 필수), 학교생활 성실도, 그린마일리지 상점, 교내외 기본생활예절 |
| **4영역** | **인문학적 소양** | **20%** | **180점** | 인문·예술 독서 기록, 독서마라톤, 인문소양 토론 및 인문 캠프 참여 실적 |
| **5영역** | **외국어 능력** | **20%** | **180점** | 공인어학시험(TOEIC, TEPS, OPIc 등), 교내 영어스피치/어학캠프, 직무 외국어 프레젠테이션 |
| **합계** | **5대 핵심 영역** | **100%** | **900점** | **마이스터 역량인증제 전 영역 통합 사정** |

---

## 3. 동적 등급(S/A/B) 급간 설정 및 폼 기반 `rule_config` (8종 배점 엔진)

### 3.1 학년·영역별 동적 등급 급간 설정
기존 시스템의 `S >= 90%`, `A >= 80%`, `B >= 70%` 고정 하드코딩을 제거하고, `area_grade_thresholds` 테이블을 통해 학년도, 학년(1~3), 영역별로 커트라인 급간을 동적으로 구성합니다.
- 등급 판정:
  - `S등급`: 획득 점수 비율 >= `s_threshold_pct` (기본 90.0%)
  - `A등급`: 획득 점수 비율 >= `a_threshold_pct` (기본 80.0%)
  - `B등급`: 획득 점수 비율 >= `b_threshold_pct` (기본 70.0%)
  - `미달성`: 획득 점수 비율 < `b_threshold_pct`
- **인증 취득 기준**: 당해 학년도 또는 졸업 최종 사정에서 5개 전 영역이 `B등급` 이상이어야 인증(달성)으로 판정되며, 1개 영역이라도 미달성 시 불합격 처리됩니다.

### 3.2 8종 배점 엔진 및 `rule_config` JSON 명세
평가 항목별 배점 산출 알고리즘은 8가지 표준 로직으로 지원됩니다:

1. **`FIXED` (고정 배점)**:
   - 조건 충족 시 고정 점수 부여 (e.g. 자격증 취득 시 30점).
   - Config: `{ "type": "FIXED", "score": 30.0 }`
2. **`TIERED_DECAY` (감쇠 구간 배점)**:
   - 동일 항목 반복 제출 시 회차별 차감 점수 부여 (1회차 100%, 2회차 50%, 3회차 25% 등).
   - Config: `{ "type": "TIERED_DECAY", "rates": [1.0, 0.5, 0.25], "base_score": 20.0 }`
3. **`LOOKUP_TABLE` (등급표 환산 매핑)**:
   - 토익 등 점수 구간별 등급 환산표 적용.
   - Config: `{ "type": "LOOKUP_TABLE", "table": [{ "min": 800, "score": 100 }, { "min": 700, "score": 80 }] }`
4. **`HOURLY_ACCUMULATED` (시간 비례 누적)**:
   - 시간당 점수 산출 (e.g. 봉사 1시간당 2점, 최대 한도 적용).
   - Config: `{ "type": "HOURLY_ACCUMULATED", "unit_score": 2.0, "max_score": 50.0 }`
5. **`COUNT_BASED` (단순 횟수 누적)**:
   - 1회당 N점 누적 (e.g. 독서 1권당 5점).
   - Config: `{ "type": "COUNT_BASED", "unit_score": 5.0, "max_score": 50.0 }`
6. **`WEIGHTED_SUM` (가중 합산)**:
   - 복합 항목 가중치 반영.
   - Config: `{ "type": "WEIGHTED_SUM", "weights": { "exam": 0.4, "practice": 0.6 } }`
7. **`PERCENTILE_RANK` (백분위 상대평가)**:
   - 학년 내 백분위에 따른 점수 매핑.
   - Config: `{ "type": "PERCENTILE_RANK", "cutoffs": [0.1, 0.3, 0.6] }`
8. **`MANUAL_RUBRIC` (교사 정성 루브릭)**:
   - 교사가 기준표(Rubric)에 따라 정성적으로 점수 직접 결정.
   - Config: `{ "type": "MANUAL_RUBRIC", "rubric": [{ "level": "상", "score": 20 }, { "level": "중", "score": 10 }] }`

---

## 4. 평가 주기 아키텍처: 1·2학년 학기별 / 3학년 1학기 월별 평가 관리

학교교육계획서 제5.3.4조에 따른 학년별 평가 주기 분기 규격:
1. **1·2학년 평가 주기**:
   - 1학기(3월~8월), 2학기(9월~익년 2월)의 **학기별 정기 평가 체계** 운영.
   - 학기말 정기 인증위원회를 통해 학기별 누적 점수 집계 및 등급 산출.
2. **3학년 평가 주기 (취업 일정 대응 월별 마감제)**:
   - 3학년은 조기 취업 및 현장실습 파견 일정으로 인해 **1학기만 평가를 실시**합니다.
   - 1학기 중 **3월, 4월, 5월, 6월, 7월 총 5회차 월별 집중 평가 관리** 라우터를 운영합니다.
   - 매월 말 관리자(`admin`) 및 관리자가 지정한 교사는 월별 차수를 마감(`POST /api/v2/teachers/evaluations/monthly/close`)하여 해당 월의 점수를 동결하고 취업 추천자 사정에 실시간 반영합니다.

---

## 5. 단일 인증 집계 엔진 (`calculator` SSOT)

점수 계산 및 등급 판정 로직의 불일치를 방지하기 위해 `core/calculator.py`를 단일 진실 공급원(SSOT)으로 강제합니다:
- **당해 학년도 집계**:
  - `Total Score = SUM(submissions.granted_score) + SUM(merits.net_points)`
  - 영역별 점수 합산 및 `area_grade_thresholds` 대조 후 영역별 등급(S/A/B/미달성) 판정.
- **3년 누적 및 졸업 최종 사정**:
  - 1학년, 2학년, 3학년 각 연도별 점수 누적 합산.
  - **3년 누적 봉사활동 85시간 충족 여부 (`cumulative_volunteer_hours >= 85.0`) 필수 검증**.
  - **순벌점 기준 검증 (`demerits == 0` 또는 학교 사정 기준 충족 여부) 및 상점으로 벌점 대체 관리** (`PNT-06` 벌점 상쇄 기능 폐지).
  - 5개 전 영역 최종 누적 등급이 모두 B등급 이상일 경우 최종 `졸업 인증 적격(graduation_cert_eligible = TRUE)` 판정.

---

## 6. 동시성 제어 및 낙관적 락 `version` 제어 (`409 OPTIMISTIC_LOCK_CONFLICT`)

증빙 제출물 심사, 보완 재제출, 삭제 간의 Race Condition(Lost Update)을 원천 차단하기 위해 낙관적 락(Optimistic Concurrency Control)을 적용합니다.
- `submissions` 테이블의 `version` 컬럼(INT, DEFAULT 1) 사용.
- 모든 UPDATE 쿼리는 다음과 같이 실행됩니다:
  ```sql
  UPDATE submissions
  SET status_code = %s, granted_score = %s, teacher_comment = %s, version = version + 1, updated_at = NOW()
  WHERE submission_id = %s AND version = %s AND is_deleted = FALSE;
  ```
- `rowcount == 0`인 경우 다른 교사 또는 학생에 의해 데이터가 이미 갱신된 것으로 판정하여 즉시 **HTTP 409 `OPTIMISTIC_LOCK_CONFLICT`** 를 반환합니다. 클라이언트는 최신 제출물 정보를 다시 조회하여 변경 사항을 확인해야 합니다.

---

## 7. 공식 4단계 승인 절차 (Lifecycle Workflow)

```
[1단계: 온라인 입력] ─────▶ [2단계: 확인 평가] ─────▶ [3단계: 인증위원회 심의] ─────▶ [4단계: 학교장 수여]
 학생: DRAFT/SUBMITTED      정담임/부담임 심사         관리자/지정교사 심의      학교장 최종 발급
 교사 임의부여(3 직행)      TEACHER_CONFIRMED         COMMITTEE_APPROVED        AWARDED
                           (반려: REJECTED/RESUB)
```

1. **① 온라인 입력 (Online Input)**:
   - 학생이 시스템에 로그인하여 증빙 파일 및 활동 상세를 제출 (`status_code=1`, `stage='SUBMITTED'`).
   - 또는 모든 교사(`role == "teacher"`)가 평가 항목(일회용 임시 항목 포함)을 대상으로 실적을 임의 부여하여 **즉시 인정 완료(`status_code=3`, `TEACHER_CONFIRMED`)** 로 직행.
2. **② 확인 평가 (Confirmation Evaluation)**:
   - 학생이 제출한 건에 한하여 해당 학생의 **정담임/부담임**이 증빙 및 자격을 검토·심사.
   - 적격 시 `TEACHER_CONFIRMED` (`status_code=3`), 보완 필요 시 `RESUBMISSION_REQUESTED` (`status_code=5`), 부적격 시 `REJECTED` (`status_code=4`).
3. **③ 인증위원회 심의 (Committee Deliberation)**:
   - 학기말/월별 인증위원회에서 관리자(`admin`) 및 관리자가 지정한 교사가 학생별 종합 실적 심의 확정 (`COMMITTEE_APPROVED`, `status_code=7`).
4. **④ 학교장 수여 (School Principal Award)**:
   - 학년말 또는 졸업 사정 완료 후 학교장이 공식 인증서 발급 수여 (`AWARDED`, `status_code=8`).

---

## 8. 교사 역량 실적 임의 직접/다중/Excel 일괄 등록 & 일회용 임시 항목

현장 교사들의 피드백을 반영하여 부서/교과 구분 없이 모든 교사가 학생의 실적을 능동적으로 인정하는 입력 인터페이스를 제공합니다:
1. **교사 임의 직접 단일 등록 (`POST /api/v2/submissions/direct`)**: 모든 교사가 학급 제한 없이 평가 항목(또는 본인이 생성한 일회용 임시 항목)을 선택해 학생 1명의 실적을 직접 입력하며, **부여 즉시 인정 완료(`status_code=3`, `TEACHER_CONFIRMED`)** 처리.
2. **다중 학생 일괄 등록 (`POST /api/v2/submissions/batch`)**: 모든 교사가 다수 학생을 선택하여 동일한 평가 항목과 점수를 일괄 부여하며, **부여 즉시 인정 완료(`status_code=3`)** 처리.
3. **교사 일회용 임시 항목 제작 (`POST /api/v2/criteria/items/temporary`)**: 정규 기준표에 없는 수시/특수 활동에 대해 교사가 임시 평가 항목을 1회성으로 제작한 뒤 직접 부여(`SUB-11`/`SUB-12`) 시 소비(`is_consumed=TRUE`) 처리.
4. **Excel 역량 실적 일괄 업로드 (`POST /api/v2/submissions/excel`)**: `admin` 및 `admin`이 지정한 교사가 학교 양식 엑셀 파일(학번, 성명, 활동일, 점수, 비고)을 업로드하여 수백 명의 실적을 원자적으로 일괄 등록.

---

## 9. 교사 대시보드 및 학급 격리된 학생 목록/상세 조회
- 교사용 대시보드(`/api/v2/teachers/dashboard`)를 통해 미심사 증빙 건수, 이의신청 접수 건수, 봉사 신청 건수, 학급 달성률 지표를 한눈에 파악.
- 정담임/부담임은 본인 담당 학급만 강제 바인딩되어 조회되며, 파라미터 변조 시 `403 FORBIDDEN_CLASS_ACCESS`로 완벽 차단.

---

## 10. 파트 B 엔드포인트 상세 명세

### [YRC-01] 학년도 목록 조회

- 기존 0001 DB는 활성 학년도 중복이 없는지 확인하고 `alembic upgrade head`를 실행한다. 최신 SQL로 신규 설치하면 `alembic stamp 0002_years`를 사용한다. 기존 학년도의 생성 시각은 null이다.
- YRC-03 예시의 PREPARING은 DDL과 OpenAPI에 없다. 준비는 GRACE_PERIOD로 처리한다. 기존 ACTIVE를 먼저 유예 또는 마감한 뒤 새 연도를 활성화한다. CLOSED는 읽기 전용이며 복제 원본으로 사용할 수 있다.

- **Method & Path**: `GET /api/v2/years`
- **인가(RBAC)**: 로그인 사용자 전원
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "학년도 목록을 조회했습니다.",
    "data": [
      {
        "year": 2026,
        "status": "ACTIVE",
        "is_activated": true,
        "created_at": "2026-03-01T00:00:00+09:00"
      },
      {
        "year": 2025,
        "status": "CLOSED",
        "is_activated": false,
        "created_at": "2025-03-01T00:00:00+09:00"
      }
    ],
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 리소스 접근 권한 부족 또는 타인 리소스 IDOR 차단
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [YRC-02] 신규 학년도 생성
- CLOSED 직접 생성은 보관용으로 허용하며 이후 재개방은 지원하지 않는다. 신규 운영 준비는 GRACE_PERIOD를 사용한다.
- **Method & Path**: `POST /api/v2/years`
- **인가(RBAC)**: 관리자 전용 (`role == "admin"`)
- **Request Body Example**:
  ```json
  {
    "year": 2027,
    "status": "GRACE_PERIOD"
  }
  ```
- **Response Body (`201 Created`)**:
  ```json
  {
    "status": 201,
    "code": "SUCCESS",
    "message": "신규 학년도가 생성되었습니다.",
    "data": { "year": 2027, "status": "GRACE_PERIOD" },
    "metadata": null,
    "status_code": 201,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**: `409 CONFLICT` (이미 존재하는 학년도)

---

### [YRC-03] 학년도 운영 상태 변경
- **Method & Path**: `PATCH /api/v2/years/{year}`
- **인가(RBAC)**: 관리자 전용 (`role == "admin"`)
- **Path Parameters**:
  - `year`: int (변경 대상 학년도, 예: 2026)
- **Request Body JSON Schema**:
  ```json
  {
    "type": "object",
    "properties": {
      "status": { "type": "string", "enum": ["ACTIVE", "GRACE_PERIOD", "CLOSED"], "description": "학년도 운영 상태" },
      "is_activated": { "type": "boolean", "description": "당해 활성 연도 여부" }
    },
    "required": ["status"]
  }
  ```
- **Request Body Example**:
  ```json
  {
    "status": "ACTIVE",
    "is_activated": true
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "학년도 운영 상태가 성공적으로 변경되었습니다.",
    "data": {
      "year": 2026,
      "status": "ACTIVE",
      "is_activated": true,
      "updated_at": "2026-11-16T14:00:00+09:00"
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 유효하지 않은 status 값
  - `401 UNAUTHORIZED`: 인증 토큰 누락 또는 만료
  - `403 FORBIDDEN`: 관리자 권한 없음
  - `404 NOT_FOUND`: 대상 학년도 미존재
  - `503 SERVICE_UNAVAILABLE`: 일시적 데이터베이스 연결 오류

### [YRC-03-A] 미사용 학년도 삭제
- **Method & Path**: `DELETE /api/v2/years/{year}`
- **인가(RBAC)**: 관리자 전용 (`role == "admin"`)
- **Path Parameters**:
  - `year` (int, `1000..9998`): 삭제할 학년도
- **삭제 가능/차단 규칙**:
  - 비활성(`status != "ACTIVE"` 및 `is_activated == false`) 복제/초안 학년도만 삭제할 수 있습니다.
  - 다른 학년도의 원본(`source_year_id`)이거나 진급 확정(`status='CONFIRMED'`) 대상인 경우, 또는 운영 데이터(`student_academic_records`, `submissions`, 평가 항목 연동 `submissions`, `submission_import_batches`, `merits`, `volunteer_plans`, `volunteer_records`, `volunteer_import_entries`, `certification_awards`, `student_certification_snapshots`, `student_attendance`)가 1건이라도 존재하면 `409 CONFLICT`로 거부합니다.
  - 미확정 진급 배치(`PREVIEW`/`CANCELLED`)와 복제된 기준(`scoring_rules`, `evaluation_items`, `certification_areas`)은 FK 안전 순서로 함께 삭제되며 `DELETE_YEAR` 감사로그를 기록합니다.
- **Response Body (`200 OK`, `SrFormat[DeletedYear]`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "학년도가 삭제되었습니다.",
    "data": {
      "year": 2027,
      "deleted": true,
      "deleted_at": "2026-12-28T03:12:00+09:00"
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN`: 관리자 권한 없음
  - `404 NOT_FOUND`: 대상 학년도 미존재
  - `409 CONFLICT`: `ACTIVE` 학년도, 진급 확정/원본 참조, 또는 운영 데이터 존재
  - `503 SERVICE_UNAVAILABLE`: 일시적 데이터베이스 오류

### [YRC-04] 이전 학년도 평가 기준 전체 복제 (Bug 7 해결)

- 마감 연도는 복제 원본으로만 사용할 수 있다. 교사 매핑은 폐지되어 복제 건수가 0이다.

- **Method & Path**: `POST /api/v2/years/{target_year}/copy-from/{source_year}`
- **인가(RBAC)**: 관리자 전용
- **Path Parameters**:
  - `target_year` (int): 대상 학년도 (신규 연도, e.g. 2027)
  - `source_year` (int): 기준 원본 학년도 (e.g. 2026)
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "2026학년도 평가 기준이 2027학년도로 완벽히 복제되었습니다.",
    "data": {
      "target_year": 2027,
      "source_year": 2026,
      "copied_areas_count": 5,
      "copied_items_count": 28,
      "copied_teacher_mappings_count": 42,
      "copied_thresholds_count": 15
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `404 NOT_FOUND`: 원본 학년도 미존재
  - `409 CONFLICT`: 대상 학년도에 이미 기준 데이터 존재

---

### [YRC-05] 5대 공식 영역 및 세부 평가 항목 트리 조회
- **Method & Path**: `GET /api/v2/criteria`
- **인가(RBAC)**: 로그인 사용자 전원
- **Query Parameters**:
  - `year`: int (선택, 기본: 현재 활성 연도)
  - `grade`: int (선택, 1~3). 생략 시 공통 영역을 반환하며, 공통 영역이 없으면 학년별 영역을 반환합니다.
- `assigned_teachers`는 이전 응답 형식과의 호환을 위해 빈 배열을 반환합니다.
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "평가 기준 트리를 조회했습니다.",
    "data": [
      {
        "area_id": 1,
        "area_name": "직업기초능력",
        "ratio": 10,
        "max_score": 90.0,
        "items": [
          {
            "item_id": 101,
            "name": "직업기초능력평가 등급 취득",
            "max_score": 50.0,
            "target_grade": 2,
            "scoring_type": 1,
            "requires_evidence": true,
            "rule_config": { "type": "LOOKUP_TABLE" },
            "assigned_teachers": []
          }
        ]
      }
    ],
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 리소스 접근 권한 부족 또는 타인 리소스 IDOR 차단
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [YRC-06] 영역 정보 수정
- 호환 입력: `weight`와 OpenAPI의 `ratio`는 같은 백분율이며 함께 보내면 값이 같아야 합니다. `max_score`도 지원합니다. 공식 5개 영역 구성(`len(areas) == 5`)에서는 비율·만점 합계 100%·900점 불변식을 유지하며, 영역 추가/삭제 중인 초안 학년도(`len(areas) != 5`)에서는 개별 수정을 허용합니다. 설명은 `0005_area_description` 마이그레이션으로 저장하며 기준 복제에도 보존됩니다.

### [YRC-06-A] 평가 영역 생성
- **Method & Path**: `POST /api/v2/years/{year}/criteria/areas`
- **인가(RBAC)**: 관리자 전용 (`role == "admin"`)
- **Path Parameters**: `year` (int, `1000..9998`)
- **Request Body (`AreaCreate`)**: `name` (`1..60`, 필수), `max_score` (`> 0`, `<= 999.99`, 필수), `grade` (`0..3`, 기본 `0`), `weight`/`ratio` (`0..100`, 기본 `0`, 동시 전달 시 일치 필수), `display_order` (`0..99`, 선택), `description` (선택)
- **Response Body (`201 Created`, `SrFormat[AreaUpdateView]`)**
- **Error Responses**: `400 INACTIVE_YEAR` (`CLOSED` 학년도), `409 CONFLICT` (동일 `(year_id, grade, name)` 중복), `403 FORBIDDEN`

### [YRC-06-B] 미사용 평가 영역 삭제
- **Method & Path**: `DELETE /api/v2/criteria/areas/{area_id}`
- **인가(RBAC)**: 관리자 전용 (`role == "admin"`)
- **Path Parameters**: `area_id` (int)
- **삭제 규칙**: `CLOSED` 학년도(`400 INACTIVE_YEAR`), 하위 항목 연동 비삭제 `submissions` 또는 `merits.related_area` 참조(`409 CONFLICT`)가 없으면 `scoring_rules` → `evaluation_items` → `area_grade_thresholds` → `certification_areas` 순으로 원자 삭제하고 `DELETE_CERTIFICATION_AREA` 감사로그를 기록합니다.
- **Response Body (`200 OK`, `SrFormat[AreaDeleteView]`)**: `{ area_id, year, name, deleted: true }`
- **Method & Path**: `PATCH /api/v2/criteria/areas/{area_id}`
- **인가(RBAC)**: 관리자 전용
- **Path Parameters**:
  - `area_id`: int (수정 대상 영역 ID)
- **Request Body JSON Schema**:
  ```json
  {
    "type": "object",
    "properties": {
      "name": { "type": "string", "description": "영역명" },
      "weight": { "type": "number", "description": "반영 비율(%) (합계 100% 필수)" },
      "description": { "type": "string", "description": "영역 설명" }
    }
  }
  ```
- **Request Body Example**:
  ```json
  {
    "name": "전공능력",
    "weight": 30.0,
    "description": "전공 자격증 및 실무 역량 인증 영역 (공식 비율 30%)"
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "인증 영역 정보가 수정되었습니다.",
    "data": {
      "area_id": 2,
      "year": 2026,
      "name": "전공능력",
      "weight": 30.0,
      "display_order": 2,
      "description": "전공 자격증 및 실무 역량 인증 영역 (공식 비율 30%)"
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 5대 영역 반영 비율 합계(10+30+20+20+20=100%) 위반
  - `401 UNAUTHORIZED`: 토큰 누락 또는 만료
  - `403 FORBIDDEN`: 관리자 권한 부재
  - `404 NOT_FOUND`: 존재하지 않는 영역 ID
  - `503 SERVICE_UNAVAILABLE`: 데이터베이스 일시 장애

### [YRC-07] 세부 평가 항목 생성
- **Method & Path**: `POST /api/v2/criteria/areas/{area_id}/items`
- **인가(RBAC)**: 관리자 전용
- **Request Body Example**:
  ```json
  {
    "name": "정보처리기능사 자격증 취득",
    "target_grade": 2,
    "max_score": 50.0,
    "scoring_type": 1,
    "requires_evidence": true,
    "rule_config": { "type": "FIXED", "score": 50.0 },
    "is_active": true
  }
  ```
- **Response Body (`201 Created`)**:
  ```json
  {
    "status": 201,
    "code": "SUCCESS",
    "message": "평가 항목이 생성되었습니다.",
    "data": { "item_id": 105, "name": "정보처리기능사 자격증 취득" },
    "metadata": null,
    "status_code": 201,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 요청 파라미터 유효성 검증 실패 또는 필수 값 누락
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 관리자 전용 권한 필요
  - `404 NOT_FOUND`: 요청한 대상 리소스가 존재하지 않음
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---

### [YRC-07-A] 교사용 일회용 임시 평가 항목 생성
- **Method & Path**: `POST /api/v2/criteria/items/temporary`
- **인가(RBAC)**: 교사 전용 (`role == "teacher"`)
- **설명**: 정규 평가 기준표에 등록되지 않은 일회성 특강, 교내 행사, 프로젝트 실적 등을 임의 부여하기 위해 교사가 직접 제작하는 일회용 임시 항목입니다.
  - 일반 학생 기준표 조회(`GET /api/v2/criteria/areas`, `/api/v2/criteria/items`)에는 노출되지 않으며, 교사의 임의 직접 부여(`SUB-11`) 또는 다중 부여(`SUB-12`) 시 사용 즉시 `is_consumed = TRUE`로 소비되어 재사용할 수 없습니다.
  - 임시 항목을 통한 부여 역시 부여 즉시 인정 완료(`status_code = 3`, `TEACHER_CONFIRMED`) 처리됩니다.
- **Request Body Example**:
  ```json
  {
    "area_id": 2,
    "name": "2026 산학협력 특별 해커톤 멘토링 우수",
    "max_score": 20.0,
    "target_grade": 2
  }
  ```
- **Response Body (`201 Created`)**:
  ```json
  {
    "status": 201,
    "code": "SUCCESS",
    "message": "일회용 임시 평가 항목이 생성되었습니다.",
    "data": {
      "item_id": 901,
      "area_id": 2,
      "name": "2026 산학협력 특별 해커톤 멘토링 우수",
      "max_score": 20.0,
      "is_temporary": true,
      "is_consumed": false,
      "created_by_teacher_id": 11
    },
    "metadata": null,
    "status_code": 201,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 영역 ID 또는 배점 상한 유효성 오류
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN`: 교사 전용 권한 필요 (`student`/`admin` 차단)
  - `404 NOT_FOUND`: 존재하지 않는 영역 ID
  - `503 SERVICE_UNAVAILABLE`: DB 장애

---


### [YRC-08] 세부 평가 항목 수정
- **Method & Path**: `PATCH /api/v2/criteria/items/{item_id}`
- **인가(RBAC)**: 관리자 전용
- **Path Parameters**:
  - `item_id`: int (평가 항목 ID)
- **Request Body JSON Schema**:
  ```json
  {
    "type": "object",
    "properties": {
      "name": { "type": "string", "description": "항목명" },
      "max_score": { "type": "number", "description": "배점 상한" },
      "scoring_type": { "type": "string", "description": "배점 방식 코드" },
      "rule_config": { "type": "object", "description": "동적 배점 규칙 JSON" },
      "is_active": { "type": "boolean", "description": "활성 여부" }
    }
  }
  ```
- **Request Body Example**:
  ```json
  {
    "name": "정보처리기능사 필기/실기",
    "max_score": 50.0,
    "scoring_type": "TIERED_PASS",
    "rule_config": {
      "pass_score": 50.0,
      "required_field": "license_number"
    },
    "is_active": true
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "세부 평가 항목이 성공적으로 수정되었습니다.",
    "data": {
      "item_id": 105,
      "area_id": 2,
      "name": "정보처리기능사 필기/실기",
      "max_score": 50.0,
      "scoring_type": "TIERED_PASS",
      "rule_config": {
        "pass_score": 50.0,
        "required_field": "license_number"
      },
      "is_active": true
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: rule_config JSON 구조 부적합 또는 max_score 음수
  - `401 UNAUTHORIZED`: 인증 실패
  - `403 FORBIDDEN`: 관리자 권한 부재
  - `404 NOT_FOUND`: 평가 항목 미존재
  - `503 SERVICE_UNAVAILABLE`: 서비스 일시 불가

### [YRC-09] 세부 평가 항목 삭제 (Soft-Delete)
- **Method & Path**: `DELETE /api/v2/criteria/items/{item_id}`
- **인가(RBAC)**: 관리자 전용
- **Path Parameters**:
  - `item_id`: int (삭제 대상 항목 ID)
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "평가 항목이 성공적으로 비활성화(소프트 삭제)되었습니다.",
    "data": {
      "item_id": 105,
      "is_deleted": true,
      "deleted_at": "2026-11-16T14:05:00+09:00"
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 CONFLICT`: 이미 학생들이 제출한 이력이 존재하는 항목의 영구 삭제 시도
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN`: 관리자 권한 없음
  - `404 NOT_FOUND`: 항목 ID 미존재
  - `503 SERVICE_UNAVAILABLE`: 서버 내부 DB 장애

### [YRC-10] 학년·영역별 동적 등급(S/A/B) 급간 조회

- YRC-11은 OpenAPI 비율 형식과 아래 등급별 형식을 각각 지원한다. 아래 min_score는 영역 만점 대비 백분율이다. max_score는 겹침 검증에 사용하며 판정은 하한을 높은 순서대로 적용한다. DB에 별도로 설정된 절대점수 조건은 유지한다.
- 관리자 전용 `DELETE /api/v2/criteria/grade-thresholds/{area_id}?year=2026&grade=2`는 해당 급간만 제거한다. 누락 시 services.thresholds.evaluate_grade는 409로 판정을 중지하며 PUT으로 복구할 수 있다.

- **Method & Path**: `GET /api/v2/criteria/grade-thresholds`
- **인가(RBAC)**: 로그인 사용자 전원
- **Query Parameters**: `year` (int), `grade` (int, 1~3)
- **등급 판정 및 3년 누적 집계 규칙 (SSOT `services/calculator.py`)**:
  - **백분율 + 절대점수 AND 규칙**: `s_threshold_pct`/`a_threshold_pct`/`b_threshold_pct`(영역 만점 대비 백분율, 필수)와 선택적 절대점수 하한(`s_min_score`/`a_min_score`/`b_min_score`, NULL이 아닐 때)을 **AND 조건으로 동시 충족**할 때 `S → A → B → 미달성` 순으로 판정합니다.
  - **기본값 호환성 (`strict_thresholds`)**: `calculate_area_grade` 등은 기본값 `strict_thresholds=False`로 기존 파트(Part D 통계·재계산) 호출에 `90/80/70` 폴백을 유지하며, Part B 엄격 판정(`strict_thresholds=True`)에서는 급간 누락 시 `409 CONFLICT`로 fail-closed 합니다. (두 모드 모두 급간 역전 `0 <= b < a < s <= 100` 위반 시 `409 CONFLICT`)
  - **3년 누적 집계 정규화**: `calculate_cumulative_certification`은 기준 학년도 영역(`certification_areas`)과 3년 누적 공통 급간(`area_grade_thresholds.grade = 0`)을 우선 적용하며, 학년도별 상이한 `area_id`/`item_id`/`group_id`는 `area_name`/`canonical_item_key`/`item_name`/`group_name` 기준으로 정규화해 합산합니다.
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "동적 등급 급간 기준을 조회했습니다.",
    "data": [
      {
        "area_id": 1,
        "area_name": "직업기초능력",
        "grade": 2,
        "s_threshold_pct": 90.0,
        "a_threshold_pct": 80.0,
        "b_threshold_pct": 70.0
      },
      {
        "area_id": 2,
        "area_name": "전문기술역량",
        "grade": 2,
        "s_threshold_pct": 90.0,
        "a_threshold_pct": 80.0,
        "b_threshold_pct": 70.0
      }
    ],
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 리소스 접근 권한 부족 또는 타인 리소스 IDOR 차단
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [YRC-11] 학년·영역별 동적 등급 급간 설정/저장
- **Method & Path**: `PUT /api/v2/criteria/grade-thresholds`
- **인가(RBAC)**: 관리자 전용
- **입력 모드 (`mode`, BE-2 확장)**:
  - `PERCENT` (기본값): 각 행에 `s_threshold_pct`, `a_threshold_pct`, `b_threshold_pct` (0~100%) 지정. 저장 시 `s_min_score`, `a_min_score`, `b_min_score`는 `NULL`로 초기화됩니다.
  - `RAW_SCORE`: 각 행에 `s_min_score`, `a_min_score`, `b_min_score` (0~9999.99, 소수 2자리) 지정. 상위 `mode` 생략 시 모든 행이 `*_min_score`만 포함하면 `RAW_SCORE`로 추론됩니다.
    - 대상 영역의 `max_score > 0`, `s_min_score <= max_score`, `S > A > B` 엄격 내림차순을 검증하며, `*_threshold_pct = ((raw / max_score) * 100)` 소수 둘째 자리 내림(`ROUND_DOWN`) 값을 함께 저장합니다.
    - `calculator.calculate_area_grade`는 세 개의 `*_min_score`가 모두 존재할 때 원점수 직접 비교를 우선 수행합니다.
  - **거부 조건 (`400 VALIDATION_ERROR`)**: 모드별 필수 3개 값 누락, `*_threshold_pct`와 `*_min_score` 혼용, `mode="PERCENT"`에 `*_min_score` 전달, `mode="RAW_SCORE"`에 행 `mode="PERCENT"` 또는 `Level` 형식 혼용, 음수/동률/역전 경계값.
- **Request Body JSON Schema**:
  ```json
  {
    "type": "object",
    "properties": {
      "year": { "type": "integer", "description": "대상 학년도" },
      "grade": { "type": "integer", "enum": [0, 1, 2, 3], "description": "학년 (0은 공통, 1~3학년)" },
      "mode": { "type": "string", "enum": ["PERCENT", "RAW_SCORE"], "default": "PERCENT", "description": "일괄 입력 모드" },
      "thresholds": {
        "type": "array",
        "items": {
          "oneOf": [
            {
              "type": "object",
              "properties": {
                "area_id": { "type": "integer" },
                "grade": { "type": "integer", "enum": [0, 1, 2, 3] },
                "mode": { "type": "string", "enum": ["PERCENT", "RAW_SCORE"] },
                "s_threshold_pct": { "type": "number", "nullable": true },
                "a_threshold_pct": { "type": "number", "nullable": true },
                "b_threshold_pct": { "type": "number", "nullable": true },
                "s_min_score": { "type": "number", "nullable": true },
                "a_min_score": { "type": "number", "nullable": true },
                "b_min_score": { "type": "number", "nullable": true }
              },
              "required": ["area_id", "grade"]
            },
            {
              "type": "object",
              "properties": {
                "area_id": { "type": "integer" },
                "grade_level": { "type": "string", "enum": ["S", "A", "B"] },
                "min_score": { "type": "number" },
                "max_score": { "type": "number" }
              },
              "required": ["area_id", "grade_level", "min_score"]
            }
          ]
        }
      }
    },
    "required": ["year", "thresholds"]
  }
  ```
- **Request Body Example (`RAW_SCORE` 모드)**:
  ```json
  {
    "year": 2026,
    "grade": 2,
    "mode": "RAW_SCORE",
    "thresholds": [
      { "area_id": 1, "grade": 2, "s_min_score": 90.0, "a_min_score": 80.0, "b_min_score": 70.0 }
    ]
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "동적 등급 급간 기준이 저장되었습니다.",
    "data": {
      "year": 2026,
      "grade": 2,
      "saved_count": 15,
      "updated_at": "2026-11-16T14:10:00+09:00"
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 급간 점수 역전(S등급 점수가 A등급보다 낮음) 또는 중복 설정
  - `401 UNAUTHORIZED`: 인증 토큰 누락
  - `403 FORBIDDEN`: 관리자 권한 부재
  - `503 SERVICE_UNAVAILABLE`: 저장 실패

### [SUB-01] 학생 신규 증빙 제출 (1단계 온라인 입력)
- **Method & Path**: `POST /api/v2/submissions`
- **인가(RBAC)**: 학생 본인 (`role == "student"`)
- **Request Headers**:
  - `Content-Type: multipart/form-data`
- **Form Parameters**:
  - `item_id` (int, 필수): 평가 항목 ID
  - `detail` (string, 필수): 증빙 내용 제목/개요 (1~200자)
  - `activity_date` (string, 필수): 활동 일자 (YYYY-MM-DD)
  - `description` (string, 선택): 상세 활동 설명
  - `link_url` (string, 선택): 웹 포트폴리오/깃허브 링크
  - `file` (binary, 선택): 증빙 파일 (최대 50MB, 매직바이트 검증)
- **Response Body (`201 Created`)**:
  ```json
  {
    "status": 201,
    "code": "SUCCESS",
    "message": "증빙 자료가 성공적으로 제출되었습니다.",
    "data": {
      "submission_id": 205,
      "student_id": 101,
      "item_id": 105,
      "detail": "2026 정보처리기능사 자격증 취득 증빙",
      "status": "제출완료",
      "status_code": 1,
      "approval_stage": "SUBMITTED",
      "granted_score": 0.0,
      "version": 1,
      "created_at": "2026-11-16T13:30:00+09:00"
    },
    "metadata": null,
    "status_code": 201,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 INACTIVE_YEAR`: 마감된 학년도에 제출 시도
  - `400 INVALID_FILE_TYPE`: 파일 매직바이트 위조
  - `403 FORBIDDEN`: 타 학생 명의 제출 시도

---

### [SUB-02] 증빙 제출 목록 조회 (페이징/필터)
- **Method & Path**: `GET /api/v2/submissions`
- **인가(RBAC)**: 학생 본인, 담당 교사, 관리자
- **Query Parameters**:
  - `student_id`: int (선택, 학생은 본인 ID로 강제 고정)
  - `year`: int (선택)
  - `area_id`: int (선택)
  - `status_code`: int (선택, 1~8)
  - `page`: int (기본 1), `size`: int (기본 20)
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "증빙 목록을 조회했습니다.",
    "data": [
      {
        "submission_id": 205,
        "student_id": 101,
        "student_name": "홍길동",
        "student_number": 2105,
        "area_name": "전문기술역량",
        "item_name": "정보처리기능사 취득",
        "detail": "정보처리기능사 합격증",
        "activity_date": "2026-10-15",
        "status": "제출완료",
        "status_code": 1,
        "approval_stage": "SUBMITTED",
        "granted_score": 0.0,
        "version": 1,
        "created_at": "2026-11-16T13:30:00+09:00"
      }
    ],
    "metadata": {
      "page": 1,
      "size": 20,
      "total_elements": 1,
      "total_pages": 1,
      "has_next": false,
      "has_prev": false,
      "server_time": "2026-11-16T13:30:00+09:00"
    },
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 관리자 전용 권한 필요
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [SUB-03] 증빙 제출 단건 상세 및 심사 이력 조회
- **Method & Path**: `GET /api/v2/submissions/{submission_id}`
- **인가(RBAC)**: 학생 본인, 담당 교사, 관리자
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "증빙 상세 정보를 조회했습니다.",
    "data": {
      "submission_id": 205,
      "student_id": 101,
      "item_id": 105,
      "item_name": "정보처리기능사 취득",
      "detail": "정보처리기능사 합격증",
      "description": "2026년도 정기 기능사 3회차 합격",
      "activity_date": "2026-10-15",
      "file_path": "submissions/2026/11/b18c6420.pdf",
      "original_filename": "합격증.pdf",
      "link_url": null,
      "status": "인정완료",
      "status_code": 3,
      "approval_stage": "TEACHER_CONFIRMED",
      "granted_score": 50.0,
      "teacher_comment": "자격증 원본 확인 완료",
      "version": 2,
      "logs": [
        {
          "log_id": 501,
          "action_type": "APPROVE",
          "old_status_code": 1,
          "new_status_code": 3,
          "old_score": 0.0,
          "new_score": 50.0,
          "comment": "자격증 원본 확인 완료",
          "created_at": "2026-11-16T13:35:00+09:00"
        }
      ]
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 관리자 전용 권한 필요
  - `404 NOT_FOUND`: 요청한 대상 리소스가 존재하지 않음
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [SUB-04] 증빙 보완 재제출 (낙관적 락 제어)
- **Method & Path**: `POST /api/v2/submissions/{submission_id}/resubmit`
- **인가(RBAC)**: 제출 학생 본인 전용 (`status_code IN (4, 5)`인 건에 한함)
- **Path Parameters**:
  - `submission_id`: int (재제출 대상 제출물 ID)
- **Request Body JSON Schema**:
  ```json
  {
    "type": "object",
    "properties": {
      "content": { "type": "string", "description": "보완 설명" },
      "file_path": { "type": "string", "description": "교체 업로드된 증빙 파일 경로" },
      "original_filename": { "type": "string", "description": "새 파일 원본명" },
      "version": { "type": "integer", "description": "기존 레코드의 낙관적 락 버전 번호" }
    },
    "required": ["version"]
  }
  ```
- **Request Body Example**:
  ```json
  {
    "content": "취득일자가 명시된 공인 자격증 사본으로 재첨부하여 제출합니다.",
    "file_path": "submissions/2026/03/cert_re_101.pdf",
    "original_filename": "정보처리기능사_최종확인서.pdf",
    "version": 1
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "증빙이 성공적으로 보완 재제출되었습니다.",
    "data": {
      "submission_id": 205,
      "status": "제출완료",
      "status_code": 1,
      "approval_stage": "SUBMITTED",
      "version": 2,
      "updated_at": "2026-11-16T14:15:00+09:00"
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 반려/재제출요청 상태가 아닌 제출물에 대한 재제출 시도
  - `401 UNAUTHORIZED`: 인증 토큰 누락
  - `403 FORBIDDEN`: 타인 제출물에 대한 접근 (IDOR 차단)
  - `404 NOT_FOUND`: 제출물 ID 미존재
  - `409 OPTIMISTIC_LOCK_CONFLICT`: 교사가 동시에 심사 상태를 변경하여 버전 불일치 발생
  - `503 SERVICE_UNAVAILABLE`: 서비스 일시 장애

### [SUB-05] 제출물 삭제 (Soft Delete)
- **Method & Path**: `DELETE /api/v2/submissions/{submission_id}`
- **인가(RBAC)**: 미승인 학생 제출 건(`status_code IN (1, 4, 5)`)은 학생 본인 또는 관리자(`admin`); 교사 직접 부여 건(`data_source = 'TEACHER_DIRECT'`, `status_code = 3`)은 부여 교사 본인(`registered_by_uuid == current_user.uuid`) 또는 관리자(`admin`, 부여 교사 `is_deleted = TRUE`·`NULL` 시 이관)
- **Query Parameters**:
  - `version`: int (필수)
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "제출물이 삭제되었습니다.",
    "data": null,
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `403 FORBIDDEN`: 타인 제출물 또는 타 교사가 직접 부여한 건 삭제 시도 차단
  - `409 CONFLICT`: 학생 제출 인정 완료(`status_code = 3`) 건, 또는 인증위 심의 완료(`7`)·수여 완료(`8`) 건은 삭제 불가

---

### [SUB-06] 교사 확인 평가 승인 (2단계 확인 평가)
- **Method & Path**: `PATCH /api/v2/submissions/{submission_id}/approve`
- **인가(RBAC)**: 해당 학생의 `정담임` / `부담임` 전용 (타 학급 담임·일반교사·관리자 승인 불가)
- **Request Body Example**:
  ```json
  {
    "score": 50.0,
    "comment": "자격증 취득 및 등록대장 대조 확인",
    "version": 1
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "증빙이 성공적으로 확인 승인되었습니다.",
    "data": {
      "submission_id": 205,
      "status": "인정완료",
      "status_code": 3,
      "approval_stage": "TEACHER_CONFIRMED",
      "granted_score": 50.0,
      "student_totals": {
        "student_id": 101,
        "total_score": 750.0,
        "area_score": 240.0
      },
      "version": 2
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 INVALID_SCORE`: 배점 범위 초과
  - `403 FORBIDDEN_CLASS_ACCESS`: 타 학급 정담임/부담임의 승인 시도
  - `403 FORBIDDEN_EVALUATOR`: 일반교사(비담임)·관리자 등 학생 제출 건 승인 권한 없는 사용자의 접근
  - `409 OPTIMISTIC_LOCK_CONFLICT`: 심사 중 학생이 재제출/수정하여 버전 불일치

---

### [SUB-07] 교사 증빙 반려 또는 재제출 요청
- **Method & Path**: `PATCH /api/v2/submissions/{submission_id}/reject`
- **인가(RBAC)**: 해당 학생의 `정담임` / `부담임` 전용 (타 학급 담임·일반교사·관리자 반려 불가)
- **Request Body Example**:
  ```json
  {
    "status_code": 5,
    "comment": "자격증 취득일자가 누락되어 있으니 자격취득확인서 재첨부 바랍니다.",
    "version": 1
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "재제출 요청 처리되었습니다.",
    "data": {
      "submission_id": 205,
      "status": "재제출요청",
      "status_code": 5,
      "approval_stage": "REJECTED",
      "teacher_comment": "자격증 취득일자가 누락되어 있으니...",
      "version": 2
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 요청 파라미터 유효성 검증 실패 또는 필수 값 누락
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 리소스 접근 권한 부족 또는 타인 리소스 IDOR 차단
  - `404 NOT_FOUND`: 요청한 대상 리소스가 존재하지 않음
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [SUB-08] 승인 건 점수 수정
- **Method & Path**: `PATCH /api/v2/submissions/{submission_id}/score`
- **인가(RBAC)**: 부여 교사 본인(`registered_by_uuid` 또는 승인한 `reviewer_id`), 해당 학생의 `정담임` / `부담임`, 관리자(`admin`) (부여 교사 `is_deleted = TRUE` 또는 `NULL` 시 `admin`으로 권한 이관)
- **Request Body Example**:
  ```json
  {
    "score": 45.0,
    "reason": "항목별 세부 배점 기준 조정에 따른 5점 감점 정정",
    "version": 2
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "인정 점수가 수정되었습니다.",
    "data": {
      "submission_id": 205,
      "old_score": 50.0,
      "new_score": 45.0,
      "version": 3
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 요청 파라미터 유효성 검증 실패 또는 필수 값 누락
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 부여 교사 본인, 담당 정담임/부담임 또는 관리자 권한 필요
  - `404 NOT_FOUND`: 요청한 대상 리소스가 존재하지 않음
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [SUB-09] 학생 이의신청 제기
- **Method & Path**: `POST /api/v2/submissions/{submission_id}/appeal`
- **인가(RBAC)**: 학생 본인 (인정 `3` 또는 반려 `4` 상태에서만 제기 가능)
- **Request Body Example**:
  ```json
  {
    "appeal_reason": "한국산업인력공단 발행 최종 합격 확인서 첨부하였으니 재검토 요청드립니다.",
    "version": 2
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "이의신청이 정상 접수되었습니다.",
    "data": {
      "submission_id": 205,
      "status": "이의신청",
      "status_code": 6,
      "appeal_submitted_at": "2026-11-16T13:40:00+09:00",
      "version": 3
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 요청 파라미터 유효성 검증 실패 또는 필수 값 누락
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 리소스 접근 권한 부족 또는 타인 리소스 IDOR 차단
  - `404 NOT_FOUND`: 요청한 대상 리소스가 존재하지 않음
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [SUB-10] 이의신청 심사 처리
- **Method & Path**: `POST /api/v2/submissions/{submission_id}/appeal/review`
- **인가(RBAC)**: 해당 학생의 `정담임` / `부담임`, 관리자(`admin`)
- 기각하면 APPEAL 로그의 이전 상태와 점수를 복원합니다. 이력이 없거나 올바르지 않으면 409로 차단합니다.
- 기존 OpenAPI 요청의 APPROVE/REJECT, grantedScore, comment도 호환합니다.
- **Path Parameters**:
  - `submission_id`: int (이의신청 심사 대상 제출물 ID)
- **Request Body JSON Schema**:
  ```json
  {
    "type": "object",
    "properties": {
      "decision": { "type": "string", "enum": ["ACCEPTED", "REJECTED"], "description": "인용(ACCEPTED) 또는 기각(REJECTED)" },
      "final_score": { "type": "number", "description": "인용 시 최종 확정 점수" },
      "review_comment": { "type": "string", "description": "심사 종합 의견" },
      "version": { "type": "integer", "description": "낙관적 락 버전" }
    },
    "required": ["decision", "review_comment", "version"]
  }
  ```
- **Request Body Example**:
  ```json
  {
    "decision": "ACCEPTED",
    "final_score": 50.0,
    "review_comment": "학생 소명 자료 검토 결과 자격증 취득 공인기관 확인 완료되어 원안 인용 결정함.",
    "version": 2
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "이의신청 심사가 완료되었습니다.",
    "data": {
      "submission_id": 205,
      "status": "인정완료",
      "status_code": 3,
      "approval_stage": "TEACHER_CONFIRMED",
      "granted_score": 50.0,
      "appeal_status": "ACCEPTED",
      "version": 3
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 이의신청(status_code: 6) 상태가 아닌 제출물 심사 시도
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN_EVALUATOR`: 심사 권한 없는 교사의 접근
  - `404 NOT_FOUND`: 제출물 부재
  - `409 OPTIMISTIC_LOCK_CONFLICT`: 동시 변경 충돌
  - `503 SERVICE_UNAVAILABLE`: 서버 장애

### [SUB-11] 교사 역량 실적 임의 직접 등록 (즉시 인정)
- **Method & Path**: `POST /api/v2/submissions/direct`
- **인가(RBAC)**: 교사 전체 (`role == "teacher"`, 학급 제한 없음 — 부여 즉시 인정 완료 `status_code=3`, 일회용 임시 항목 선택 시 사용 즉시 소비 `is_consumed=TRUE`)
- **Request Body JSON Schema** (BE-3 확장: `activity_date` 선택 필드 지원, `camelCase` 별칭 `studentId`/`itemId`/`detail`/`activityDate` 호환):
  ```json
  {
    "type": "object",
    "properties": {
      "student_id": { "type": "integer", "description": "학생 고유 ID" },
      "item_id": { "type": "integer", "description": "세부 평가 항목 ID (일회용 임시 항목 포함)" },
      "score": { "type": "number", "description": "인정 점수" },
      "content": { "type": "string", "description": "실적 및 부여 사유" },
      "activity_date": { "type": "string", "format": "date", "nullable": true, "description": "활동 일자 (YYYY-MM-DD, 선택; 미지정 시 서버 기본값 적용)" }
    },
    "required": ["student_id", "item_id", "score"]
  }
  ```
- **Request Body Example**:
  ```json
  {
    "student_id": 101,
    "item_id": 205,
    "score": 50.0,
    "content": "2026 지방기능경기대회 은상 수상에 따른 실적 직접 부여",
    "activity_date": "2026-05-20"
  }
  ```
- **Response Body (`201 Created`)**:
  ```json
  {
    "status": 201,
    "code": "SUCCESS",
    "message": "교사 직접 실적이 등록되어 즉시 인정 완료되었습니다.",
    "data": {
      "submission_id": 310,
      "student_id": 101,
      "status_code": 3,
      "approval_stage": "TEACHER_CONFIRMED",
      "score": 50.0
    },
    "metadata": null,
    "status_code": 201,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 INVALID_SCORE`: 배점 상한 초과
  - `400 TEMPORARY_ITEM_CONSUMED`: 이미 소비 완료된 일회용 임시 항목 재사용 시도
  - `401 UNAUTHORIZED`: 토큰 누락
  - `403 FORBIDDEN`: 교사 권한 부재 (`role == "teacher"` 아님)
  - `503 SERVICE_UNAVAILABLE`: 저장 실패

### [SUB-12] 다중 학생 일괄 실적 등록 (즉시 인정)
- **Method & Path**: `POST /api/v2/submissions/batch`
- **인가(RBAC)**: 교사 전체 (`role == "teacher"`, 학급 제한 없음 — 부여 즉시 인정 완료 `status_code=3`)
- 두 가지 요청 모드 중 하나만 상호배타적으로 사용합니다 (BE-3 확장):
  1. **레거시 동일 점수 모드**: `student_ids` (중복 없는 1~100개) + `score` 필수 (`entries` 생략).
  2. **개별 엔트리 모드 (`entries`)**: 학생별 상이한 `score`/`content`/`activity_date`/`comment` 지정 가능 (1~100개, `student_ids`/`score` 생략). 각 엔트리는 `student_id` XOR `student_uuid` 필수이며 중복 `student_id`/`student_uuid`는 거부합니다. 미존재 `student_uuid`는 `USER_NOT_FOUND` 실패 항목으로 기록됩니다.
- 일회용 임시 항목은 개별 직접 부여에서만 사용할 수 있습니다.
- 부분 실패는 `failed_student_ids` (null 제외)와 `failures` (`student_id?`, `student_uuid?`, `code`) 배열로 반환합니다. 유효한 학생은 각각 독립적으로 실적·감사 트랜잭션을 완료합니다.
- **Request Body JSON Schema**:
  ```json
  {
    "type": "object",
    "properties": {
      "item_id": { "type": "integer" },
      "score": { "type": "number", "nullable": true, "description": "student_ids 모드 전용" },
      "student_ids": { "type": "array", "items": { "type": "integer" }, "nullable": true, "description": "entries 미사용 시 필수" },
      "entries": {
        "type": "array",
        "minItems": 1,
        "maxItems": 100,
        "nullable": true,
        "description": "student_ids/score 미사용 시 필수. 학생별 개별 점수·사유·활동일 부여",
        "items": {
          "type": "object",
          "properties": {
            "student_id": { "type": "integer", "nullable": true },
            "student_uuid": { "type": "string", "nullable": true },
            "score": { "type": "number", "minimum": 0, "maximum": 999.99 },
            "content": { "type": "string", "nullable": true },
            "activity_date": { "type": "string", "format": "date", "nullable": true },
            "comment": { "type": "string", "nullable": true }
          },
          "required": ["score"]
        }
      },
      "content": { "type": "string", "nullable": true },
      "activity_date": { "type": "string", "format": "date", "nullable": true },
      "comment": { "type": "string", "nullable": true }
    },
    "required": ["item_id"]
  }
  ```
- **Request Body Example (`entries` 모드)**:
  ```json
  {
    "item_id": 210,
    "activity_date": "2026-05-15",
    "entries": [
      { "student_id": 101, "score": 30.0, "content": "금상" },
      { "student_uuid": "550e8400-e29b-41d4-a716-446655440000", "score": 20.0, "content": "은상" }
    ]
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "다중 학생 일괄 실적이 성공적으로 등록되었습니다.",
    "data": {
      "registered_count": 2,
      "failed_count": 0,
      "failed_student_ids": [],
      "failures": []
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 빈 학생 목록 또는 유효하지 않은 배점
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN`: 교사 권한 부재
  - `503 SERVICE_UNAVAILABLE`: 서버 장애

### [SUB-13] Excel 역량 실적 일괄 업로드
- **Method & Path**: `POST /api/v2/submissions/excel`
- **인가(RBAC)**: 관리자(`admin`) 및 관리자가 지정한 교사 (`teacher_delegated_permissions` `EXCEL_UPLOAD` 보유 교사) — 등록 즉시 인정 완료(`status_code=3`) 처리
- **Request Headers**: `Content-Type: multipart/form-data`
- **Form Parameters**:
  - `file`: binary (.xlsx 서식)
  - `item_id`: int (적용 평가 항목 ID)
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "Excel 실적 일괄 업로드가 완료되었습니다.",
    "data": {
      "total_rows": 50,
      "success_count": 48,
      "error_count": 2,
      "errors": [
        { "row": 12, "student_id": 999, "reason": "존재하지 않는 학생 고유키" },
        { "row": 25, "score": 150, "reason": "배점 상한(100점) 초과" }
      ]
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 INVALID_FILE_TYPE`: xlsx 확장자가 아니거나 매직바이트 위조
  - `401 UNAUTHORIZED`: 토큰 미제출
  - `403 FORBIDDEN`: 권한 없음
  - `503 SERVICE_UNAVAILABLE`: 일시 장애

### [SUB-13-A] NEIS 출결상황 엑셀 미리보기 (`student_attendance`)
- **Method & Path**: `POST /api/v2/attendance/neis/preview`
- **인가(RBAC)**: 관리자 및 `EXCEL_UPLOAD` 위임 교사
- **Request Headers**: `Content-Type: multipart/form-data`
- **Form Parameters**: `file` (`.xlsx`, 최대 2 MiB, `PK\x03\x04`, 수식/외부링크/오류셀 거부), `semester` (`1 | 2`, 기본 `1`), `year` (선택, 기본 활성 학년도)
- **동작 규칙**: `학교생활기록부 출결상황`의 2행 반복 헤더·학급 배너(`(?<!\d)([1-3])\s*학년(?!도).*?(\d+)\s*반`)·페이지 푸터를 파싱하고 활성 학년도 학생 `(grade, class_no, number, name)`과 대조한 뒤 Redis 일회용 프리뷰 토큰(`neis_att_preview:<token>`, TTL 900초, `actor.uuid` + `year_id` 바인딩)을 발급합니다.
- **Response Body (`200 OK`, `SrFormat[AttendancePreview]`)**: `preview_token`, `year`, `semester`, `grade`, `class_no`, `total_students`, `matched_count`, `unmatched_count`, `items`, `unmatched`

### [SUB-13-B] NEIS 출결상황 엑셀 확정 반영
- **Method & Path**: `POST /api/v2/attendance/neis/confirm`
- **인가(RBAC)**: 관리자 및 `EXCEL_UPLOAD` 위임 교사
- **Request Body (`AttendanceConfirm`)**:
  - `preview_token` (필수, 원자적 1회 소비)
  - `score_mode`: `"NONE"` (기본) | `"PERFECT_OR_DEDUCT"`
  - `item_id` (선택), `perfect_score` (선택), `unexcused_absence_penalty` (기본 `0`), `unexcused_late_penalty` (기본 `0`)
- **동작 규칙**: 단일 트랜잭션으로 `student_attendance` 테이블(마이그레이션 `0009_student_attendance`)에 일괄 upsert하고 `NEIS_ATTENDANCE_IMPORT` 감사로그를 남깁니다. `PERFECT_OR_DEDUCT` 모드에서는 학생별 `grant_direct(..., excel_import=True)`를 추가 수행합니다.
- **Response Body (`200 OK`, `SrFormat[AttendanceConfirmResult]`)**

### [SUB-13-C] 학생 출결상황 조회
- **Method & Path**: `GET /api/v2/attendance`
- **인가(RBAC)**: `student` (본인 전용), `teacher` (`resolve_teacher_scope` / `authorize_student_access`), `admin` (전체)
- **Query Parameters**: `year?`, `semester?`, `grade?`, `class_no?`, `student_id?`
- **Response Body (`200 OK`, `SrFormat[list[AttendanceRecordView]]`)**

### [SUB-13-D] NEIS 학기말 성적 종합일람표 미리보기
- **Method & Path**: `POST /api/v2/submissions/neis-grade/preview`
- **인가(RBAC)**: 관리자 및 `EXCEL_UPLOAD` 위임 교사
- **Request Headers**: `Content-Type: multipart/form-data`
- **Form Parameters**: `file` (`.xlsx`, 최대 2 MiB, 수식/외부링크/오류셀 거부), `year` (선택, 기본 활성 학년도)
- **동작 규칙**: 과목/단위수 헤더와 5행 학생 블록(`합계(원점수)` `79.00(79)` 형식 지원, `성취도`, `석차등급`, `석차`, `수강자수`)을 파싱하고 `scored_students`/`empty_students`를 집계한 뒤 Redis 일회용 프리뷰 토큰(`neis_grade_preview:<token>`, TTL 900초)을 발급합니다.
- **Response Body (`200 OK`, `SrFormat[GradePreview]`)**: `preview_token`, `year`, `detected_year`, `detected_semester`, `grade`, `class_no`, `subjects: [{ name, credits, has_rank_grade }]`, `total_students`, `scored_students`, `empty_students`, `matched_count`, `unmatched_count`, `items`, `unmatched`

### [SUB-13-E] NEIS 학기말 성적 종합일람표 확정 반영 (관리자 설정형)
- **Method & Path**: `POST /api/v2/submissions/neis-grade/confirm`
- **인가(RBAC)**: 관리자 및 `EXCEL_UPLOAD` 위임 교사
- **Request Body (`GradeImportConfirm`)**:
  - `preview_token` (필수, 원자적 1회 소비), `item_id` (필수, 활성 비임시 항목)
  - `metric`: `"RAW_AVG" | "RAW_WEIGHTED_AVG" | "SUBJECT_RAW" | "ACHIEVEMENT" | "RANK_GRADE"`
  - `selected_subjects`: `list[str]` (1개 이상; `SUBJECT_RAW`는 1개 필수)
  - `scale_to_max`: `bool` (기본 `false`)
  - `achievement_scores`: `dict["A"|"B"|"C"|"D"|"E", Decimal] | None`, `achievement_aggregation`: `"AVG" | "SUM"`
  - `rank_grade_scores`: `dict["1".."9", Decimal] | None`, `rank_grade_aggregation`: `"AVG" | "SUM"` (빈 석차등급 자동 제외)
- **동작 규칙**: `submission_import_batches` (`source_type='NEIS_GRADE'`)를 생성하고 `[0, item.max_score]` 범위로 클램핑된 `Decimal` 점수를 `grant_direct(..., excel_import=True)`로 일괄 부여한 뒤 `NEIS_GRADE_IMPORT` 감사로그를 남깁니다.
- **Response Body (`200 OK`, `SrFormat[GradeImportResult]`)**

### [SUB-14] 2단계 확인평가 일괄 확정
- **Method & Path**: `POST /api/v2/submissions/batch-confirm`
- **인가(RBAC)**: 관리자(`admin`) 및 관리자가 지정한 교사 (`teacher_delegated_permissions` `BATCH_CONFIRM` 보유 교사)
- 각 제출물의 점수와 버전을 명시하며 모든 항목이 유효할 때 일괄 확정한다.
- **Request Body JSON Schema**:
  ```json
  {
    "type": "object",
    "properties": {
      "entries": { "type": "array", "minItems": 1, "maxItems": 500, "items": { "type": "object", "properties": { "submission_id": { "type": "integer" }, "score": { "type": "number" }, "version": { "type": "integer" } }, "required": ["submission_id", "score", "version"] } },
      "comment": { "type": "string" }
    },
    "required": ["entries"]
  }
  ```
- **Request Body Example**:
  ```json
  {
    "entries": [
      { "submission_id": 201, "score": 20.0, "version": 1 },
      { "submission_id": 202, "score": 15.0, "version": 2 }
    ],
    "comment": "2026-1차 2단계 교사 확인평가 일괄 확정"
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "2단계 확인평가가 일괄 확정되었습니다.",
    "data": {
      "confirmed_count": 2,
      "stage": "TEACHER_CONFIRMED"
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 빈 ID 목록
  - `401 UNAUTHORIZED`: 인증 실패
  - `403 FORBIDDEN`: 관리자 또는 지정 교사 권한 필요
  - `503 SERVICE_UNAVAILABLE`: 일괄 확정 트랜잭션 오류

### [SUB-15] 3단계 인증위원회 심의 확정
- **Method & Path**: `POST /api/v2/submissions/committee-deliberate`
- **인가(RBAC)**: 관리자(`admin`) 및 관리자가 지정한 교사 (`teacher_delegated_permissions` `COMMITTEE_DELIBERATE` 보유 교사)
- 확인 평가 완료 실적을 심의한다. 가결은 점수를 유지하며 월 마감 후에도 가능하다. 부결은 점수를 0으로 변경하므로 해당 월이 마감되지 않은 경우에만 가능하다.
- 학생 제출 부결 건은 보완 재제출을 사용한다. 교사 직접 부여 부결 건은 이력을 보존하고 교사가 정정 실적을 새로 등록한다.
- **Request Body JSON Schema**:
  ```json
  {
    "type": "object",
    "properties": {
      "submission_ids": { "type": "array", "items": { "type": "integer" } },
      "resolution": { "type": "string", "enum": ["PASSED", "REJECTED"], "description": "심의 의결 결과" },
      "meeting_minutes": { "type": "string", "description": "인증위원회 회의록 요약" }
    },
    "required": ["submission_ids", "resolution"]
  }
  ```
- **Request Body Example**:
  ```json
  {
    "submission_ids": [201, 202, 203],
    "resolution": "PASSED",
    "meeting_minutes": "제1회 마이스터인증위원회 정기심의 원안 가결"
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "인증위원회 심의가 성공적으로 확정되었습니다.",
    "data": {
      "deliberated_count": 3,
      "resolution": "PASSED",
      "stage": "COMMITTEE_APPROVED"
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 심의 불가능한 상태의 증빙 포함
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN`: 인증위원회 위원 권한 필요
  - `409 EVALUATION_PERIOD_CLOSED`: 부결 대상 평가월 마감
  - `503 SERVICE_UNAVAILABLE`: DB 장애

### [SUB-16] 4단계 학교장 인증서 수여
- **Method & Path**: `POST /api/v2/submissions/award`
- **인가(RBAC)**: 학교장, 관리자
- **Request Body JSON Schema**:
  ```json
  {
    "type": "object",
    "properties": {
      "student_ids": { "type": "array", "items": { "type": "integer" } },
      "award_date": { "type": "string", "format": "date" },
      "serial_prefix": { "type": "string" }
    },
    "required": ["student_ids", "award_date"]
  }
  ```
- **Request Body Example**:
  ```json
  {
    "student_ids": [101, 102],
    "award_date": "2027-02-10",
    "serial_prefix": "BSSM-MEISTER-2026"
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "인증서가 공식 수여 발급되었습니다.",
    "data": {
      "awarded_students_count": 2,
      "stage": "AWARDED",
      "serial_numbers": [
        { "student_id": 101, "serial_no": "BSSM-MEISTER-2026-0001" },
        { "student_id": 102, "serial_no": "BSSM-MEISTER-2026-0002" }
      ]
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 인증위 심의 미승인 건 포함
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN`: 학교장/관리자 전용
  - `503 SERVICE_UNAVAILABLE`: 수여 처리 실패

### [SUB-17] 개별 증빙 다운로드 티켓 발급
- **Method & Path**: `POST /api/v2/submissions/{submission_id}/download-ticket`
- **인가(RBAC)**: 학생 본인, 담당 교사, 관리자
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "증빙 다운로드 티켓이 발급되었습니다.",
    "data": {
      "ticket": "ticket_sub_8f2a1b9c3d4e",
      "download_url": "/uploads/submissions/2026/11/b18c6420.pdf?ticket=ticket_sub_8f2a1b9c3d4e",
      "expires_in": 60
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 요청 파라미터 유효성 검증 실패 또는 필수 값 누락
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 관리자 전용 권한 필요
  - `404 NOT_FOUND`: 요청한 대상 리소스가 존재하지 않음
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [STU-01] 당해 학년도 인증 종합 현황 조회
- **Method & Path**: `GET /api/v2/students/{student_id}/certification-status`
- **인가(RBAC)**: 학생 본인, 담당 정담임/부담임(학급 격리), 관리자
- **Query Parameters**: `year` (int, 선택)
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "당해 학년도 인증 현황을 조회했습니다.",
    "data": {
      "year": 2026,
      "grade": 2,
      "class_no": 1,
      "number": 5,
      "total_score": 750.0,
      "max_possible_score": 900.0,
      "cert_status": "달성",
      "is_all_s": false,
      "can_print_evaluation": true,
      "unmet_areas": [],
      "pending_count": 1,
      "merit_total": 8.0,
      "demerit_total": -2.0,
      "net_point_total": 6.0,
      "volunteer_hours": 32.5,
      "areas": [
        { "area_id": 1, "name": "직업기초능력", "ratio": 10, "score": 85.0, "max_score": 90.0, "grade": "S", "status": "달성" },
        { "area_id": 2, "name": "전문기술역량", "ratio": 30, "score": 240.0, "max_score": 270.0, "grade": "A", "status": "달성" },
        { "area_id": 3, "name": "인성/직업의식", "ratio": 20, "score": 150.0, "max_score": 180.0, "grade": "A", "status": "달성" },
        { "area_id": 4, "name": "인문학적 소양", "ratio": 20, "score": 135.0, "max_score": 180.0, "grade": "B", "status": "달성" },
        { "area_id": 5, "name": "외국어 능력", "ratio": 20, "score": 140.0, "max_score": 180.0, "grade": "B", "status": "달성" }
      ]
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 관리자 전용 권한 필요
  - `404 NOT_FOUND`: 요청한 대상 리소스가 존재하지 않음
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [STU-02] 3년 누적 인증 현황 및 졸업 최종 사정 적격 판정
- **Method & Path**: `GET /api/v2/students/{student_id}/cumulative-certification`
- **인가(RBAC)**: 학생 본인, 담당 정담임/부담임(학급 격리), 관리자
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "3년 누적 및 졸업 최종 인증 현황을 조회했습니다.",
    "data": {
      "student_id": 101,
      "name": "홍길동",
      "student_number": 3105,
      "target_graduation_year": 2026,
      "cumulative_score": 780.0,
      "graduation_cert_eligible": true,
      "volunteer_requirement": {
        "required_hours": 85.0,
        "completed_hours": 88.0,
        "is_satisfied": true
      },
      "demerit_requirement": {
        "active_demerits": 0.0,
        "is_cleared": true
      },
      "yearly_summary": [
        { "grade": 1, "year": 2024, "score": 250.0, "status": "달성" },
        { "grade": 2, "year": 2025, "score": 265.0, "status": "달성" },
        { "grade": 3, "year": 2026, "score": 265.0, "status": "달성" }
      ],
      "area_cumulative": [
        { "area_name": "직업기초능력", "total_score": 85.0, "max_score": 90.0, "grade": "S" },
        { "area_name": "전문기술역량", "total_score": 255.0, "max_score": 270.0, "grade": "S" },
        { "area_name": "인성/직업의식", "total_score": 160.0, "max_score": 180.0, "grade": "A" },
        { "area_name": "인문학적 소양", "total_score": 140.0, "max_score": 180.0, "grade": "B" },
        { "area_name": "외국어 능력", "total_score": 140.0, "max_score": 180.0, "grade": "B" }
      ]
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 관리자 전용 권한 필요
  - `404 NOT_FOUND`: 요청한 대상 리소스가 존재하지 않음
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [STU-03] 학생별 제출물 목록 조회
- **Method & Path**: `GET /api/v2/students/{student_id}/submissions`
- **인가(RBAC)**: 학생 본인(ID 바인딩), 담당 정담임/부담임(학급 격리 검증), 관리자
- **Path Parameters**:
  - `student_id`: int (조회 대상 학생 ID)
- **Query Parameters**:
  - `status_code`: int (선택, 1~6 필터)
  - `year`: int (선택)
  - `page`: int (기본 1), `size`: int (기본 20)
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "학생 제출물 목록을 성공적으로 조회했습니다.",
    "data": {
      "total": 5,
      "items": [
        {
          "submission_id": 205,
          "student_id": 101,
          "item_id": 105,
          "item_name": "정보처리기능사",
          "area_id": 2,
          "area_name": "전공능력",
          "status_code": 3,
          "status": "인정완료",
          "approval_stage": "TEACHER_CONFIRMED",
          "score": 50.0,
          "version": 2,
          "created_at": "2026-04-10T10:00:00+09:00"
        }
      ]
    },
    "metadata": {
      "page": 1,
      "size": 20,
      "total_pages": 1
    },
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 토큰 미제출
  - `403 FORBIDDEN_CLASS_ACCESS`: 타 학급 학생의 제출물 조회 시도
  - `404 NOT_FOUND`: 학생 미존재
  - `503 SERVICE_UNAVAILABLE`: 서버 장애

### [STU-04] 인증서 및 졸업 평가표 인쇄용 정형 데이터 조회
- **Method & Path**: `GET /api/v2/students/{student_id}/certificate`
- **인가(RBAC)**: 학생 본인, 교사, 관리자 (`can_print_evaluation == TRUE` 조건 필수)
- **Query Parameters**: `type` ("yearly" | "graduation", 기본 "yearly")
- 졸업 인증서는 실제 수여 번호와 수여 시점 점수 스냅샷을 반환한다. 연간 평가표에는 수여 번호와 수여일이 없어 `null`이다.
- 생년월일은 현재 학생 스키마에 저장되지 않아 `null`로 반환한다. 생년월일 수집·검증 정책이 정해지면 확장한다.
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "인증서 인쇄 정형 데이터를 조회했습니다.",
    "data": {
      "certificate_no": "BSSM-2026-0042",
      "student_name": "홍길동",
      "birth_date": "2008-05-15",
      "grade": 3,
      "class_no": 1,
      "number": 5,
      "awarded_date": "2027-02-10",
      "principal_name": "부산소프트웨어마이스터고등학교장",
      "scores": {
        "job_basic": 85.0,
        "major_tech": 255.0,
        "personality": 160.0,
        "humanities": 140.0,
        "language": 140.0,
        "total": 780.0
      }
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 관리자 전용 권한 필요
  - `404 NOT_FOUND`: 요청한 대상 리소스가 존재하지 않음
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [TCH-01] 교사용 대시보드 지표 조회
- **Method & Path**: `GET /api/v2/teachers/dashboard`
- **인가(RBAC)**: 교사 전원 및 관리자
- **Query Parameters**: `year` (int, 선택)
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "교사 대시보드 데이터를 조회했습니다.",
    "data": {
      "academic_year": 2026,
      "pending_submissions_count": 8,
      "appeals_count": 1,
      "pending_volunteer_plans_count": 3,
      "pending_volunteer_records_count": 4,
      "threshold_alert_students_count": 2,
      "class_achievement_rate": 82.5
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 관리자 전용 권한 필요
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [TCH-02] 담당 학급 및 전체 학생 목록 조회
- **Method & Path**: `GET /api/v2/teachers/students`
- **인가(RBAC)**: 교사 및 관리자 (`teacher`, `admin`)
- **Query Parameters**:
  - `scope`: string (선택, `"mine"` 기본 | `"all"`). `"mine"`은 담임/부담임 본인 학급 격리 강제, `"all"` 또는 `admin`은 활성 학년도 전체 학생 조회
  - `grade`: int (선택, `1..3`), `class_no`: int (선택)
  - `cert_status`: string (선택, `"달성"` | `"미달성"`)
  - `search`: string (선택)
  - `page`: int (기본 1), `size`: int (기본 20)
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "담당 학급 학생 목록을 조회했습니다.",
    "data": [
      {
        "student_id": 101,
        "name": "홍길동",
        "grade": 2,
        "class_no": 1,
        "number": 5,
        "total_score": 750.0,
        "cert_status": "달성",
        "pending_submissions": 1,
        "net_demerit": 0.0,
        "volunteer_hours": 32.5
      }
    ],
    "metadata": { "page": 1, "size": 20, "total_elements": 18, "total_pages": 1 },
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `403 FORBIDDEN_CLASS_ACCESS`: 일반 담임이 타 학급 파라미터를 명시적으로 전송하여 조회 시도

---

### [TCH-03] 특정 학생 상세 역량 현황 조회
- **Method & Path**: `GET /api/v2/teachers/students/{student_id}`
- **인가(RBAC)**: 담당 정담임/부담임(담당 학급 격리), 관리자
- **Path Parameters**:
  - `student_id`: int (학생 ID)
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "학생 상세 역량 현황을 조회했습니다.",
    "data": {
      "student_id": 101,
      "name": "홍길동",
      "grade": 2,
      "class_num": 1,
      "number": 5,
      "total_score": 750.0,
      "target_score": 800.0,
      "achievement_rate": 93.75,
      "area_scores": [
        { "area_id": 1, "area_name": "기본품성", "score": 90.0, "max_score": 100.0 },
        { "area_id": 2, "area_name": "전공능력", "score": 270.0, "max_score": 300.0 }
      ],
      "volunteer_hours": {
        "cumulative_hours": 72.0,
        "is_85h_fulfilled": false
      },
      "net_demerit_points": 2.0
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 토큰 만료
  - `403 FORBIDDEN_CLASS_ACCESS`: 담당 학급 외 학생 상세 조회 차단
  - `404 NOT_FOUND`: 학생 ID 미존재
  - `503 SERVICE_UNAVAILABLE`: 조회 실패

### [TCH-04] 3학년 1학기 월별 평가 관리 조회
- **Method & Path**: `GET /api/v2/teachers/evaluations/monthly`
- **인가(RBAC)**: 3학년 정담임/부담임(학급 격리), 관리자(`admin`)
- 해당 월 승인 실적이 1건 이상이고 제출·검토·이의신청 대기가 없으면 COMPLETED, 그 외에는 PENDING으로 표시한다. 점수는 해당 월의 승인 실적을 공통 계산기로 집계하며 상벌점과 다른 월의 실적은 제외한다.
- 지정 교사 위임 코드는 아직 정의되지 않아 추후 확장한다.
- **Query Parameters**:
  - `year`: int (선택, 생략 시 활성 학년도)
  - `month`: int (3~7월, 필수)
  - `class_no`: int (선택)
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "3학년 1학기 월별 평가 현황을 조회했습니다.",
    "data": {
      "academic_year": 2026,
      "grade": 3,
      "evaluation_month": 4,
      "is_closed": false,
      "total_students": 36,
      "evaluated_count": 32,
      "pending_count": 4,
      "items": [
        {
          "student_id": 150,
          "name": "이삼학년",
          "class_no": 1,
          "number": 1,
          "evaluation_status": "COMPLETED",
          "score": 85.0
        }
      ]
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 관리자 전용 권한 필요
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [TCH-05] 3학년 1학기 특정 월별 평가 차수 마감 확정
- **Method & Path**: `POST /api/v2/teachers/evaluations/monthly/close`
- **인가(RBAC)**: 관리자(`admin`). 지정 교사 위임은 권한 코드 정의 후 확장한다.
- **Request Body Example**:
  ```json
  {
    "year": 2026,
    "month": 4,
    "comment": "2026학년도 3학년 4월 월별 평가 최종 마감 완료"
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "해당 월별 평가 차수가 마감 확정되었습니다.",
    "data": { "year": 2026, "month": 4, "is_closed": true },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `409 EVALUATION_PERIOD_CLOSED`: 이미 마감된 차수

---

## 11. 파트 B 해야 할 일 목록 (TODO / 구현 체크리스트)

- [ ] **B-1. 학년도 관리 및 완전 복제 엔진 구현 (Bug 7 해결)**:
  - [ ] `academic_years` 상태 전이(ACTIVE, GRACE_PERIOD, CLOSED) 로직 개발
  - [ ] `copy-from` API 구현: 5대 영역, 8종 세부 항목, `rule_config`, 동적 급간 설정을 단일 트랜잭션으로 복제 (일회용 임시 항목 제외)
- [ ] **B-2. 공식 5대 영역 및 900점 만점 배점 비율 체계 구축**:
  - [ ] 직업기초능력(10%, 90점), 전문기술역량(30%, 270점), 인성/직업의식(20%, 180점), 인문학적 소양(20%, 180점), 외국어 능력(20%, 180점) 시드 데이터 및 검증 로직 수립
- [ ] **B-3. 학년·영역별 동적 등급(S/A/B) 급간 설정 엔진 구현**:
  - [ ] `area_grade_thresholds` 테이블 CRUD API 개발
  - [ ] 기존의 하드코딩된 등급 커트라인을 DB 동적 조회 방식으로 완전 전환
- [ ] **B-4. 8종 배점 엔진 (`rule_config`) 계산기 구현**:
  - [ ] `FIXED`, `TIERED_DECAY`, `LOOKUP_TABLE`, `HOURLY_ACCUMULATED`, `COUNT_BASED`, `WEIGHTED_SUM`, `PERCENTILE_RANK`, `MANUAL_RUBRIC` 8종 계산 모듈 구현
- [ ] **B-5. 단일 인증 집계 엔진 (`core/calculator.py` SSOT) 완성**:
  - [ ] 당해 학년도 영역별 등급 및 총점 산출 로직 일원화
  - [ ] 3년 누적 5개 영역 점수 집계, 봉사 85시간 충족, 순벌점 기준 검증(상점 대체)을 통합한 졸업 최종 사정 알고리즘 구현
- [ ] **B-6. 낙관적 락 `version` 동시성 제어 적용**:
  - [ ] `submissions` 테이블 `version` 컬럼 기반 UPDATE 쿼리 개편
  - [ ] `rowcount == 0` 시 `409 OPTIMISTIC_LOCK_CONFLICT` 반환 및 Lost Update 방어 테스트 작성
- [ ] **B-7. 공식 4단계 승인 워크플로우 상태 머신 구현**:
  - [ ] ①온라인입력 → ②확인평가(TEACHER_CONFIRMED) → ③인증위심의(COMMITTEE_APPROVED) → ④학교장수여(AWARDED) 상태 전이 및 권한 검증 구현
  - [ ] 보완 재제출(`resubmit`) 및 이의신청(`appeal`, `review-appeal`) 플로우 구현
- [ ] **B-8. 교사 임의 실적 등록, 일회용 임시 항목 및 엑셀 일괄 업로드 파서 구현**:
  - [ ] 교사 전체 대상 `direct`, `batch` API 개발 (학급 제한 없음, 부여 즉시 `status_code=3` 인정 완료)
  - [ ] 교사용 `criteria/items/temporary` 일회용 임시 항목 제작 및 부여 시 1회 소비(`is_consumed=TRUE`) 로직 구현
  - [ ] `excel` (`admin` 및 지정 교사 전용) 대량 엑셀 파싱 및 에러 CSV 티켓 발급 로직 구현
- [ ] **B-9. 3학년 1학기 월별 평가(3~7월) 집중 관리 모듈 구현**:
  - [ ] 3~7월 차수별 월별 평가 현황 조회 및 마감(`close`) API 개발
- [ ] **B-10. 교사 대시보드 및 학급 격리 학생 목록/상세 API 구현**:
  - [ ] 교사용 KPI 카드 지표 집계 쿼리 최적화
  - [ ] 정담임/부담임 학급 격리 강제 및 학생 상세 모달 데이터 연동


---

# 파트 C — 봉사시간 통합 · 상벌점(그린마일리지) · 알림 (Volunteer & Points)

## 1. 신규 봉사시간 통합 관리 아키텍처

부산소프트웨어마이스터고등학교 2026학년도 학교교육계획서 부록 6에 규정된 학생 봉사활동 운영 방침을 수용하기 위해 전용 도메인(`volunteer_plans`, `volunteer_records`)을 구축합니다.

### 1.1 3종 등록 경로 통합 모델
1. **학생 비포털 개인 봉사활동 신청 경로**:
   - `1365 자원봉사포털`, `VMS`, `DOVOL` 등 공인 연계 포털을 이용하지 않는 개인 계획 봉사활동은 반드시 **[사전 계획서 제출] → [담당 교사 사전 승인] → [봉사활동 실행] → [사후 확인서 및 결과 제출] → [교사 최종 심사 및 시간 확정]** 의 4단계 라이프사이클을 준수해야 합니다.
2. **교사 직접 및 단체 일괄 부여 경로**:
   - 교내 환경정화, 입학설명회 도우미, 교내 축제 지원 등 교사가 직접 지도·감독한 봉사활동은 교사가 개별 학생에게 직접 인정 부여(`POST /grant`)하거나, 학급/동아리 단체 학생들에게 일괄 부여(`POST /batch-grant`)합니다 (즉시 승인 완료).
3. **1365 및 NEIS Excel 일괄 업로드 경로**:
   - 나이스(NEIS) 또는 1365 포털에서 일괄 다운로드한 표준 엑셀 양식을 업로드하여 사전 파싱 검증(미리보기) 후 대량 실적으로 일괄 반영합니다.

---

## 2. 봉사시간 비즈니스 상한 및 정밀 검증 규칙

학교생활기록부 기재요령 및 2026 학교교육계획서에 따라 서버 측에서 다음 상한 조건을 정밀 검증합니다:

1. **재학 3년 누적 목표 기준**:
   - 졸업 필수 인증 기준: **3년 누적 85시간** (`인성/직업의식` 영역 평가 점수에 자동 반영).
2. **일일 인정 상한 검증 (`VOLUNTEER_DAILY_LIMIT_EXCEEDED`)**:
   - **평일 수업일**: 1일 기본 **최대 2시간** 인정 (정규 6교시 수업 기준).
     * 예외: 방학, 재량휴업일, 개교기념일 등 수업이 없는 날(`has_no_classes = TRUE`)이거나, 특별 사유서(`special_reason`)가 첨부된 경우 1일 **최대 8시간**까지 인정 가능.
   - **휴일 / 주말 / 공휴일**: 1일 **최대 8시간** 인정 (8시간 초과 신청 시 거부).
3. **교내 도우미 봉사 학기당 상한 검증 (`VOLUNTEER_ASSISTANT_SEMESTER_LIMIT_EXCEEDED`)**:
   - 급식 도우미, 방송 도우미, 도서관 도우미, 환경 도우미(`category = 'ASSISTANT'`) 활동은 **동일 학기(`year_id`, `semester`)당 합산 20시간 이내**만 인정. 20시간 초과 시 등록 거부.

---

## 3. 징계(선도) 봉사의 영구 배제 격리 원칙

초중등교육법 시행령 제31조 및 학교생활인권규정에 따라, 선도 처분 또는 징계 목적으로 수행한 봉사활동은 학생의 순수 봉사활동 실적으로 이중 인정될 수 없습니다:
- **격리 플래그 강제**:
  - `is_counted_as_volunteer = FALSE`
  - `is_disciplinary = TRUE`
- **집계 원천 배제**:
  - 학생 본인의 3년 누적 85시간 충족 계산, 생활기록부 전송 데이터, 마이스터 역량인증 점수 집계 쿼리(`SUM(approved_hours)`)에서 **완전 제외(0시간 반영)** 됩니다.
  - 해당 봉사 내역은 오직 '선도 이수 확인용'으로만 분리 관리됩니다 (`PNT-06` 벌점 상쇄 기능은 상점 대체 정책에 따라 폐지됨).

---

## 4. 상벌점/그린마일리지 관리 고도화

1. **학교 생활규정 마스터 연동 (`merit_rules`)**:
   - 교사가 임의로 점수를 입력하던 방식을 개선하여, 학교 생활규정 마스터 코드(`rule_code`)를 선택하면 고정 배점(`default_points`)이 자동 산정되도록 구현.
   - `occurred_at NOT NULL` 검증을 강제하여 소급 적용 시 발생 일자를 명확히 기록.
   - **상벌점 부여 (`POST /api/v2/points`)는 교사(`role == "teacher"`) 전용**이며, **수정/삭제는 원칙적으로 부여 교사 본인만 가능**(단, 부여 교사가 `is_deleted = TRUE`이거나 `teachers_id IS NULL`이면 `admin`으로 권한 이관).
2. **누적 벌점 10점/20점 단계별 알림 (Threshold Notification)**:
   - 교사가 벌점을 등록한 직후, 해당 학생의 당해 학년도 누적 벌점(`SUM(demerit)`)이 **10점 이상** 또는 **20점 이상** 임계치에 도달하면 시스템 알림 이벤트를 자동 생성. (벌점 상쇄 `OFFSET` 및 `PNT-06`은 상점으로 대체되어 폐지)
   - 알림 수신 대상: **기본 담당 학급 정담임/부담임 교사 자동 발송 + 관리자가 `teacher_delegated_permissions`(`DEMERIT_ALERT_RECEIVER`)로 추가 할당한 교사(예: 기숙사부)** (`admin` 미수신).
   - 교사 대시보드 경고 패널 및 실시간 SSE 스트림으로 즉시 통보.

---

## 5. 공통 알림 센터 (Notification Center)
- 사용자별 미확인 알림 건수 조회, 알림 목록 페이징, 단건 및 전체 읽음 처리 API를 제공하여 학생과 교사가 주요 상태 변경(심사 완료, 재제출 요청, 이의신청 접수, 벌점 경고)을 실시간으로 인지할 수 있도록 지원.

---

## 6. 파트 C 엔드포인트 상세 명세

### VOL-01~06 구현 계약 보충 (Part C / issue #10)

- 입력·응답의 정식 필드는 DB/OpenAPI와 동일한 `title`, `estimated_hours`입니다. PATCH에서만 기존 `activity_name`, `expected_hours`를 호환 입력으로 받으며, 응답은 정식 이름을 사용합니다.
- 성공 응답 DTO 전체 필드 및 필수 여부는 `openapi_v2.yaml`의 `PartCPlanView`, `PartCPlanList`, `PartCPlanDeleted`를 기준으로 합니다. 아래 JSON 예시는 일부 필드만 보여줍니다. 디스크 경로·원본 파일명·학생 이름은 응답하지 않습니다. `has_attachment`와 UUID 기반 논리 경로 `attachment_path`를 제공하며, 첨부는 기존 `POST /uploads/ticket`의 소유권 검사 및 60초 일회용 티켓으로만 다운로드합니다.
- POST는 `multipart/form-data`이며 미정의 필드(학생 ID·학년도·상태·심사자·파일 경로 포함)를 거부합니다. 파일은 기존 `core/storage.py`로만 검증·저장합니다. 실패한 생성의 파일은 코어 삭제 함수로 정리합니다. 첨부는 공통 업로드와 동일한 Redis 키로 10회/분·100회/일·500MB/일 쿼터를 소비합니다. 파일 저장·Zip/XLSX 파싱·Redis 처리는 DB 세션/트랜잭션/락이 없는 구간에서 수행합니다. SQL 실패·연도 변경·세션 폐기 시 파일 삭제 후 영수증 기반 Lua로 이 업로드의 바이트만 한 번 환급합니다. 영수증은 같은 일일 버킷과 동시에 만료되므로 새 날짜 사용량을 차감하지 않습니다. 횟수는 시도 횟수이므로 환급하지 않습니다. Redis 장애 시 Fail-Closed로 중단하며 환급 영수증은 해당 버킷 TTL 내에만 유효합니다.
- PATCH 수정/심사 JSON의 `version`, DELETE 쿼리의 `version`은 필수입니다. 갱신 시 버전을 증가시키고 오래된 버전은 `409 OPTIMISTIC_LOCK_CONFLICT`로 거부합니다.
- SUBMITTED/REJECTED 건만 수정·취소할 수 있습니다. 반려 건 수정은 SUBMITTED로 재제출되며 이전 심사 정보는 초기화됩니다. 심사는 SUBMITTED에서만 가능합니다. 승인되거나 실적이 연결된 건은 삭제할 수 없습니다(`409 CONFLICT`).
- 수정은 작성 학생만, 삭제는 작성 학생 또는 관리자만 가능합니다. 심사는 해당 학년도의 담당 정담임/부담임 또는 관리자만 가능합니다. 학생·교사의 목록과 상세에 소유권·학급 격리를 적용합니다.
- 생성·학생 수정은 ACTIVE 학년도에만 허용합니다. 새 계획서는 해당 학년도(3월 1일~다음 해 2월 말)의 재학 학생에게 생성합니다. 담당 교사·관리자는 ACTIVE/GRACE_PERIOD 계획서를 심사할 수 있습니다. 관리자는 CLOSED 학년도나 비재학 학생의 승인 전 계획서를 정리할 수 있지만 승인되거나 실적이 연결된 계획서는 삭제하지 못합니다. 그 외 비재학 학생의 데이터는 읽기 전용입니다. 응답 시각은 UTC DB 세션 값을 KST로 변환합니다.
- 예정 시간 계산은 양수 Decimal·0.5시간 단위로 유지하며 JSON 응답의 `estimated_hours`는 문자열이 아닌 number입니다. 단일 날짜는 평일 2h/주말 8h, 휴일·수업 없음·특별 사유가 있으면 8h 이내입니다. 다일 계획은 일별 상한의 합을 예정 시간의 상한으로 사용합니다. 교내 도우미는 INSCHOOL만 허용하고 한 계획의 예정 시간도 20h를 넘을 수 없습니다.
- 계획 승인은 실적 시간 확정이 아닙니다. 여러 실적을 합친 일일 상한·도우미 학기당 20h·징계 제외·85h 누적은 후속 VOL-07~23 실적 등록/승인 단계에서 검증해야 합니다.
- 여섯 경로는 계정별 전체 요청 60회/분 및 변경 20회/분 예산을 공유합니다. 초과 시 `429 RATE_LIMIT_EXCEEDED`이며 계획서 조회 및 감사 INSERT 전에 차단합니다. 허용된 민감 조회 감사는 샘플링/생략하지 않습니다.
- 목록의 count/page SQL은 학생·사용자 Soft Delete 필터와 실제 연도별 담임 EXISTS 조건을 같이 적용합니다. 행별 코어 조회를 반복하지 않으며 100건에도 서비스 SQL 4회(교사 선행 검사·count·page·audit)로 일정합니다. ACTIVE가 0건인 과도기에는 실제 GRACE_PERIOD/최신 연도 배정을 확인합니다.
- 일반교사는 계획서 또는 `student_id` 대상 조회 전에 `403 FORBIDDEN_CLASS_ACCESS`로 차단합니다. 허용 역할의 단건 요청에서 미존재·삭제·타인·타 학급은 동일한 `404 NOT_FOUND`입니다. 교사의 목록 필터는 접근 가능한 행만 반환하므로 타 학급/미존재 학생 모두 빈 목록입니다. 학생의 본인 외 목록 필터는 대상 조회 없이 동일한 403입니다.
- 변경은 연도→행위자/학생 학적/교사 배정→계획서 순으로 잠그고 코어 인가를 트랜잭션 안에서 다시 검증합니다. 첨부 처리 후에는 JWT·실시간 계정/역할·활성 연도를 재검증합니다.
- 감사 로그는 IP·요청 ID·메서드·학생/학년도 PK·상태/버전 및 변경 전후를 남기고 이름·학번·본문·원본 파일명은 저장하지 않습니다. 순수 관리자 심사는 교사 FK인 `reviewer_id`에 UUID를 넣지 않고, 같은 트랜잭션의 `system_audit_logs.actor_uuid`와 `details.reviewer_uuid`·대상 계획서 ID·판정·버전으로 DB 추적합니다. 별도 스키마/마이그레이션 변경은 없습니다.
- 조회와 변경 모두 감사 로그를 기록하며 변경과 동일 트랜잭션으로 묶습니다. 감사 기록 실패는 `500 INTERNAL_SERVER_ERROR`로 중단·롤백합니다. Redis 장애는 기존 인증 코어가 `503`으로 차단합니다.

### 통합 감사 후속 규약 (Part C / issue #35)

- `PlanGuardRoute`는 코어 `_require_access_credentials`로 DB/Redis 팩토리 획득 전에 Bearer/JWT 서명·만료를 검사합니다. 실시간 DB/Redis 검증으로 얻은 Actor는 `request.state`에 요청 단위로 보관하며 역할 검사는 코어에 위임합니다. 요청 간 인증 캐시는 사용하지 않습니다. 일반 조회/수정 및 파일 없는 계획 제출은 Actor DB 조회 1회이며 파일 업로드는 처리 후 세션 폐기 검증을 추가합니다.
- 단건 계획/실적 조회와 계획 심사는 ACTIVE 또는 GRACE_PERIOD의 유효한 담임 배정을 선행 확인한 뒤, 실제 리소스의 학년도·학급을 범위 SQL과 코어 행 인가로 검사합니다. 현재 ACTIVE에서는 일반교사여도 이전 GRACE_PERIOD 담당 학급은 접근 가능합니다. 기본 목록은 기존 현재 연도 규칙을 유지하고 과거 목록은 명시적 `year` 필터를 사용합니다.
- 트랜잭션 시작/rollback/autocommit 복구 실패 시 코어 연결 폐기 프리미티브를 사용합니다. 정리 오류가 원본 업무 예외 또는 취소를 덮어쓰지 않도록 하며 커밋 결과 불확실 시 첨부를 보존하는 규약은 유지합니다.
- 학생 `is_holiday/has_no_classes/special_reason`은 미승인 신청의 주장입니다. 미구현 VOL-13~17에서는 행 인가와 학생 FOR UPDATE 후 `validate_reviewed_record_budget`에 **교사가 확인한** `verified_*` 값과 인정 시간을 전달해야 합니다. 학생 저장 플래그를 자동 승인 근거로 넘기면 안 됩니다. 해당 함수의 기본 검증 값은 False/None이며 승인 상태/점수 쓰기를 수행하지 않습니다. 현 단계에 심사 API 연결이 완료된 것으로 간주하지 않습니다.
- 통합 테스트 DB 세션은 `+00:00`(UTC)로 통일하고 외부 응답 DTO의 KST 변환을 유지합니다.

### [VOL-01] 비포털 개인 봉사활동 사전 계획서 제출
- **Method & Path**: `POST /api/v2/volunteer/plans`
- **인가(RBAC)**: 학생 본인 (`role == "student"`)
- **Request Headers**: `Content-Type: multipart/form-data`
- **Form Parameters**:
  - `title` (string, 필수): 봉사활동명/목적 (1~200자)
  - `location_type` (string, 필수): `"INSCHOOL"` (교내) | `"OUTSCHOOL"` (교외)
  - `category` (string, 필수): `"GENERAL"` (일반) | `"ASSISTANT"` (교내도우미)
  - `organization` (string, 필수): 주관 기관/단체명
  - `start_date` (string, 필수): 시작일 (YYYY-MM-DD)
  - `end_date` (string, 필수): 종료일 (YYYY-MM-DD)
  - `estimated_hours` (number, 필수): 총 예정 시간 (0.5 단위)
  - `is_holiday` (boolean, 기본 false): 휴일/공휴일 여부
  - `has_no_classes` (boolean, 기본 false): 수업 없는 날 여부
  - `special_reason` (string, 선택): 평일 2시간 초과 인정 사유
  - `plan_content` (string, 필수): 활동 세부 계획 내용
  - `file` (binary, 선택): 계획서 서식 첨부 파일 (최대 50MB)
- **Response Body (`201 Created`)**:
  ```json
  {
    "status": 201,
    "code": "SUCCESS",
    "message": "봉사활동 사전 계획서가 제출되었습니다.",
    "data": {
      "plan_id": 101,
      "student_id": 101,
      "year_id": 2026,
      "title": "지역아동센터 소프트웨어 멘토링 봉사",
      "location_type": "OUTSCHOOL",
      "category": "GENERAL",
      "organization": "부산강서구아동복지센터",
      "start_date": "2026-05-10",
      "end_date": "2026-05-10",
      "estimated_hours": 4.0,
      "status": "SUBMITTED",
      "version": 1,
      "created_at": "2026-11-16T13:30:00+09:00"
    },
    "metadata": null,
    "status_code": 201,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VOLUNTEER_DAILY_LIMIT_EXCEEDED`: 평일 2시간 초과 사유 누락 또는 휴일 8시간 초과
  - `400 VALIDATION_ERROR`: 필수 파라미터 누락

---

### [VOL-02] 사전 계획서 목록 조회
- **Method & Path**: `GET /api/v2/volunteer/plans`
- **인가(RBAC)**: 학생 본인, 교사(`scope`), 관리자
- **Query Parameters**:
  - `scope`: string (선택, `"mine"` 기본 | `"all"`). `"mine"`은 담임 학급 격리, `"all"`은 전체 교사/관리자 전교생 조회(학생 요청 시 `403 FORBIDDEN`)
  - `student_id`: int (선택, 학생은 본인 ID 강제 바인딩)
  - `status`: string (선택, `"SUBMITTED"` | `"APPROVED"` | `"REJECTED"`)
  - `year`: int (선택)
  - `page`: int (기본 1), `size`: int (기본 20)
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "사전 계획서 목록을 성공적으로 조회했습니다.",
    "data": {
      "total": 3,
      "items": [
        {
          "plan_id": 12,
          "student_id": 101,
          "title": "동백섬 환경정화 및 생태보호",
          "organization": "해운대구 자원봉사센터",
          "start_date": "2026-05-15",
          "end_date": "2026-05-15",
          "estimated_hours": 4.0,
          "is_holiday": true,
          "status": "APPROVED",
          "created_at": "2026-05-01T09:00:00+09:00"
        }
      ]
    },
    "metadata": {
      "page": 1,
      "size": 20,
      "total_pages": 1
    },
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 토큰 미제출
  - `403 FORBIDDEN_CLASS_ACCESS`: 일반교사의 목록 접근 (타 학급/미존재 학생 필터는 빈 목록)
  - `503 SERVICE_UNAVAILABLE`: 조회 장애

### [VOL-03] 사전 계획서 단건 상세 조회
- **Method & Path**: `GET /api/v2/volunteer/plans/{plan_id}`
- **인가(RBAC)**: 작성 학생 본인, 담당 교사, 관리자
- **Path Parameters**:
  - `plan_id`: int (계획서 ID)
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "사전 계획서 상세 정보를 조회했습니다.",
    "data": {
      "plan_id": 12,
      "student_id": 101,
      "title": "동백섬 환경정화 및 생태보호",
      "organization": "해운대구 자원봉사센터",
      "start_date": "2026-05-15",
      "end_date": "2026-05-15",
      "estimated_hours": 4.0,
      "is_holiday": true,
      "plan_content": "해안가 쓰레기 수거 및 해양 생태계 보존 캠페인 참여",
      "status": "APPROVED",
      "review_comment": "휴일 상한(8시간) 규정 준수 확인되어 승인함",
      "reviewed_at": "2026-05-02T11:00:00+09:00"
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 미인증
  - `404 NOT_FOUND`: 미존재·삭제·타인·타 학급 계획서에 동일 응답
  - `404 NOT_FOUND`: 계획서 미존재
  - `503 SERVICE_UNAVAILABLE`: 서버 오류

### [VOL-04] 사전 계획서 수정
- **Method & Path**: `PATCH /api/v2/volunteer/plans/{plan_id}`
- **인가(RBAC)**: 학생 본인 (상태가 `"SUBMITTED"` 또는 `"REJECTED"`인 건에 한함)
- **Path Parameters**:
  - `plan_id`: int (계획서 ID)
- **Request Body JSON Schema**:
  ```json
  {
    "type": "object",
    "required": ["version"],
    "properties": {
      "version": { "type": "integer", "minimum": 1 },
      "title": { "type": "string" },
      "organization": { "type": "string" },
      "estimated_hours": { "type": "number" },
      "plan_content": { "type": "string" }
    }
  }
  ```
- **Request Body Example**:
  ```json
  {
    "version": 1,
    "title": "동백섬 및 송정해수욕장 환경정화",
    "estimated_hours": 4.0,
    "plan_content": "활동 구역 추가 및 세부 계획 보완"
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "사전 계획서가 성공적으로 수정되었습니다.",
    "data": {
      "plan_id": 12,
      "status": "SUBMITTED",
      "estimated_hours": 4.0,
      "updated_at": "2026-05-03T10:00:00+09:00"
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 이미 승인된 계획서 수정 시도
  - `401 UNAUTHORIZED`: 미인증
  - `404 NOT_FOUND`: 미존재·삭제·타인 계획서에 동일 응답
  - `404 NOT_FOUND`: 계획서 부재
  - `503 SERVICE_UNAVAILABLE`: 수정 처리 실패

### [VOL-05] 사전 계획서 취소/삭제
- **Method & Path**: `DELETE /api/v2/volunteer/plans/{plan_id}`
- **인가(RBAC)**: 학생 본인 (승인 전 상태에 한함), 관리자
- **Path Parameters**:
  - `plan_id`: int (계획서 ID)
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "사전 계획서가 취소/삭제되었습니다.",
    "data": {
      "plan_id": 12,
      "deleted": true
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 CONFLICT`: 이미 승인되었거나 확인서가 제출된 계획서의 삭제 시도
  - `401 UNAUTHORIZED`: 미인증
  - `404 NOT_FOUND`: 미존재·삭제·타인 계획서에 동일 응답
  - `404 NOT_FOUND`: 계획서 미존재
  - `503 SERVICE_UNAVAILABLE`: 서버 장애

### [VOL-06] 사전 계획서 심사 (승인/반려)
- **Method & Path**: `PATCH /api/v2/volunteer/plans/{plan_id}/review`
- **인가(RBAC)**: 담당 정담임/부담임(본인 학급), 관리자(`admin`)
- **Request Body Example**:
  ```json
  {
    "status": "APPROVED",
    "review_comment": "지역아동센터 IT 교육 봉사 사전 승인 완료",
    "version": 1
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "봉사 사전 계획서가 승인되었습니다.",
    "data": {
      "plan_id": 101,
      "status": "APPROVED",
      "reviewed_at": "2026-11-16T13:35:00+09:00",
      "version": 2
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `409 OPTIMISTIC_LOCK_CONFLICT`: 버전 충돌

---

### VOL-07~11 구현 계약 보충 (Part C / issue #18)

- 기준 DB 명칭을 응답에 사용합니다: `volunteer_id`(URL은 `{record_id}`), `title`, `applied_hours`, `activity_content`, `source`, `SUBMITTED`. 과거 예제의 `record_id/activity_name/hours/content/PENDING` 표기를 정리합니다. PATCH 입력은 `activity_name/hours/content` 별칭도 허용하며 목록 `status=PENDING`은 `SUBMITTED`로 변환합니다. 중복 별칭·미정의 필드는 거부합니다.
- POST는 multipart `title/location_type/category/organization/activity_date/applied_hours/activity_content/file` 필수입니다. 파일은 최대 50 MiB이며 DB 트랜잭션·커넥션 밖에서 공통 저장소로 검사·저장합니다. `ASSISTANT`는 INSCHOOL + `assistant_type`(MEAL/BROADCAST/LIBRARY/ENV)이 필수입니다. GENERAL은 assistant_type을 받지 않습니다.
- 비포털 개인 봉사는 본인·동일 학년도·APPROVED·미삭제 `plan_id`가 필수이고 활동일이 계획 기간 안이며 장소/카테고리가 일치해야 합니다. 계획서가 없으면 포털 확인서의 `confirmation_number`가 필수입니다. 번호 존재 검사는 진위 검증이 아니며, 증빙 진위와 신청 사유는 후속 VOL-13 교사 심사에서 확인합니다. 확인번호/원본 파일명은 응답·감사 로그에서 제외합니다.
- 학년도는 ACTIVE에서 서버가 결정하고 활동일은 해당 연도 3/1~다음 해 2월 말 범위여야 합니다. 학기는 3~8월=1학기, 9~2월=2학기로 서버 결정합니다. 생성 시 `student_id`, `registered_by_uuid`, `source=STUDENT`, `status=SUBMITTED`, `approved_hours=NULL`, `is_counted_as_volunteer=TRUE`, `is_disciplinary=FALSE`를 서버가 결정합니다.
- 일일 2h/예외·휴일 8h 및 교내 도우미 학기 20h 상한은 기존 미삭제 `SUBMITTED` 신청 시간과 `APPROVED` 인정 시간의 합산으로 검사합니다. REJECTED/CANCELLED/징계/비산입 건은 제외하고 수정 시 본인 행은 합산에서 제외합니다. 졸업 85h 확정 집계는 승인 실적만 SSOT 계산기가 처리하므로 신청 단계에서 점수를 확정하지 않습니다.
- 합산 경쟁을 막기 위해 연도 공유 잠금→행위자 확인→학생 FOR UPDATE→학적→연계 계획서/실적 순으로 짧게 잠급니다. 향후 VOL-13~17 실적 쓰기도 동일 학생 잠금 규약을 따라야 합니다.
- GET 목록은 student_id/status/source/year/semester/page/size 필터와 PageMetadata를 지원합니다. 학생 본인, 실제 연도별 담임/부담임 학급, 관리자 범위만 반환하며 삭제 학생/계정은 SQL에서 제외합니다. 일반교사는 대상 조회 전에 403, 타인·타 학급·미존재 단건은 동일한 404입니다. 목록은 행별 N+1 조회를 하지 않습니다.
- PATCH는 `version` 및 `title/organization/applied_hours/activity_content` 중 한 개 이상이 필요합니다. 본인 STUDENT 출처의 SUBMITTED/REJECTED 신청만 수정 가능하며 SUBMITTED로 재제출합니다. `file_path` 등 임의 파일 경로와 승인/출처/징계/소유권 필드 주입은 거부합니다. 파일 교체는 이번 범위에 포함하지 않습니다.
- DELETE는 `?version=` 필수입니다. 본인 미승인 신청 또는 관리자 정리만 허용하고 승인 건 삭제는 금지합니다. 상태 CANCELLED + is_deleted + version 증가를 같은 트랜잭션에서 처리합니다. 관리자는 종료 연도·비재학 학생의 미승인 기록도 정리할 수 있습니다. 감사 로그는 모든 허용 조회·변경에 필수이며 실패하면 롤백합니다.
- 두 봉사 도메인은 계정별 60회/분·변경 20회/분 예산을 공유하고 파싱/검증 전 적용합니다. 업로드 시도/바이트 쿼터, 실패 시 영수증 기반 환급, 커밋 결과 불확실 시 파일 보존도 공통입니다. 파일 다운로드는 기존 `/api/v2/uploads/ticket`의 코어 소유권 검사 및 일회용 티켓을 사용합니다.

### [VOL-07] 확인서 제출
`POST /api/v2/volunteer/records` — 학생, multipart DTO `PartCRecordCreate`, 201 `SrFormat[RecordView]`.

### [VOL-08] 실적 목록
`GET /api/v2/volunteer/records` — 학생/교사(`scope="mine"|"all"`, 학생 `scope="all"`은 `403`)/관리자, 200 `SrFormat[RecordList]`.

### [VOL-09] 실적 상세
`GET /api/v2/volunteer/records/{record_id}` — 소유권/학급 인가, 200 `SrFormat[RecordView]`.

### [VOL-10] 실적 수정
`PATCH /api/v2/volunteer/records/{record_id}` — 신청 학생, JSON `PartCRecordUpdate`, 200 `SrFormat[RecordView]`.

### [VOL-11] 실적 소프트 삭제
`DELETE /api/v2/volunteer/records/{record_id}?version=1` — 신청 학생/관리자, 200 `SrFormat[RecordDeleted]`.

오류는 표준 8필드 봉투를 사용합니다: 검증·상한·계획서 상태 400, 미인증 401, 역할/학적 403, 단건 비공개/미존재 404, 버전 충돌 409, 요청 제한 429, Redis 장애 503, 감사/내부 오류 500. 상세 요청/응답 스키마는 동기화된 `openapi_v2.yaml`의 PartCRecord DTO를 따릅니다.

---

### 봉사 심사·부여 / 알림 센터 구현 보충 (issue #37, 1차)

- VOL-12/13/14/15/21과 NOTI-01/03/04를 구현합니다. NOTI-02는 기존 Part A `/notifications/unread-count`를 재사용합니다. 공개 명세의 실제 DTO는 openapi_v2.yaml PartC 스키마를 따릅니다.
- 심사는 SUBMITTED 본인 학급 기록에 대해 ACTIVE/GRACE_PERIOD에서만 가능합니다. APPROVED는 인정 시간과 교사 확인 `verified_is_holiday/verified_has_no_classes/verified_special_reason`을 받아 상한을 다시 검사하고 확인 값을 저장합니다. 학생이 신청한 예외 플래그만으로 8시간을 인정하지 않습니다. REJECTED는 인정 시간 없이 의견이 필수이며 학생 신청 값은 보완/재제출을 위해 보존합니다. status/시간/version 변경과 수신 알림/감사를 같은 트랜잭션으로 처리합니다. 응답은 RecordReviewView(기존 RecordView + student_cumulative_hours)입니다.
- 직접 부여는 교사/관리자가 교내 활동을 확인하고 등록하는 API입니다. GENERAL/ASSISTANT만 허용하고 도우미는 assistant_type 필수입니다. 학생 ID와 인정 시간은 교사 DTO의 의도된 입력이며 role/source/status/reviewer/징계 플래그 등은 서버가 결정합니다. 학생은 해당 역할 가드를 통과하지 못합니다. 교사 확인 예외의 입력 이름은 위 verified_*입니다.
- batch-grant는 고유 학생 ID 최대 100명, ID 오름차순 잠금, **전체 원자 반영**입니다. 한 학생의 인가/상한/감사라도 실패하면 전부 롤백합니다. 실패 건을 성공 응답으로 건너뛰지 않습니다. 성공 응답 BatchGrantView에 전체 건수/성공 건수와 records를 반환합니다.
- 징계 봉사는 담당 담임/부담임 또는 관리자만 등록합니다. source=TEACHER, APPROVED, is_disciplinary=TRUE, is_counted_as_volunteer=FALSE를 서버에서 강제합니다. 85시간/인증 점수와 일반 봉사 시간 상한에 섞지 않습니다. 시간은 0.5 단위, 1일 8시간 이하입니다.
- CLOSED는 배정된 교사의 명시적 연도 목록/단건 읽기를 일관되게 허용하고 심사·직접 부여·학생 수정은 계속 차단합니다. 집계의 special_reason은 strip 후 유효성을 판단합니다.
- 알림 목록과 읽음 처리는 관리자도 recipient_uuid=현재 Actor.uuid 범위만 사용합니다. 다른 수신자/미존재 알림은 같은 404이며 단건 읽음은 멱등적입니다. 활동 본문/사유를 알림에 복사하지 않고 대상 PK와 일반 안내 메시지만 기록합니다. 허용 목록/읽음은 감사하며 감사 실패 시 읽음 변경도 롤백합니다. 미확인 수의 공통 Part A API는 기존 정책을 유지합니다.

### [VOL-12] 봉사 증빙 확인서 다운로드 티켓 발급
- **Method & Path**: `POST /api/v2/volunteer/records/{record_id}/download-ticket`
- **인가(RBAC)**: 학생 본인, 담당 교사, 관리자
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "봉사 확인서 다운로드 티켓이 발급되었습니다.",
    "data": {
      "ticket": "ticket_vol_4a8b1c2d3e",
      "download_url": "/uploads/volunteer/2026/11/confirm_301.pdf?ticket=ticket_vol_4a8b1c2d3e",
      "expires_in": 60
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 요청 파라미터 유효성 검증 실패 또는 필수 값 누락
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 관리자 전용 권한 필요
  - `404 NOT_FOUND`: 요청한 대상 리소스가 존재하지 않음
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [VOL-13] 봉사활동 확인서 심사 (승인/시간조정/반려)
- **Method & Path**: `PATCH /api/v2/volunteer/records/{record_id}/review`
- **인가(RBAC)**: 담당 정담임/부담임(본인 학급), 관리자(`admin`)
- **Request Body Example**:
  ```json
  {
    "status": "APPROVED",
    "approved_hours": 4.0,
    "review_comment": "기관 발행 확인서 대조 완료 및 시간 승인",
    "version": 1
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "봉사활동 확인서 심사가 완료되었습니다.",
    "data": {
      "volunteer_id": 301,
      "status": "APPROVED",
      "approved_hours": 4.0,
      "student_cumulative_hours": 36.5,
      "version": 2
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VOLUNTEER_DAILY_LIMIT_EXCEEDED`: 교사가 조정한 시간이 일일 상한 초과
  - `409 OPTIMISTIC_LOCK_CONFLICT`: 버전 불일치

---

### [VOL-14] 교사 직접 단일 학생 봉사시간 부여
- **Method & Path**: `POST /api/v2/volunteer/records/grant`
- **인가(RBAC)**: 모든 교사 및 관리자
- **BE-4c 확장 (`location_type`)**: `"INSCHOOL"` 또는 `"OUTSCHOOL"` 허용 (기본 `"INSCHOOL"`). 단, `category == "ASSISTANT"`인 도우미 활동은 `"INSCHOOL"`만 허용되며 `"OUTSCHOOL"` 지정 시 검증 에러(`"도우미 활동은 교내 봉사만 가능합니다."`)를 반환합니다.
- **Request Body Example**:
  ```json
  {
    "student_id": 101,
    "title": "교내 소프트웨어 경진대회 행사진행 도우미",
    "location_type": "INSCHOOL",
    "category": "GENERAL",
    "organization": "부산소프트웨어마이스터고",
    "activity_date": "2026-11-14",
    "approved_hours": 3.0,
    "activity_content": "행사장 안내 및 노트북 세팅 지원"
  }
  ```
- **Response Body (`201 Created`)**:
  ```json
  {
    "status": 201,
    "code": "SUCCESS",
    "message": "봉사시간이 직접 부여되었습니다.",
    "data": {
      "volunteer_id": 302,
      "student_id": 101,
      "approved_hours": 3.0,
      "status": "APPROVED",
      "input_source": "TEACHER_DIRECT",
      "is_counted_as_volunteer": true
    },
    "metadata": null,
    "status_code": 201,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 요청 파라미터 유효성 검증 실패 또는 필수 값 누락
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 관리자 전용 권한 필요
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [VOL-15] 교사 다중 학생 일괄 봉사시간 부여
- **Method & Path**: `POST /api/v2/volunteer/records/batch-grant`
- **인가(RBAC)**: 교사 및 관리자
- **BE-4c 확장 (`location_type`)**: `"INSCHOOL"` 또는 `"OUTSCHOOL"` 허용 (기본 `"INSCHOOL"`). `category == "ASSISTANT"`는 `"INSCHOOL"`만 허용됩니다.
- **Request Body Example**:
  ```json
  {
    "student_ids": [101, 102, 103],
    "title": "교내 환경정화 봉사활동",
    "location_type": "INSCHOOL",
    "category": "GENERAL",
    "organization": "부산소프트웨어마이스터고",
    "activity_date": "2026-11-15",
    "approved_hours": 2.0,
    "activity_content": "실습실 및 교사 주변 환경정화"
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "단체 봉사시간이 일괄 부여되었습니다.",
    "data": {
      "total_count": 3,
      "success_count": 3,
      "failure_count": 0,
      "failures": []
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 요청 파라미터 유효성 검증 실패 또는 필수 값 누락
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 관리자 전용 권한 필요
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [VOL-16] 1365 및 NEIS Excel 일괄 업로드 미리보기 및 검증
- **Method & Path**: `POST /api/v2/volunteer/records/upload-excel`
- **인가(RBAC)**: 관리자 및 EXCEL_UPLOAD 위임 교사
- **NEIS `학교생활기록부 봉사활동상황` 자동 감지**:
  - 표준 6~9열 템플릿(`max_rows=501, max_cols=9`)과 100% 하위호환을 유지하며, NEIS 학교생활기록부 양식(`max_rows=2000, max_cols=15, max_total_cells=30000`)을 자동 감지합니다.
  - 반복 헤더(내부 공백 무시)·학급 배너(`grade`, `class_no`)·빈 학생 행/페이지 푸터 건너뛰기·연속 행 carry-forward·단일/기간 일자(`2026.05.05.`, `2026.03.03. - 2026.07.15.`)·`(학교)`→`INSCHOOL`/`(개인)`→`OUTSCHOOL`·`¸`→`, ` 정규화를 지원합니다.
  - 기간 행(`is_range=True`)은 `approved_hours <= span_days * 8` 상한 검증 및 `NEIS 공식 기간(start~end)` 기록을 적용하며, 결정적 SHA-256 키(`NEIS-<40 hex>`)로 중복 재업로드를 차단합니다.
- **Request Headers**: `Content-Type: multipart/form-data`
- **Form Parameters**:
  - `file`: binary (.xlsx)
  - `source_type`: string (`"1365"` | `"NEIS"`)
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "봉사활동 Excel 검증이 완료되었습니다.",
    "data": {
      "preview_token": "prev_vol_token_9a8b1c2",
      "total_rows": 50,
      "valid_rows_count": 48,
      "error_rows_count": 2,
      "errors": [
        { "row": 12, "student_number": 2199, "reason": "해당 학번의 학생을 찾을 수 없습니다." },
        { "row": 35, "student_number": 2105, "reason": "일일 인정 상한(8시간)을 초과한 10시간이 기재되었습니다." }
      ]
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 요청 파라미터 유효성 검증 실패 또는 필수 값 누락
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 교사 또는 관리자 권한 필요
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [VOL-17] 1365 및 NEIS Excel 최종 일괄 반영
- **Method & Path**: `POST /api/v2/volunteer/records/upload-excel/confirm`
- **인가(RBAC)**: 관리자 및 EXCEL_UPLOAD 위임 교사
- **Request Body Example**:
  ```json
  {
    "preview_token": "prev_vol_token_9a8b1c2",
    "skip_errors": true
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "봉사활동 데이터 48건이 최종 일괄 반영되었습니다.",
    "data": { "applied_count": 48 },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 요청 파라미터 유효성 검증 실패 또는 필수 값 누락
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 교사 또는 관리자 권한 필요
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [VOL-18] 학생 본인 3년 누적 85시간 게이지 통계 조회
- **Method & Path**: `GET /api/v2/volunteer/stats/me`
- **인가(RBAC)**: 학생 본인 (`role == "student"`)
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "봉사시간 통계를 조회했습니다.",
    "data": {
      "student_id": 101,
      "goal_hours": 85.0,
      "cumulative_hours": 36.5,
      "achievement_percentage": 42.9,
      "is_satisfied": false,
      "hours_needed": 48.5,
      "by_source": {
        "portal_1365": 16.0,
        "school_direct": 12.5,
        "individual_approved": 8.0
      },
      "by_semester": [
        { "year": 2025, "semester": 1, "hours": 10.0 },
        { "year": 2025, "semester": 2, "hours": 12.0 },
        { "year": 2026, "semester": 1, "hours": 14.5 }
      ]
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 리소스 접근 권한 부족 또는 타인 리소스 IDOR 차단
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [VOL-19] 교사용 특정 학생 봉사 상세 통계 조회
- **Method & Path**: `GET /api/v2/volunteer/stats/students/{student_id}`
- **인가(RBAC)**: 교사 (담당 학급 격리), 관리자
- **Path Parameters**:
  - `student_id`: int (학생 ID)
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "학생 봉사 상세 통계를 조회했습니다.",
    "data": {
      "student_id": 101,
      "cumulative_hours": 72.0,
      "target_hours": 85.0,
      "fulfillment_rate": 84.71,
      "is_85h_fulfilled": false,
      "hours_by_year": {
        "2025": 38.0,
        "2026": 34.0
      },
      "semester_assistant_hours": 12.0,
      "disciplinary_hours": 6.0
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN_CLASS_ACCESS`: 담당 학급 외 학생 통계 조회 차단
  - `404 NOT_FOUND`: 학생 부재
  - `503 SERVICE_UNAVAILABLE`: 통계 계산 장애

### [VOL-20] 교사용 담당 학생 봉사 통계 요약표 (85h 미달 필터)
- **Method & Path**: `GET /api/v2/volunteer/stats/summary`
- **인가(RBAC)**: 교사 및 관리자
- **Query Parameters**:
  - `grade`: int, `class_no`: int
  - `unmet_only`: bool (선택, 기본 false)
  - `page`: int, `size`: int
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "학생 봉사 통계 요약표를 조회했습니다.",
    "data": [
      {
        "student_id": 101,
        "name": "홍길동",
        "student_number": 2105,
        "cumulative_hours": 36.5,
        "is_satisfied": false,
        "hours_needed": 48.5
      }
    ],
    "metadata": { "page": 1, "size": 20, "total_elements": 1, "total_pages": 1 },
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 관리자 전용 권한 필요
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [VOL-21] 징계(선도) 봉사활동 등록 (졸업 실적 제외)
- **Method & Path**: `POST /api/v2/volunteer/penalty-offset`
- **인가(RBAC)**: 담당 정담임/부담임(본인 학급), 관리자(`admin`)
- **Request Body Example**:
  ```json
  {
    "student_id": 101,
    "volunteer_hours": 5.0,
    "activity_date": "2026-11-16",
    "reason": "선도위원회 처분에 따른 교내 징계(선도) 봉사활동 5시간 이수 완료"
  }
  ```
- **Response Body (`201 Created`)**:
  ```json
  {
    "status": 201,
    "code": "SUCCESS",
    "message": "징계(선도) 봉사활동이 등록되었습니다. (졸업 85시간 실적에서 완전 제외됨)",
    "data": {
      "volunteer_id": 303,
      "student_id": 101,
      "approved_hours": 5.0,
      "is_counted_as_volunteer": false,
      "is_disciplinary": true
    },
    "metadata": null,
    "status_code": 201,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 요청 파라미터 유효성 검증 실패 또는 필수 값 누락
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 권한 부족
  - `403 FORBIDDEN_CLASS_ACCESS`: 타 학급 담임의 접근 차단
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [VOL-21-A] 징계(선도) 봉사활동 일괄 등록 (졸업 실적 제외) (BE-4b)
- **Method & Path**: `POST /api/v2/volunteer/penalty-offset/batch`
- **인가(RBAC)**: 담당 정담임/부담임(본인 학급 범위), 관리자(`admin`)
- **트랜잭션 정책**: 중복 없는 `student_ids`(1~100명)를 정렬하여 `FOR UPDATE` 잠금 후 단일 원자 트랜잭션으로 일괄 등록합니다. 한 명이라도 검증/권한 실패 시 전체 롤백됩니다.
- **Request Body Example**:
  ```json
  {
    "student_ids": [101, 102],
    "volunteer_hours": 5.0,
    "activity_date": "2026-11-16",
    "reason": "선도위원회 처분에 따른 교내 징계(선도) 봉사활동 5시간 이수 완료"
  }
  ```
- **Response Body (`201 Created`)**:
  ```json
  {
    "status": 201,
    "code": "SUCCESS",
    "message": "징계(선도) 봉사활동이 일괄 등록되었습니다.",
    "data": {
      "total_count": 2,
      "success_count": 2,
      "failure_count": 0,
      "records": [
        {
          "volunteer_id": 303,
          "student_id": 101,
          "approved_hours": 5.0,
          "is_counted_as_volunteer": false,
          "is_disciplinary": true
        }
      ]
    },
    "metadata": null,
    "status_code": 201,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 중복 `student_ids`, 1~100 범위 초과, `volunteer_hours > 8` 또는 필수 값 누락
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN`: 권한 부족
  - `403 FORBIDDEN_CLASS_ACCESS`: 타 학급 담임의 접근 차단
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 장애

---


### [VOL-22] 봉사 환산 기준 및 상한 규칙 조회
- **Method & Path**: `GET /api/v2/volunteer/criteria`
- **인가(RBAC)**: 로그인 사용자 전원
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "봉사시간 기준 설정을 조회했습니다.",
    "data": {
      "graduation_goal_hours": 85.0,
      "weekday_daily_cap_hours": 2.0,
      "weekday_max_special_cap_hours": 8.0,
      "holiday_daily_cap_hours": 8.0,
      "assistant_semester_cap_hours": 20.0
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 리소스 접근 권한 부족 또는 타인 리소스 IDOR 차단
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [VOL-23] 관리자 봉사 기준 및 상한 규칙 설정
- **Method & Path**: `PUT /api/v2/volunteer/criteria`
- **인가(RBAC)**: 관리자 전용 (`role == "admin"`)
- **Request Body JSON Schema**:
  ```json
  {
    "type": "object",
    "properties": {
      "year": { "type": "integer" },
      "total_target_hours": { "type": "number", "minimum": 0.5, "maximum": 999.5, "multipleOf": 0.5, "default": 85, "description": "3년 누적 졸업 목표 시간 (0.5~999.5, 0.5h 단위, 기본 85시간; DB/응답 필드명 graduation_goal_hours, 마이그레이션 0010_volunteer_goal_hours)" },
      "weekday_max_hours": { "type": "number", "description": "평일 기본 상한 (기본 2시간)" },
      "weekday_reason_max_hours": { "type": "number", "description": "평일 사유제출 상한 (최대 8시간)" },
      "holiday_max_hours": { "type": "number", "description": "휴일 상한 (최대 8시간)" },
      "semester_assistant_max_hours": { "type": "number", "description": "교내 도우미 학기당 상한 (최대 20시간)" }
    },
    "required": ["year"]
  }
  ```
- **Request Body Example**:
  ```json
  {
    "year": 2026,
    "total_target_hours": 85.0,
    "weekday_max_hours": 2.0,
    "weekday_reason_max_hours": 8.0,
    "holiday_max_hours": 8.0,
    "semester_assistant_max_hours": 20.0
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "봉사활동 기준 및 상한 규칙이 성공적으로 갱신되었습니다.",
    "data": {
      "year": 2026,
      "total_target_hours": 85.0,
      "weekday_max_hours": 2.0,
      "holiday_max_hours": 8.0,
      "semester_assistant_max_hours": 20.0,
      "updated_at": "2026-11-16T14:30:00+09:00"
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 유효하지 않은 시간 상한 값 (음수 등)
  - `401 UNAUTHORIZED`: 토큰 미제출
  - `403 FORBIDDEN`: 관리자 전용
  - `503 SERVICE_UNAVAILABLE`: 규칙 저장 실패

### [PNT-01] 학교 생활규정 상벌점 마스터 목록 조회
- **Method & Path**: `GET /api/v2/merit/rules`
- **인가(RBAC)**: 로그인 사용자 전원 (학생, 교사, 관리자)
- **Query Parameters**:
  - `type`: string (선택, `"MERIT"` | `"DEMERIT"`)
  - `is_active`: bool (선택, 기본 true)
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "생활규정 상벌점 규칙 목록을 조회했습니다.",
    "data": [
      {
        "id": 1,
        "code": "MR-01",
        "name": "교내 환경정화 활동 우수",
        "type": "MERIT",
        "points": 2.0,
        "description": "교내 환경정화 자발적 참여",
        "is_active": true
      },
      {
        "id": 5,
        "code": "DM-03",
        "name": "기숙사 소등시간 미준수",
        "type": "DEMERIT",
        "points": -2.0,
        "description": "기숙사 야간 점호 및 소등 규정 위반",
        "is_active": true
      }
    ],
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 미인증
  - `503 SERVICE_UNAVAILABLE`: 조회 실패

---

### [PNT-01-A] 학교 생활규정 상벌점 항목 추가 (관리자)
- **Method & Path**: `POST /api/v2/merit/rules`
- **인가(RBAC)**: 관리자 전용 (`role == "admin"`)
- **Request Body JSON Schema**:
  ```json
  {
    "type": "object",
    "properties": {
      "code": { "type": "string", "description": "규칙 코드 (예: MR-05, DM-08)" },
      "name": { "type": "string", "description": "규정 항목명" },
      "type": { "type": "string", "enum": ["MERIT", "DEMERIT"] },
      "points": { "type": "number", "description": "상점은 양수, 벌점은 음수" },
      "description": { "type": "string" },
      "is_active": { "type": "boolean", "default": true }
    },
    "required": ["code", "name", "type", "points"]
  }
  ```
- **Request Body Example**:
  ```json
  {
    "code": "MR-05",
    "name": "전공 자격증 조기 취득 우수자",
    "type": "MERIT",
    "points": 3.0,
    "description": "학년 권장 자격증 조기 취득 격려 상점",
    "is_active": true
  }
  ```
- **Response Body (`201 Created`)**:
  ```json
  {
    "status": 201,
    "code": "SUCCESS",
    "message": "생활규정 규칙이 성공적으로 등록되었습니다.",
    "data": {
      "id": 15,
      "code": "MR-05",
      "name": "전공 자격증 조기 취득 우수자",
      "type": "MERIT",
      "points": 3.0,
      "is_active": true
    },
    "metadata": null,
    "status_code": 201,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 INVALID_POINT_SIGN`: 상점인데 음수이거나 벌점인데 양수인 부호 모순
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN`: 관리자 전용
  - `409 CONFLICT`: 중복된 규칙 코드
  - `503 SERVICE_UNAVAILABLE`: 등록 장애

---

### [PNT-01-B] 학교 생활규정 상벌점 항목 수정 (관리자)
- **Method & Path**: `PUT /api/v2/merit/rules/{id}`
- **인가(RBAC)**: 관리자 전용
- **Path Parameters**:
  - `id`: int (생활규정 규칙 ID)
- **Request Body JSON Schema**:
  ```json
  {
    "type": "object",
    "properties": {
      "name": { "type": "string" },
      "type": { "type": "string", "enum": ["MERIT", "DEMERIT"] },
      "points": { "type": "number" },
      "description": { "type": "string" },
      "is_active": { "type": "boolean" }
    }
  }
  ```
- **Request Body Example**:
  ```json
  {
    "name": "실습실 안전수칙 위반 (개정)",
    "type": "DEMERIT",
    "points": -4.0,
    "description": "실습실 안전 보호구 미착용 2회 이상 적발",
    "is_active": true
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "생활규정 규칙이 수정되었습니다.",
    "data": {
      "id": 5,
      "name": "실습실 안전수칙 위반 (개정)",
      "points": -4.0,
      "is_active": true
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 INVALID_POINT_SIGN`: 부호 모순
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN`: 관리자 권한 필요
  - `404 NOT_FOUND`: 규칙 ID 미존재
  - `503 SERVICE_UNAVAILABLE`: 수정 장애

---

### [PNT-01-C] 학교 생활규정 상벌점 항목 삭제 (관리자)
- **Method & Path**: `DELETE /api/v2/merit/rules/{id}`
- **인가(RBAC)**: 관리자 전용
- **Path Parameters**:
  - `id`: int (생활규정 규칙 ID)
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "생활규정 규칙이 비활성화(삭제)되었습니다.",
    "data": {
      "id": 5,
      "is_active": false
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN`: 관리자 전용
  - `404 NOT_FOUND`: 규칙 부재
  - `503 SERVICE_UNAVAILABLE`: 삭제 실패

### [PNT-02] 학교 생활규정 연동 상벌점 부여
- **Method & Path**: `POST /api/v2/points`
- **인가(RBAC)**: 교사 전체(교과/비담임·타학급 포함) 및 관리자 (`role in ("teacher", "admin")`). 관리자 부여 건은 `teachers_id = NULL`로 기록됩니다. (수정/삭제는 기존 소유자 규칙 유지: 부여 교사 본인, 또는 관리자 부여 건/삭제 교사 건에 한해 관리자)
- **Request Body Example**:
  ```json
  {
    "student_id": 101,
    "rule_code": "DM-05",
    "reason": "소프트웨어 실습실 안전수칙 위반 (안전모 미착용)",
    "occurred_at": "2026-11-16",
    "related_area": "인성/직업의식"
  }
  ```
- **Response Body (`201 Created`)**:
  ```json
  {
    "status": 201,
    "code": "SUCCESS",
    "message": "상벌점이 등록되었습니다.",
    "data": {
      "merits_point_id": 205,
      "student_id": 101,
      "type": "DEMERIT",
      "points": -3.0,
      "occurred_at": "2026-11-16",
      "threshold_alert_triggered": true,
      "current_net_demerit": 11.0,
      "alert_level": 10
    },
    "metadata": null,
    "status_code": 201,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 INVALID_POINT_SIGN`: 상벌점 유형과 부호 불일치
  - `404 NOT_FOUND`: 존재하지 않는 생활규정 코드

---

### [PNT-02-A] 다중 학생 상벌점 일괄 부여 (BE-4a)
- **Method & Path**: `POST /api/v2/points/batch`
- **인가(RBAC)**: 교사 전체(교과/비담임·타학급 포함) 및 관리자 (`role in ("teacher", "admin")`). 관리자 부여 건은 `teachers_id = NULL`로 기록됩니다.
- **트랜잭션 정책**: 중복 없는 `student_ids`(1~100명)를 정렬하여 `FOR UPDATE` 잠금 후 단일 원자 트랜잭션으로 상벌점/로그/감사/임계치 알림을 일괄 반영합니다. 한 명이라도 검증 실패 시 전체 롤백됩니다.
- **Request Body Example**:
  ```json
  {
    "student_ids": [101, 102],
    "rule_code": "DM-05",
    "reason": "소프트웨어 실습실 안전수칙 위반",
    "occurred_at": "2026-11-16",
    "related_area": "인성/직업의식"
  }
  ```
- **Response Body (`201 Created`)**:
  ```json
  {
    "status": 201,
    "code": "SUCCESS",
    "message": "상벌점이 일괄 등록되었습니다.",
    "data": {
      "total_count": 2,
      "success_count": 2,
      "items": []
    },
    "metadata": null,
    "status_code": 201,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 중복 `student_ids`, 1~100 범위 초과, 미래 일자(`occurred_at > kst_today()`)
  - `403 FORBIDDEN`: 교사 권한 부재 또는 접근 불가 학생 포함
  - `404 NOT_FOUND`: 존재하지 않는 생활규정 코드 또는 학생

---

### [PNT-03] 상벌점 내역 목록 페이징 조회
- **Method & Path**: `GET /api/v2/points`
- **인가(RBAC)**: 학생 본인, 담당 정담임/부담임(학급 격리 강제), 일반교사(본인이 부여한 내역), 관리자(`admin`)
- **Query Parameters**:
  - `student_id`: int (선택)
  - `grade`: int (선택, `1..3` — 학생 요청 시 무시)
  - `class_no`: int (선택, `1..99` — 학생 요청 시 무시)
  - `type`: string (선택, `"MERIT"`, `"DEMERIT"`)
  - `year`: int (선택)
  - `page`: int (기본 1), `size`: int (기본 20)
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "상벌점 내역 목록을 성공적으로 조회했습니다.",
    "data": {
      "total": 6,
      "items": [
        {
          "point_id": 88,
          "student_id": 101,
          "rule_name": "기숙사 점호 시간 준수 우수",
          "type": "MERIT",
          "points": 1.0,
          "occurred_at": "2026-04-15",
          "assigned_by_name": "김담임",
          "reason": "1학기 기숙사 모범 호실"
        }
      ]
    },
    "metadata": {
      "page": 1,
      "size": 20,
      "total_pages": 1
    },
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN_CLASS_ACCESS`: 일반 담임의 타 학급 상벌점 접근 차단
  - `503 SERVICE_UNAVAILABLE`: 조회 실패

### [PNT-04] 상벌점 내역 수정
- **Method & Path**: `PATCH /api/v2/points/{point_id}`
- **인가(RBAC)**: 부여 교사 본인 전용 (단, 부여 교사가 `is_deleted = TRUE`이거나 `teachers_id IS NULL`인 경우에 한해 `admin`으로 권한 이관)
- 생성·조회 응답의 최신 `version`이 필요합니다. 충돌 시 409를 반환합니다. 발생일은 한국 시간 기준 오늘까지이며 점수는 같은 학년도에 활성화된 원 규정의 부호와 기본 배점 절댓값을 지켜야 합니다.
- **Path Parameters**:
  - `point_id`: int (상벌점 내역 ID)
- **Request Body JSON Schema**:
  ```json
  {
    "type": "object",
    "required": ["version"],
    "properties": {
      "version": { "type": "integer", "minimum": 1 },
      "points": { "type": "number" },
      "reason": { "type": "string" },
      "occurred_at": { "type": "string", "format": "date" }
    }
  }
  ```
- **Request Body Example**:
  ```json
  {
    "version": 1,
    "points": 2.0,
    "reason": "사유 추가 확인에 따른 1점 추가 정정",
    "occurred_at": "2026-04-15"
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "상벌점 내역이 수정되었습니다.",
    "data": {
      "point_id": 88,
      "version": 2,
      "points": 2.0,
      "updated_at": "2026-04-16T10:00:00+09:00"
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 INVALID_POINT_SIGN`: 부호 모순
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN`: 지원하지 않는 역할 또는 관리자 이관 요건 미충족
  - `404 NOT_FOUND`: 다른 교사가 부여한 내역을 교사가 요청했거나 내역 부재
  - `409 OPTIMISTIC_LOCK_CONFLICT`: 최신 버전을 조회한 후 다시 요청
  - `503 SERVICE_UNAVAILABLE`: 수정 실패

### [PNT-05] 상벌점 내역 삭제 (Soft Delete)
- **Method & Path**: `DELETE /api/v2/points/{point_id}`
- **인가(RBAC)**: 부여 교사 본인 전용 (단, 부여 교사가 `is_deleted = TRUE`이거나 `teachers_id IS NULL`인 경우에 한해 `admin`으로 권한 이관)
- **Path Parameters**:
  - `point_id`: int (상벌점 내역 ID)
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "상벌점 내역이 성공적으로 취소(삭제)되었습니다.",
    "data": {
      "point_id": 88,
      "deleted": true
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN`: 권한 없음
  - `404 NOT_FOUND`: 다른 교사가 부여한 내역을 교사가 요청했거나 내역 부재
  - `503 SERVICE_UNAVAILABLE`: 삭제 실패

### [PNT-07] 벌점 10점/20점 단계 알림 패널 조회
- **Method & Path**: `GET /api/v2/points/notifications/threshold`
- **인가(RBAC)**: 정담임/부담임은 본인 학급, 관리자는 전체 또는 grade/class_no 조건에 맞는 학급, DEMERIT_ALERT_RECEIVER 위임 교사는 해당 단계에 본인이 알림을 받은 학생을 조회합니다. 위임 없는 일반교사는 조회할 수 없습니다.
- **Query Parameters**:
  - `level`: int (`10` | `20`)
  - `grade`: int, `class_no`: int
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "벌점 임계치 초과 학생 목록을 조회했습니다.",
    "data": [
      {
        "student_id": 101,
        "name": "홍길동",
        "student_number": 2105,
        "grade": 2,
        "class_no": 1,
        "net_demerit": 11.0,
        "threshold_level": 10,
        "last_demerit_date": "2026-11-16",
        "homeroom_notified": true
      }
    ],
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN` / `403 FORBIDDEN_CLASS_ACCESS`: 패널 조회 권한 없음 또는 타 학급 접근 차단
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [NOTI-01] 알림 목록 조회
- **Method & Path**: `GET /api/v2/notifications`
- **인가(RBAC)**: 로그인 사용자 전원 (본인 알림)
- 벌점 임계치 알림은 해당 학년도 담당 담임 또는 현재 위임 권한이 있는 교사에게만 표시합니다. 삭제되거나 보존기한이 지난 학생의 임계치 알림은 숨깁니다.
- **Query Parameters**: `is_read`: bool (선택), `page`: int, `size`: int
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "알림 목록을 조회했습니다.",
    "data": [
      {
        "notification_id": 1001,
        "type": "DEMERIT_THRESHOLD",
        "title": "누적 벌점 10점 초과 경고",
        "content": "홍길동(2-1 5번) 학생의 누적 벌점이 11점에 도달했습니다.",
        "link_url": "/teacher/points?student_id=101",
        "is_read": false,
        "created_at": "2026-11-16T13:30:00+09:00"
      }
    ],
    "metadata": { "page": 1, "size": 20, "total_elements": 1, "total_pages": 1 },
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 리소스 접근 권한 부족 또는 타인 리소스 IDOR 차단
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [NOTI-02] 미확인 알림 카운트 조회
- **Method & Path**: `GET /api/v2/notifications/unread-count`
- **인가(RBAC)**: 로그인 사용자 전원
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "미확인 알림 건수를 조회했습니다.",
    "data": { "unread_count": 3 },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 리소스 접근 권한 부족 또는 타인 리소스 IDOR 차단
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [NOTI-03] 알림 단건 읽음 처리
- **Method & Path**: `PATCH /api/v2/notifications/{id}/read`
- **인가(RBAC)**: 알림 수신자 본인
- **Path Parameters**:
  - `id`: int (알림 ID)
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "알림이 읽음 처리되었습니다.",
    "data": {
      "notification_id": 12,
      "is_read": true,
      "read_at": "2026-11-16T14:40:00+09:00"
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN`: 타인 알림 읽음 처리 불가
  - `404 NOT_FOUND`: 알림 ID 미존재
  - `503 SERVICE_UNAVAILABLE`: 서버 장애

### [NOTI-04] 전체 알림 읽음 처리
- **Method & Path**: `PATCH /api/v2/notifications/read-all`
- **인가(RBAC)**: 로그인 사용자 본인
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "전체 알림이 성공적으로 읽음 처리되었습니다.",
    "data": {
      "updated_count": 8
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 미인증
  - `503 SERVICE_UNAVAILABLE`: 서버 장애

## 7. 파트 C 해야 할 일 목록 (TODO / 구현 체크리스트)

- [x] **C-1. 신규 봉사시간 데이터베이스 스키마 생성 및 마이그레이션**:
  - [x] `volunteer_plans` (비포털 사전 계획서) 테이블 DDL 실행 및 인덱스 설정
  - [x] `volunteer_records` (봉사 실적 원장) 테이블 DDL 실행 및 인덱스 설정
- [x] **C-2. 비포털 사전 계획서 라이프사이클 엔진 구현**:
  - [x] 계획서 제출(`POST /plans`), 대기·반려 건 수정/취소(`PATCH`, `DELETE`) 구현
  - [x] 교사 계획서 심사(`PATCH /plans/{id}/review`) 및 낙관적 락 가드 구현
- [x] **C-3. 비즈니스 상한 검증 엔진 (`VolunteerValidator`) 구축**:
  - [x] 평일 기본 2시간 초과 시 `special_reason` 또는 `has_no_classes=true` 필수 검증
  - [x] 휴일 8시간 초과 차단 검증
  - [x] 교내 도우미 봉사 학기당 20시간 상한 검증
- [x] **C-4. 봉사 사후 확인서 심사 및 교사 직접/단체 부여 모듈 구현**:
  - [x] 사후 확인서 제출(`POST /records`) 및 사전 승인된 계획서 바인딩 검증
  - [x] 교사 확인서 시간 조정 및 승인(`review`) 라우터 구현
  - [x] 교사 직접 부여(`grant`) 및 다중 일괄 부여(`batch-grant`) API 구현
- [x] **C-5. 1365 및 NEIS Excel 일괄 파싱 및 검증 엔진 개발**:
  - [x] 표준 교환 템플릿의 불변 UID/상한 검증 미리보기 구현 (공급자 원시 파일 임의 추측 매핑 제외)
  - [x] 검증된 대용량 데이터 일괄 INSERT(`upload-excel/confirm`) 트랜잭션 구현
- [x] **C-6. 학생 3년 누적 85시간 게이지 및 통계 쿼리 구현**:
  - [x] `GET /api/v2/volunteer/stats/me` 3년 합산 및 달성률 산출 쿼리 최적화
  - [x] 교사용 요약표 및 85시간 미달 필터링 API 개발
- [ ] **C-7. 징계(선도) 봉사의 영구 격리 로직 적용**:
  - [x] 징계(선도) 봉사 등록 시 `is_counted_as_volunteer=FALSE` 강제 적용 (`PNT-06` 벌점 상쇄 기능 제거)
  - [x] 졸업 85시간 합산 및 calculator 함수에서 징계 원천 배제 검증
  - [ ] STU-01/02 종합 인증 HTTP 연동: Part B 공통 라우터 미등록으로 대기
- [x] **C-8. 학교 생활규정 상벌점 마스터 연동 및 자동 점수화**:
  - [x] `merit_rules` 마스터 CRUD 및 코드 기반 점수 자동 매핑 구현
  - [x] `occurred_at NOT NULL` 검증 및 부호 일치(`INVALID_POINT_SIGN`) 가드 구현
  - [x] 상벌점 등록 교사 전용(admin 제외), 수정/삭제 본인 전용 및 삭제 교사 건 admin 이관 로직 구현
- [ ] **C-9. 벌점 10점/20점 단계별 임계치 알림 엔진 구축**:
  - [x] 벌점 등록 시 누적 벌점 재계산 및 10/20점 도달 판정 트리거
  - [x] 담당 정담임/부담임 및 위임 교사 시스템 알림 DB 생성 (`admin` 제외)
  - [ ] 실시간 SSE 전달: TASK-04 게이트웨이 미등록. Part D 공통 기능 연동 필요
  - [x] `GET /api/v2/points/notifications/threshold` 전용 패널 API 구현
- [x] **C-10. 공통 알림 센터 (Notification Center) API 구현**:
  - [x] 알림 목록, 미확인 카운트, 읽음 처리, 전체 읽음 처리 API 구현


---

> 이 체크리스트는 API 개수와 팀 공통 기능 연동을 구분한다. 실제 검증·미완료 인수 항목은 `docs/plans/part-c-acceptance-status.md`를 따른다.

# 파트 D — 학적/진급 · NEIS · 비동기 배치 · 통계 · AI (Admin Ops & AI)

## 1. 진급 마법사 4단계 (Promotion Wizard Lifecycle)

학년도 전환 시 학생의 학적이 꼬이거나 계정이 분실되는 문제를 방지하기 위해 **불변 고유키(`student_id` PK 및 `users.uuid`)** 기반의 4단계 진급 마법사 워크플로우를 강제합니다:

```
[Step 1: 대상연도 준비] ──▶ [Step 2: 반편성 엑셀 업로드] ──▶ [Step 3: 변동자 검수/미리보기] ──▶ [Step 4: 확정 & 교사 재배정]
 신규 학년도 생성 &          불변 고유키 자동 매칭         정상진급/전입/전출/유급 분류       새 학년도 학적 행 일괄생성
 기준 복제 (Step 1)          Dry-Run 시뮬레이션           관리자 수동 예외 보정             교사 담임/위임 권한 갱신
```

1. **Step 1: 대상연도 준비 (`POST /api/v2/admin/promotions/prepare`)**:
   - 신규 학년도 레코드 생성, 직전 학년도 기준 자동 복제(Bug 7 방지), 이전 학적 스냅샷 동결.
2. **Step 2: 새 학년도 반편성 Excel 업로드 (`POST /api/v2/admin/promotions/assignments/upload`)**:
   - 교육청/학교 표준 반편성 엑셀 파일을 업로드하여 파싱 및 임시 버퍼 적재.
3. **Step 3: 진급 시뮬레이션 미리보기 및 학적 변동자 검수 (`POST /preview`, `PATCH /students/{student_id}/status`)**:
   - **Dry-Run 엔진 동작**: 불변 고유키를 기준으로 전교생을 다음 6개 그룹으로 자동 분류:
     * `normal_promoted`: 정상 진급자 (1학년 → 2학년, 2학년 → 3학년)
     * `graduated`: 3학년 졸업 처리 대상자 (`retention_until` 2년 자동 부여)
     * `transferred_in`: 신규 전입생 (신규 학적 매칭 필요)
     * `transferred_out`: 전출 의심자 (기존 명단에는 있으나 새 반편성에서 누락)
     * `repeater`: 유급자 (동일 학년 잔류)
     * `leave_or_dropout`: 휴학생 및 자퇴생
   - 관리자는 모달 화면에서 변동자의 학적 상태(`enrollment_status`)를 검수 및 최종 보정.
4. **Step 4: 교사 권한 재배정 및 진급 최종 확정 (`POST /teachers/reassign`, `POST /confirm`)**:
   - 새 학년도 담임/부담임 학급 및 일반교사·관리자 위임 권한을 일괄 매핑한 후 단일 트랜잭션으로 진급을 영구 확정.

---

## 2. 졸업생 2년 보관 규정 (`retention_until`) 및 아카이빙/GC

개인정보 보호법 및 학교 규정에 따라 졸업생 데이터의 수명 주기를 엄격히 제어합니다:
- **2년 보관 기한**: 3학년 졸업 시점(`enrollment_status = 'GRADUATED'`)에 `retention_until = 졸업일자 + 2년`을 자동 산정하여 기록.
- **2년 내 조회**: 취업 추천, 졸업증명 및 역량인증 확인을 위해 2년간 읽기 전용으로 안전하게 보관 조회(`GET /api/v2/admin/graduates`).
- **만료 데이터 영구 정리 GC (`POST /api/v2/admin/graduates/purge`)**:
  - `retention_until < NOW()`인 졸업생의 주민번호, 연락처 등 민감 개인정보를 영구 익명화/삭제하고, 연결된 증빙 첨부파일을 스토리지에서 영구 제거.
  - 기한이 남은 정상 졸업생의 무단 삭제는 원천 차단.

---

## 3. 명단/계정/초대 관리 (Excel 일괄 및 초대 코드)
- 학생/교원 명단을 엑셀 파일로 일괄 등록하거나 개별 계정을 등록.
- 초대 링크/코드(`invitations`) 발급 시 역할, 유효기간, 발급 사유를 기록하며, 사용 완료 시 즉시 폐기.
- 계정 삭제 시 데이터 무결성을 위해 Soft-Delete(`is_deleted = TRUE`)를 적용하고 필요한 경우 복구(`restore`) 지원.

---

## 4. NEIS 교육행정정보시스템 연동 규격
- **학교/학급/교원 조회**: 공공 데이터 포털 NEIS Open API 규격을 준수하여 최신 학교 기본 정보 및 학급/교원 명렬을 수신.
- **학생 명렬 동기화 (`POST /api/v2/admin/neis/sync-students`)**: 나이스 학급 명렬을 호출하여 신입생 및 재학생 계정을 일괄 동기화.
- **NEIS 생활기록부 세특 내보내기 (`GET /api/v2/admin/neis/export-record`)**: 1년간 축적된 학생별 5개 영역 역량인증 실적 및 교사 총평을 나이스 생기부 '개인별 세부능력 및 특기사항' 입력 서식(TXT/XLSX)으로 자동 변환 다운로드.

---

## 5. 대용량 Excel 동기/SSE 비동기 배치 아키텍처

수백 명의 학생 데이터 및 대용량 실적 엑셀 처리 시 발생하는 HTTP 타임아웃을 방지하기 위해 비동기 Task 및 SSE 스트리밍 체계를 구축합니다:
1. **작업 생성 (`POST /api/v2/admin/batch/tasks`)**:
   - 요청 시 즉시 `task_id` (UUID4)를 반환하고 백그라운드 워커에 배치 작업을 위임.
2. **진행률 실시간 스트림 (`GET /api/v2/admin/batch/tasks/{task_id}/progress`)**:
   - `Content-Type: text/event-stream` (SSE 프로토콜)
   - 3초마다 Keep-Alive Ping 전송 (`: ping\n\n`)
   - 진행 상황 이벤트: `event: progress`, `data: {"percentage": 85, "processed": 170, "total": 200}`
   - 완료 이벤트: `event: complete`, `data: {"status": "SUCCESS", "error_count": 2, "error_report_ticket": "..."}`
3. **오류 CSV 다운로드 티켓**:
   - 배치 처리 중 발생한 행별 오류 내역(학번 오타, 상한 초과 등)을 UTF-8 BOM 인코딩 CSV 파일로 생성하여 60초 일회용 티켓으로 제공.

---

## 6. 통계 내보내기 & 전교생 점수 재계산 (Bug 5, Bug 1 해결)

1. **통계 내보내기 학년 분리 집계 (Bug 5 해결)**:
   - 기존 `export/stats`에서 학년 구분 없이 전 영역을 합산하여 5배의 인원 뻥튀기 및 점수 왜곡이 발생하던 중대 결함을 완전히 수정.
   - `certification_areas.grade`로 엄격히 그룹핑하여 학년별 영역 맵을 분리 집계하고 정확한 통계 XLSX/PDF 다운로드 티켓을 발급합니다.
2. **전교생 점수 일괄 재계산 (Bug 1 해결)**:
   - 평가 기준 변경 또는 이상치 보정(`fix_anomalies = TRUE`) 시 `submissions_logs`에 존재하지 않는 컬럼을 INSERT하여 발생하던 500 SQL 에러를 완전히 해결.
   - `databases.sql`의 실제 컬럼(`submission_id`, `modifier_uuid`, `action_type`, `old_status_code`, `new_status_code`, `old_score`, `new_score`, `comment`, `created_at`)을 정확히 전달하여 데이터 무결성을 보장합니다.

---

## 7. AI 서비스 6종 통합 아키텍처 (PII 마스킹 및 Fail-Safe Fallback)

부산마이스터고의 5대 공식 영역 평가 지침을 학습한 LLM 기반 어시스턴트 서비스:
1. **개인정보 보호 (PII Masking)**:
   - 외부 LLM 전송 전 정규식 필터(`sanitize_and_mask_text`)를 통해 주민등록번호, 전화번호, 상세 주소를 `[주민등록번호_마스킹]`, `[전화번호_마스킹]`으로 치환.
2. **타임아웃 및 Fail-Safe Fallback (25초)**:
   - 외부 LLM API 지연 시 25초 타임아웃을 강제하며, 실패 시 `fallbackUsed: true` 플래그와 함께 내장 키워드 매칭 엔진(`Local Text Analyzer`) 또는 규칙 기반 초안으로 안전하게 자동 전환하여 HTTP 200 응답 반환.
3. **6종 서비스 라인업**:
   - **① 증빙 자동 분류 (`POST /classify-submission`)**: 활동 설명을 분석하여 적합한 5대 영역 및 세부 항목 추천.
   - **② 취약 영역 활동 추천 (`POST /student/recommendations`)**: 미달성 영역 보완을 위한 자격증/활동 가이드 제시.
   - **③ 학생 상담 RAG 챗봇 (`POST /student/chat`)**: 학생 본인의 인증 현황 데이터를 기반으로 한 대화 상담 (타인 대화방 ID 지정 시 `403 FORBIDDEN` 차단).
   - **④ 교사용 심사의견/배점 초안 (`POST /teacher/review-draft`)**: 제출 내용 대조 권장 점수 및 검토의견 초안 제시.
   - **⑤ 교사용 학급 지도 Copilot (`POST /teacher/chat`)**: 담당 학급 학생들의 달성률/위험군 분석 지원 (일반 담임의 타 학급 질문 시 `403 FORBIDDEN_CLASS_ACCESS` 차단).
   - **⑥ 관리자 총괄 리포트 & 이상치 감사 (`POST /summary-report`, `POST /audit-anomalies`)**: 전교생 통계 요약 마크다운 리포트 생성 및 5대 부정 의심 룰(만점초과, 비활사항목, 중복제출, 초고속승인, 과다상벌점) 기반 AI 교차 감사.

---

## 8. 전역 코드북 참조 API (`/api/v2/codebook`)
- 프론트엔드 모달 및 드롭다운 구성을 위해 학년도 목록, 학급 목록, 직책 목록(`정담임`, `부담임`, `일반교사`), 관리자 위임 권한 코드, 생활규정 마스터 코드 목록을 단일 호출로 캐싱 제공.

---

## 9. 파트 D 엔드포인트 상세 명세

진급 요청은 관리자별로 관리하며, 이전 학년도는 ACTIVE, 대상은 바로 다음 학년도여야 합니다. 준비 시 이전 학적을 보관하고 대상 학년도를 GRACE_PERIOD로 생성합니다. 생활규정 설명과 봉사 기준도 같은 트랜잭션에서 복제합니다. 이전 연도의 봉사 기준이 없으면 기본값을 사용하며 가져오기 이력은 복제하지 않습니다. [진급 DB 전환 절차](part-d/promotion-migrations.md)를 참고하세요.

- 관리자 인증과 요청 횟수 확인을 마친 후에만 파일을 읽습니다. 요청 본문은 최대 51 MiB, XLSX 파일은 최대 50 MiB이며 한 시트에 최대 5,000명을 입력합니다. 학년·반·번호는 2.0처럼 소수부가 0인 숫자도 허용합니다. 첫 행은 `student_uid, grade, class_no, number` 및 선택 열 `department`입니다. 한글 열 이름은 학생고유번호, 학년, 반, 번호, 학과입니다. 앞자리가 0인 고유번호는 텍스트로 저장합니다.
- 저장된 학생과 고유번호로 매칭합니다. 미등록 학생은 먼저 명단에 등록한 뒤 다시 업로드합니다. 같은 관리자가 동일 학년도에 재업로드하면 이전 토큰은 무효화됩니다. 유효기간은 24시간입니다.
- 정상 진급 외에는 `needs_review=true`로 표시합니다. 3학년이 새 명단에 없으면 졸업 후보로 두고 관리자가 GRADUATED로 확인합니다. 직전 학적이 없는 신입생과 전입생은 TRANSFERRED_IN으로 표시하고 유급과 함께 ENROLLED로 승인합니다. 휴학 중인 학생은 정상 진급에 해당해도 검수합니다. 미매칭, 미검수, 원본 학적 변경 시 확정을 차단합니다.
- 교사 배정안은 해당 관리자가 마지막으로 미리보기한 유효 명단에 저장합니다. 기존 위임 보유자를 포함하고 권한을 해제할 때는 빈 배열을 전달합니다. 배정안 저장과 최종 확정 시점에 각각 교사와 위임 보유자 누락을 검증합니다. 저장 후 새 보유자가 생겨 배정안에서 누락되면 다시 배정해야 합니다. 최종 확정 시에만 학적, 교사 배정, 위임 권한을 반영합니다. 대상 연도의 같은 학년·반·직책에 기존 담임이 있으면 해당 배정을 비활성화합니다.
- 확정 전 대상 연도의 공식 5영역과 배점, 인증 정책, 공통 및 1~3학년 급간을 검증합니다. 확정하면 이전 연도는 GRACE_PERIOD, 대상 연도는 ACTIVE로 전환합니다. 진급한 재학생의 이전 연도 심사를 위해 기존 담임 배정을 유지합니다. 유예 종료 후 관리자가 학년도 관리에서 CLOSED로 마감합니다.
- 졸업 최종 인증을 새로 확정할 때 미심사 증빙·이의신청(`pendingCount > 0`) 또는 산입 대상 봉사 실적 중 SUBMITTED가 있으면 전체 진급을 보류합니다. 활동 학년도가 없는 증빙은 해당 평가 영역의 학년도로 합산합니다. 졸업 인증 요건을 충족하면 5영역 중 가장 낮은 등급(S, A, B)을 `cert_grade`에 기록하고 미충족이면 미달성으로 기록합니다.
- 졸업·전출·자퇴일은 확정일(한국 시간), 보존 만료일은 그로부터 달력상 2년 후입니다. 졸업 시 확정된 최종 인증 스냅샷은 보존합니다.

### [PROM-01] 진급 Step 1: 대상연도 준비 및 기준 복제
- **Method & Path**: `POST /api/v2/admin/promotions/prepare`
- **인가(RBAC)**: 관리자 전용 (`role == "admin"`)
- **Request Body JSON Schema**:
  ```json
  {
    "type": "object",
    "properties": {
      "target_year": { "type": "integer", "description": "진급 대상 학년도" },
      "source_year": { "type": "integer", "description": "기준 복제 원본 학년도" }
    },
    "required": ["target_year", "source_year"]
  }
  ```
- **Request Body Example**:
  ```json
  {
    "target_year": 2027,
    "source_year": 2026
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "진급 대상 학년도가 준비되었으며 기준이 복제되었습니다.",
    "data": {
      "target_year": 2027,
      "status": "GRACE_PERIOD",
      "copied_items_count": 28
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 유효하지 않은 학년도 연도값
  - `401 UNAUTHORIZED`: 토큰 미제출
  - `403 FORBIDDEN`: 관리자 전용
  - `409 CONFLICT`: 대상 학년도가 이미 존재하거나 활성 상태임
  - `503 SERVICE_UNAVAILABLE`: 복제 트랜잭션 오류

### [PROM-02] 진급 Step 2: 반편성 엑셀 업로드
- **Method & Path**: `POST /api/v2/admin/promotions/assignments/upload`
- **인가(RBAC)**: 관리자 전용
- **Request Headers**: `Content-Type: multipart/form-data`
- **Form Parameters**:
  - `file`: binary (.xlsx, 새 학년도 반편성 명렬)
  - 파일 1개와 일반 필드 최대 8개(각 4 KiB)를 받습니다. `file`과 `target_year`는 각각 한 번만 지정합니다. 기타 일반 필드는 저장하지 않습니다.
  - `target_year`: int (e.g. 2027)
  - **포트폴리오 명렬 양식(15열) 지원**: 기존 5열 양식과 하위호환되며 `학생개인번호`를 `student_uid` 별칭으로 매핑합니다(`max_cols=15`). 개인정보 최소화 원칙에 따라 `이름`, `성별`, `생년월일`, `학생휴대폰`, `보호자*(1/2)` 열은 즉시 폐기(미저장·미로그)하되, 수식/오류셀 검증은 폐기 열 포함 전체 셀에 대해 수행합니다.
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "반편성 엑셀 파일이 업로드되어 매칭 버퍼에 적재되었습니다.",
    "data": {
      "roster_token": "roster_token_9f8a1b2c",
      "parsed_students_count": 240
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 INVALID_FILE_TYPE`: 엑셀 서식 위조 또는 확장자 불일치
  - `400 VALIDATION_ERROR`: 손상된 multipart, 필드 한도 초과 또는 필수 항목 중복
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN`: 관리자 전용
  - `400 FILE_TOO_LARGE`: 파일 50 MiB 초과
  - `413 FILE_TOO_LARGE`: 요청 본문 51 MiB 초과
  - `503 SERVICE_UNAVAILABLE`: 버퍼 적재 실패

### [PROM-03] 진급 Step 3: 시뮬레이션 미리보기 (Dry-Run Preview)
- **Method & Path**: `POST /api/v2/admin/promotions/preview`
- **인가(RBAC)**: 관리자 전용
- **Request Body JSON Schema**:
  ```json
  {
    "type": "object",
    "properties": {
      "roster_token": { "type": "string", "description": "반편성 적재 토큰" },
      "target_year": { "type": "integer", "description": "대상 학년도" }
    },
    "required": ["roster_token", "target_year"]
  }
  ```
- **Request Body Example**:
  ```json
  {
    "roster_token": "roster_token_9f8a1b2c",
    "target_year": 2027
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "진급 시뮬레이션 미리보기 데이터를 생성했습니다.",
    "data": {
      "total_students": 240,
      "normal_promoted_count": 158,
      "graduates_count": 78,
      "transferred_in_count": 2,
      "transferred_out_count": 1,
      "repeaters_count": 1,
      "unmatched_count": 0,
      "promotions": [
        {
          "student_id": 101,
          "name": "홍길동",
          "current_grade": 2,
          "current_class": 1,
          "new_grade": 3,
          "new_class": 1,
          "new_number": 5,
          "status": "NORMAL_PROMOTED",
          "needs_review": false
        },
        {
          "student_id": 150,
          "name": "이삼학년",
          "current_grade": 3,
          "new_grade": null,
          "status": "GRADUATED",
          "needs_review": true,
          "retention_until": "2029-02-10"
        }
      ]
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 유효하지 않은 roster_token
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN`: 관리자 전용
  - `404 NOT_FOUND`: 버퍼 만료(재업로드 필요)
  - `503 SERVICE_UNAVAILABLE`: 시뮬레이션 엔진 장애

### [PROM-04] 진급 Step 3-1: 학적 변동자 상태 수동 지정
- **Method & Path**: `PATCH /api/v2/admin/promotions/students/{student_id}/status`
- **인가(RBAC)**: 관리자 전용
- **Path Parameters**:
  - `student_id`: int (학생 ID, 1~2147483647)
- **Request Body JSON Schema**:
  ```json
  {
    "type": "object",
    "properties": {
      "roster_token": { "type": "string" },
      "enrollment_status": { "type": "string", "enum": ["ENROLLED", "LEAVE", "DROPOUT", "TRANSFERRED_OUT", "GRADUATED"] },
      "reason": { "type": "string" }
    },
    "required": ["roster_token", "enrollment_status"]
  }
  ```
- **Request Body Example**:
  ```json
  {
    "roster_token": "roster_token_9f8a1b2c",
    "enrollment_status": "TRANSFERRED_OUT",
    "reason": "타 시도 마이스터고 전출 확정"
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "학생 학적 변동 상태가 시뮬레이션 버퍼에 반영되었습니다.",
    "data": {
      "student_id": 105,
      "enrollment_status": "TRANSFERRED_OUT",
      "reason": "타 시도 마이스터고 전출 확정"
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 잘못된 학적 상태 코드
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN`: 관리자 전용
  - `404 NOT_FOUND`: 학생 또는 토큰 부재
  - `503 SERVICE_UNAVAILABLE`: 버퍼 수정 실패

### [PROM-05] 진급 Step 4-1: 교사 담임/위임 권한 재배정
- **Method & Path**: `POST /api/v2/admin/promotions/teachers/reassign`
- **인가(RBAC)**: 관리자 전용
- **Request Body JSON Schema**:
  ```json
  {
    "type": "object",
    "properties": {
      "target_year": { "type": "integer" },
      "mappings": {
        "type": "array",
        "items": {
          "type": "object",
          "properties": {
            "teacher_id": { "type": "integer" },
            "grade": { "type": "integer" },
            "class_num": { "type": "integer" },
            "position": { "type": "string", "enum": ["정담임", "부담임", "일반교사"] },
            "delegated_permissions": {
              "type": "array",
              "items": { "type": "string", "enum": ["EXCEL_UPLOAD", "BATCH_CONFIRM", "COMMITTEE_DELIBERATE", "DEMERIT_ALERT_RECEIVER"] }
            }
          },
          "required": ["teacher_id", "position"]
        }
      }
    },
    "required": ["target_year", "mappings"]
  }
  ```
- **Request Body Example**:
  ```json
  {
    "target_year": 2027,
    "mappings": [
      {
        "teacher_id": 11,
        "grade": 2,
        "class_num": 1,
        "position": "정담임",
        "delegated_permissions": ["BATCH_CONFIRM"]
      }
    ]
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "확정 시 반영할 교사 배정을 저장했습니다.",
    "data": {
      "target_year": 2027,
      "reassigned_count": 1
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 매핑 배열 누락
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN`: 관리자 전용
  - `503 SERVICE_UNAVAILABLE`: 권한 갱신 트랜잭션 오류

### [PROM-06] 진급 Step 4-2: 진급 최종 확정
- **Method & Path**: `POST /api/v2/admin/promotions/confirm`
- **인가(RBAC)**: 관리자 전용
- **Request Body JSON Schema**:
  ```json
  {
    "type": "object",
    "properties": {
      "target_year": { "type": "integer" },
      "roster_token": { "type": "string" }
    },
    "required": ["target_year", "roster_token"]
  }
  ```
- **Request Body Example**:
  ```json
  {
    "target_year": 2027,
    "roster_token": "roster_token_9f8a1b2c"
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "새 학년도 진급이 최종 확정되어 원자적으로 처리되었습니다.",
    "data": {
      "target_year": 2027,
      "promoted_count": 158,
      "graduated_count": 78,
      "academic_records_created": 240,
      "executed_at": "2026-11-16T15:00:00+09:00"
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 검수 미완료 상태 확정 시도
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN`: 관리자 전용
  - `409 CONFLICT`: 동시 확정, 원본 학적 변경, 대상 학년도 기준 미비 또는 졸업 대상자 심사 미완료
  - `503 SERVICE_UNAVAILABLE`: 대용량 트랜잭션 롤백

### [GRAD-01] 졸업생 2년 보관 목록 조회
- **Method & Path**: `GET /api/v2/admin/graduates`
- **인가(RBAC)**: 관리자 전용
- **Query Parameters**:
  - `graduation_year`: int (선택)
  - `search`: string (선택)
  - `page`: int, `size`: int
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "졸업생 보관 목록을 조회했습니다.",
    "data": [
      {
        "student_id": 85,
        "name": "박졸업",
        "graduated_at": "2025-02-10",
        "retention_until": "2027-02-10",
        "final_score": 810.0,
        "cert_status": "달성",
        "is_retention_expired": false
      }
    ],
    "metadata": { "page": 1, "size": 20, "total_elements": 1, "total_pages": 1 },
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 관리자 전용 권한 필요
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [GRAD-02] 졸업생 2년 보관 만료 데이터 영구 정리 (GC)
- **Method & Path**: `POST /api/v2/admin/graduates/purge`
- **인가(RBAC)**: 관리자 전용
- **Request Body Example**:
  ```json
  {
    "dry_run": true,
    "cutoff_date": "2026-11-16"
  }
  ```
  - `dry_run` (boolean, 선택, 기본 `true`): 시뮬레이션 여부 (안전 기본값)
  - `cutoff_date` (string, `YYYY-MM-DD`, 선택): 만료 판정 기준일 (`retention_until < cutoff_date`). 하위 호환을 위해 `retention_cutoff_date` 별칭도 수용하며, 오늘 이후의 미래 날짜는 `400 VALIDATION_ERROR`로 차단됩니다. 미지정 시 서버 현재 날짜(`CURDATE()`)를 기준으로 판정합니다.
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "만료 학생 개인정보 파기가 완료되었습니다.",
    "data": {
      "dry_run": false,
      "cutoff_date": "2026-11-16",
      "expired_students": 65,
      "deleted_files": 380
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 요청 파라미터 유효성 검증 실패 또는 필수 값 누락
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 관리자 전용 권한 필요
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [USER-01] 사용자 계정 목록 페이징 조회
- **Method & Path**: `GET /api/v2/admin/users`
- **인가(RBAC)**: 관리자 전용 (`role == "admin"`)
- **Query Parameters**:
  - `role`: string (선택, `"student"`, `"teacher"`, `"admin"`)
  - `is_deleted`: bool (선택, 기본 false)
  - `search`: string (선택, 이름/ID/이메일 검색)
  - `page`: int (기본 1), `size`: int (기본 20)
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "사용자 목록을 성공적으로 조회했습니다.",
    "data": {
      "total": 350,
      "items": [
        {
          "uuid": "550e8400-e29b-41d4-a716-446655440000",
          "id": "student01",
          "name": "홍길동",
          "email": "student01@bssm.hs.kr",
          "role": "student",
          "is_deleted": false,
          "must_change_password": false,
          "grade": 2,
          "class_no": 1,
          "number": 5,
          "position": null,
          "delegated_permissions": [],
          "created_at": "2026-03-02T08:00:00+09:00"
        }
      ]
    },
    "metadata": {
      "page": 1,
      "size": 20,
      "total_pages": 18
    },
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **참고 (BE-1 확장)**: 교원(`role == "teacher"`) 계정인 경우 활성 학년도 `teacher_yearly_assignments` 및 `teacher_delegated_permissions` 기준으로 `grade`, `class_no`, `position`(`"정담임" | "부담임" | "일반교사" | null`), `delegated_permissions`(`list[str]`)가 함께 채워집니다.
- **Error Responses**:
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN`: 관리자 권한 부재
  - `503 SERVICE_UNAVAILABLE`: 데이터베이스 장애

### [USER-01-A] 학생 단건 계정 사전 등록
- **Method & Path**: `POST /api/v2/admin/users/students`
- **인가(RBAC)**: 관리자 전용 (`role == "admin"`)
- **Request Body (`StudentCreate`)**: `name`, `student_uid`, `grade (1..3)`, `class_no (1..127)`, `number (1..127)`, `target_year` (필수); `department`, `email`, `id`, `admission_year`, `initial_password` (선택).
- **동작 규칙**:
  - `email`/`id` 미입력 시 고유 placeholder(`pending-{uid}@pending.local`, `pre_{uid}`)를 생성하며, 동명이인 `(1)` 접미사는 자동 제거합니다.
  - 실제 이메일이 있는 경우 `initial_password` 미입력 시 CSPRNG 12자 초기 비밀번호를 자동 발급하여 bcrypt 해시(`must_change_password=TRUE`) 저장하고 응답 `CreatedStudent.initial_password`에 **1회만 평문 반환**합니다(감사로그 미기록). 명시적으로 입력한 경우 `initial_password: null`을 반환하며, `@pending.local` 계정은 `INVITE_ONLY_MARKER`로 저장되어 추후 `/signup` 이메일 인증으로 활성화합니다.
- **Response Body (`201 Created`, `SrFormat[CreatedStudent]`)**: `user_uuid`, `student_id`, `student_uid`, `id`, `email`, `name`, `target_year`, `grade`, `class_no`, `number`, `must_change_password`, `created_at`, `initial_password` (nullable)

### [USER-01-B] 교원 단건 계정 등록
- **Method & Path**: `POST /api/v2/admin/users/teachers`
- **인가(RBAC)**: 관리자 전용 (`role == "admin"`)
- **Request Body (`TeacherCreate`)**: `name`, `email` (필수); `id`, `position ("정담임"|"부담임"|"일반교사")`, `grade`, `class_no`, `year`, `initial_password` (선택).
- **동작 규칙**:
  - `id` 미입력 시 이메일 기반 고유 ID를 생성하고, 직책 지정 시 `teacher_yearly_assignments`를 반영(정/부담임 기존 활성 교사 자동 교체)합니다.
  - `initial_password` 미입력 시 CSPRNG 12자 초기 비밀번호를 자동 발급하여 bcrypt 해시(`must_change_password=TRUE`) 저장하고 응답 `CreatedTeacher.initial_password`에 **1회만 평문 반환**합니다(감사로그 미기록). 명시 입력 시 `initial_password: null`을 반환합니다.
- **Response Body (`201 Created`, `SrFormat[CreatedTeacher]`)**: `user_uuid`, `teacher_id`, `id`, `email`, `name`, `position`, `grade`, `class_no`, `year`, `must_change_password`, `created_at`, `initial_password` (nullable)

### [USER-02] 학생 명단 Excel 일괄 등록
- **Method & Path**: `POST /api/v2/admin/users/batch/students`
- **인가(RBAC)**: 관리자 전용
- **Request Headers**: `Content-Type: multipart/form-data`
- **Form Parameters**:
  - `file`: binary (.xlsx, 학생 명단)
  - `target_year`: int (e.g. 2026)
  - **이메일 우선 & 15열 NEIS 포트폴리오 업로드 지원**: 기존 7열 양식과 하위호환되며, `AccountRow.id`는 선택 필드(미입력 시 이메일 기반 고유 ID 자동 생성)입니다. `아이디`/`이메일` 열이 없는 15열 포트폴리오 양식(`학생개인번호`, `학년`, `반`, `번호`, `이름` 포함)도 직접 업로드할 수 있습니다(`max_cols=18`). 미사용 개인정보 열은 즉시 폐기하고(수식/오류셀 검증은 전체 셀 수행), 이름의 동명이인 `(1)` 접미사 제거 후 `pre_*` ID 및 `pending-*@pending.local` 이메일(`INVITE_ONLY_MARKER`)로 사전 등록합니다.
  - **초기 비밀번호 자동 발급 (`issued_credentials`)**: 실제 이메일(비 `@pending.local`)로 신규 생성된 계정마다 12자 초기 비밀번호를 자동 발급(`must_change_password=TRUE`)하여 응답 `StudentsImported.issued_credentials` (`list[IssuedCredential]`: `{ email, name, initial_password, id?, student_uid? }`)로 **1회만 평문 반환**합니다(감사로그 미기록). 포트폴리오 `@pending.local` 계정은 `INVITE_ONLY_MARKER` 유지 및 `issued_credentials: []`.
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "학생 명단 엑셀 일괄 등록이 완료되었습니다.",
    "data": {
      "total_rows": 80,
      "created_count": 80,
      "failed_count": 0,
      "academic_records_created": 80,
      "issued_credentials": []
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 INVALID_FILE_TYPE`: 엑셀 서식 불일치
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN`: 관리자 전용
  - `503 SERVICE_UNAVAILABLE`: 계정 생성 트랜잭션 오류

### [USER-03] 교원 명단 Excel 일괄 등록
- **Method & Path**: `POST /api/v2/admin/users/batch/teachers`
- **인가(RBAC)**: 관리자 전용
- **Request Headers**: `Content-Type: multipart/form-data`
- **Form Parameters**:
  - `file`: binary (.xlsx, 교원 명단 — `id` 선택, 이메일 기반 고유 ID 자동 생성)
- **초기 비밀번호 자동 발급 (`issued_credentials`)**: 신규 생성된 교원 계정마다 12자 초기 비밀번호를 자동 발급(`must_change_password=TRUE`)하여 응답 `Imported.issued_credentials` (`list[IssuedCredential]`: `{ email, name, initial_password, id?, student_uid? }`)로 **1회만 평문 반환**합니다(감사로그 미기록).
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "교원 명단 엑셀 일괄 등록이 완료되었습니다.",
    "data": {
      "total_rows": 25,
      "created_count": 25,
      "failed_count": 0,
      "issued_credentials": []
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 INVALID_FILE_TYPE`: 서식 불일치
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN`: 관리자 전용
  - `503 SERVICE_UNAVAILABLE`: 서버 장애

### [USER-04] 사용자 계정 비활성화 (Soft-Delete)
- **Method & Path**: `PATCH /api/v2/admin/users/{user_uuid}/soft-delete`
- **인가(RBAC)**: 관리자 전용
- **Path Parameters**:
  - `user_uuid`: string (사용자 고유 UUID)
- **Request Body JSON Schema**:
  ```json
  {
    "type": "object",
    "properties": {
      "reason": { "type": "string", "description": "비활성화 사유" }
    },
    "required": ["reason"]
  }
  ```
- **Request Body Example**:
  ```json
  {
    "reason": "타 시도 전출에 따른 계정 비활성화"
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "사용자 계정이 비활성화(소프트 삭제)되었습니다.",
    "data": {
      "user_uuid": "550e8400-e29b-41d4-a716-446655440000",
      "is_deleted": true,
      "sessions_revoked": true,
      "updated_at": "2026-11-16T15:10:00+09:00"
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 사유 누락
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN`: 관리자 전용
  - `404 NOT_FOUND`: 사용자 UUID 미존재
  - `503 SERVICE_UNAVAILABLE`: 세션 폐기 오류

### [USER-05] 사용자 계정 복구
- **Method & Path**: `PATCH /api/v2/admin/users/{user_uuid}/restore`
- **인가(RBAC)**: 관리자 전용
- **Path Parameters**:
  - `user_uuid`: string (사용자 고유 UUID)
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "사용자 계정이 정상 복구되었습니다.",
    "data": {
      "user_uuid": "550e8400-e29b-41d4-a716-446655440000",
      "is_deleted": false,
      "updated_at": "2026-11-16T15:15:00+09:00"
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN`: 관리자 전용
  - `404 NOT_FOUND`: 사용자 부재
  - `503 SERVICE_UNAVAILABLE`: 복구 실패

### [USER-05-A] 교원 직책·담임 학급·위임 권한 수정 (BE-1)
- **Method & Path**: `PATCH /api/v2/admin/users/{user_uuid}/teacher-role`
- **인가(RBAC)**: 관리자 전용
- **Path Parameters**:
  - `user_uuid`: string (UUID, 교원 계정 고유 UUID)
- **검증 및 트랜잭션 규칙**:
  - `position`: `"정담임" | "부담임" | "일반교사"`. `"일반교사"`는 `grade`, `class_no` 모두 `null`이어야 하며 `"정담임"`/`"부담임"`은 둘 다 필수입니다.
  - `delegated_permissions`: 중복 불허 (`"EXCEL_UPLOAD" | "BATCH_CONFIRM" | "COMMITTEE_DELIBERATE" | "DEMERIT_ALERT_RECEIVER"`).
  - 단일 `operation(ROLE_CHANGE)` 트랜잭션 내에서 대상 학년도(`year` 미지정 시 `ACTIVE`, `CLOSED`는 `INACTIVE_YEAR` 거부) 및 교원 행을 잠금 처리합니다. `"정담임"`/`"부담임"` 지정 시 기존 동일 `(year_id, grade, class, position)` 활성 교사를 자동 비활성화(`is_active=FALSE`)하고, `teacher_yearly_assignments` upsert 및 `teacher_delegated_permissions` 동기화, 감사 로그(`before`/`after` 및 권한 변경 시 `DELEGATED_PERMISSION_CHANGE`)를 기록합니다.
- **Request Body Example**:
  ```json
  {
    "year": 2026,
    "position": "정담임",
    "grade": 2,
    "class_no": 1,
    "delegated_permissions": ["EXCEL_UPLOAD", "BATCH_CONFIRM"]
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "요청이 성공적으로 처리되었습니다.",
    "data": {
      "user_uuid": "550e8400-e29b-41d4-a716-446655440000",
      "teacher_id": 12,
      "year": 2026,
      "position": "정담임",
      "grade": 2,
      "class_no": 1,
      "delegated_permissions": ["EXCEL_UPLOAD", "BATCH_CONFIRM"],
      "updated_at": "2026-12-27T12:00:00+09:00"
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR` / `INACTIVE_YEAR`: 직책·학급 조합 오류, 중복 권한, 마감(`CLOSED`) 학년도
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN`: 관리자 전용
  - `404 NOT_FOUND`: 미존재 또는 교원이 아닌 계정
  - `503 SERVICE_UNAVAILABLE`: DB/Redis 장애

### [USER-06] 회원가입 초대 코드 발급
- **Method & Path**: `POST /api/v2/admin/users/invitations`
- **인가(RBAC)**: 관리자 전용
- **Request Body Example**:
  ```json
  {
    "role": "student",
    "count": 5,
    "expires_days": 7,
    "memo": "2026학년도 신입생 추가 가입용"
  }
  ```
- **Response Body (`201 Created`)**:
  ```json
  {
    "status": 201,
    "code": "SUCCESS",
    "message": "초대 코드가 발급되었습니다.",
    "data": [
      { "code": "INV-2026-BSSM-A1B2", "role": "student", "expires_at": "2026-11-23T23:59:59+09:00" }
    ],
    "metadata": null,
    "status_code": 201,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 요청 파라미터 유효성 검증 실패 또는 필수 값 누락
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 관리자 전용 권한 필요
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [USER-07] 초대 코드 목록 조회
- **Method & Path**: `GET /api/v2/admin/users/invitations`
- **인가(RBAC)**: 관리자 전용
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "초대 코드 목록을 성공적으로 조회했습니다.",
    "data": [
      {
        "code": "INV-2026-TEACHER-88A9",
        "role": "teacher",
        "role_code": 1,
        "max_uses": 1,
        "used_count": 0,
        "is_expired": false,
        "expires_at": "2026-12-31T23:59:59+09:00",
        "created_at": "2026-11-16T15:20:00+09:00"
      }
    ],
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN`: 관리자 전용
  - `503 SERVICE_UNAVAILABLE`: 조회 실패

### [USER-08] 초대 코드 폐기
- **Method & Path**: `DELETE /api/v2/admin/users/invitations/{code}`
- **인가(RBAC)**: 관리자 전용
- **Path Parameters**:
  - `code`: string (초대 코드 문자열)
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "초대 코드가 폐기되었습니다.",
    "data": {
      "code": "INV-2026-TEACHER-88A9",
      "revoked": true
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN`: 관리자 전용
  - `404 NOT_FOUND`: 초대 코드 부재
  - `503 SERVICE_UNAVAILABLE`: 폐기 실패

### [NEIS-01] NEIS 학교 기본 정보 조회
- **Method & Path**: `GET /api/v2/admin/neis/school-info`
- **인가(RBAC)**: 관리자 전용
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "NEIS 학교 기본 정보를 조회했습니다.",
    "data": {
      "school_code": "7150088",
      "school_name": "부산소프트웨어마이스터고등학교",
      "office_code": "C10",
      "office_name": "부산광역시교육청",
      "established_date": "2021-03-01",
      "api_status": "ONLINE"
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN`: 관리자 전용
  - `503 SERVICE_UNAVAILABLE`: NEIS API 연동 일시 장애

### [NEIS-02] NEIS 개설 학급 목록 조회
- **Method & Path**: `GET /api/v2/admin/neis/classes`
- **인가(RBAC)**: 관리자 전용
- **Query Parameters**:
  - `year`: int (선택, 예: 2026)
  - `grade`: int (선택, 1, 2, 3)
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "NEIS 개설 학급 목록을 성공적으로 조회했습니다.",
    "data": [
      {
        "year": 2026,
        "grade": 2,
        "class_no": 1,
        "class_name": "소프트웨어개발과 1반",
        "homeroom_teacher": "김선생",
        "student_count": 20
      },
      {
        "year": 2026,
        "grade": 2,
        "class_no": 2,
        "class_name": "소프트웨어개발과 2반",
        "homeroom_teacher": "이선생",
        "student_count": 20
      }
    ],
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN`: 관리자 전용
  - `503 SERVICE_UNAVAILABLE`: NEIS 서버 응답 없음

### [NEIS-02-A] NEIS 학급 학생 명렬 Diff 미리보기 (BE-5)
- **Method & Path**: `GET /api/v2/admin/neis/classes/{grade}/{class_no}/preview`
- **인가(RBAC)**: 관리자 전용
- **Path / Query Parameters**:
  - `grade`: int (`1..3`, 필수)
  - `class_no`: int (`1..127`, 필수)
  - `year`: int (선택, 미지정 시 활성 학년도)
- **동작 규칙**: 서버 인박스(`/run/meister/neis/{year}.xlsx`, 비심볼릭 링크)가 존재하면 파싱하여 현재 DB와 Diff 비교(`roster_source: "INBOX"`)하고, 없으면 현재 DB 학급 학생만 `status: "UNCHANGED"`로 반환(`roster_source: "DB_ONLY"`)합니다.
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "요청이 성공적으로 처리되었습니다.",
    "data": {
      "year": 2026,
      "grade": 2,
      "class_no": 1,
      "roster_source": "INBOX",
      "summary": {
        "total": 20,
        "new_count": 1,
        "changed_count": 2,
        "mismatch_count": 0,
        "unchanged_count": 17
      },
      "items": [
        {
          "student_uid": "S20260001",
          "id": "student01",
          "name": "홍길동",
          "grade": 2,
          "class_no": 1,
          "number": 1,
          "status": "UNCHANGED",
          "current_grade": 2,
          "current_class_no": 1,
          "current_number": 1,
          "current_name": "홍길동",
          "reason": null
        }
      ]
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN`: 관리자 전용
  - `503 SERVICE_UNAVAILABLE`: 명렬 파싱 또는 DB 장애

### [NEIS-03] NEIS 학생 명렬 일괄 동기화
- **Method & Path**: `POST /api/v2/admin/neis/sync-students`
- **인가(RBAC)**: 관리자 전용
- **Request Body JSON Schema** (BE-5 확장: `dry_run: true` 지정 시 DB 변경 없이 Diff 결과 반환):
  ```json
  {
    "type": "object",
    "properties": {
      "year": { "type": "integer" },
      "grade": { "type": "integer", "enum": [1, 2, 3] },
      "class_no": { "type": "integer", "nullable": true },
      "dry_run": { "type": "boolean", "default": false, "description": "true 시 DB 미반영 읽기 전용 Diff 미리보기" },
      "roster_base64": { "type": "string", "nullable": true, "description": "업로드 XLSX Base64 문자열 (생략 시 서버 인박스 사용)" }
    },
    "required": ["year", "grade"]
  }
  ```
- **Request Body Example**:
  ```json
  {
    "year": 2026,
    "grade": 2,
    "class_no": 1,
    "dry_run": true
  }
  ```
- **Response Body (`200 OK`, `dry_run=true` 예시)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "NEIS 학생 명렬이 동기화되었습니다.",
    "data": {
      "synced_count": 0,
      "updated_students": 2,
      "new_students": 1,
      "dry_run": true,
      "summary": {
        "total": 20,
        "new_count": 1,
        "changed_count": 2,
        "mismatch_count": 0,
        "unchanged_count": 17
      },
      "items": []
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 유효하지 않은 학년/반 파라미터
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN`: 관리자 전용
  - `503 SERVICE_UNAVAILABLE`: NEIS API 동기화 실패

### [NEIS-04] NEIS 생기부 세특 반영 서식 내보내기
- **Method & Path**: `GET /api/v2/admin/neis/export-record`
- **인가(RBAC)**: 교사, 관리자
- **Query Parameters**:
  - `year`: int (필수, 예: 2026)
  - `grade`: int (선택, 1, 2, 3)
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "NEIS 생기부 세특 반영 엑셀 내보내기 다운로드 티켓이 발급되었습니다.",
    "data": {
      "download_url": "/api/v2/uploads/exports/neis_records_2026.xlsx?ticket=ticket_88a9c2",
      "ticket": "ticket_88a9c2",
      "expires_in": 60
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: year 파라미터 누락
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN`: 교사/관리자 전용
  - `503 SERVICE_UNAVAILABLE`: 파일 생성 실패

### [TASK-01] 대용량 비동기 배치 작업 생성
- **Method & Path**: `POST /api/v2/batch/tasks`
- **인가(RBAC)**: 교사, 관리자
- **Request Body JSON Schema**:
  ```json
  {
    "type": "object",
    "properties": {
      "task_type": { "type": "string", "enum": ["EXCEL_UPLOAD", "NEIS_SYNC", "SCORE_RECALCULATE", "ANNUAL_PROMOTION", "STORAGE_GC"] },
      "payload": { "type": "object", "description": "작업별 매개변수 JSON 객체" }
    },
    "required": ["task_type"]
  }
  ```
- **Request Body Example**:
  ```json
  {
    "task_type": "SCORE_RECALCULATE",
    "payload": {
      "year": 2026,
      "grade": 2
    }
  }
  ```
- **Response Body (`202 Accepted`)**:
  ```json
  {
    "status": 202,
    "code": "SUCCESS",
    "message": "비동기 배치 작업이 성공적으로 생성 및 큐에 등록되었습니다.",
    "data": {
      "task_id": "task_20261116_001",
      "task_type": "SCORE_RECALCULATE",
      "status": "QUEUED",
      "created_at": "2026-11-16T15:30:00+09:00"
    },
    "metadata": null,
    "status_code": 202,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 알 수 없는 task_type
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN`: 관리자/교사 전용
  - `503 SERVICE_UNAVAILABLE`: Redis 큐 대기열 초과 Fail-Closed 차단

### [TASK-02] 비동기 작업 상태 폴링
- **Method & Path**: `GET /api/v2/batch/tasks/{task_id}`
- **인가(RBAC)**: 작업 생성자 본인, 관리자
- **Path Parameters**:
  - `task_id`: string (비동기 작업 고유 ID)
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "비동기 작업 상태를 조회했습니다.",
    "data": {
      "task_id": "task_20261116_001",
      "task_type": "SCORE_RECALCULATE",
      "status": "PROCESSING",
      "progress_pct": 75.5,
      "total_items": 240,
      "processed_items": 181,
      "error_count": 0,
      "started_at": "2026-11-16T15:30:05+09:00"
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN`: 타인 작업 폴링 불가
  - `404 NOT_FOUND`: 작업 ID 미존재
  - `503 SERVICE_UNAVAILABLE`: 서버 장애

### [TASK-03] SSE 실시간 작업 진행률 스트림
- **Method & Path**: `GET /api/v2/batch/tasks/{task_id}/progress`
- **인가(RBAC)**: 작업 생성자 본인, 관리자 (CookieAuth 또는 BearerAuth)
- **Path Parameters**:
  - `task_id`: string (작업 ID)
- **Response Body (`200 OK`)**: `text/event-stream` (SSE 단방향 실시간 이벤트 스트림)
  ```
  event: progress
  data: {"task_id": "task_20261116_001", "progress": 75.5, "processed": 181, "total": 240}

  event: complete
  data: {"task_id": "task_20261116_001", "status": "COMPLETED", "error_count": 0}
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 토큰 미제출 또는 세션 만료
  - `403 FORBIDDEN`: 접근 권한 없음
  - `404 NOT_FOUND`: 작업 부재
  - `503 SERVICE_UNAVAILABLE`: Redis Pub/Sub 브로커 연결 불가

### [TASK-04] SSE 사용자 실시간 알림 스트림
- **Method & Path**: `GET /api/v2/notifications/stream`
- **인가(RBAC)**: 로그인 사용자 전원 (CookieAuth 또는 BearerAuth)
- **Response Body (`200 OK`)**: `text/event-stream` (사용자 전용 SSE 스트림)
  ```
  event: notification
  data: {"id": 15, "type": "SUBMISSION_APPROVED", "title": "증빙 승인", "message": "정보처리기능사 증빙이 승인되었습니다.", "created_at": "2026-11-16T15:35:00+09:00"}

  event: demerit_alert
  data: {"id": 16, "type": "DEMERIT_THRESHOLD", "level": 10, "message": "벌점 10점 도달: 지도 상담 요망", "student_id": 101}
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 미인증
  - `503 SERVICE_UNAVAILABLE`: SSE 게이트웨이 일시 장애

### [STAT-01] 전교생 학교 총괄 현황 요약 조회
- **Method & Path**: `GET /api/v2/admin/overview`
- **인가(RBAC)**: 관리자 전용
- **Query Parameters**: `year`: int (선택)
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "학교 총괄 현황을 조회했습니다.",
    "data": {
      "year": 2026,
      "total_students": 236,
      "certifiable_count": 195,
      "reviewing_count": 28,
      "unmet_count": 13,
      "area_stats": [
        { "area_name": "직업기초능력", "pass_rate": 92.5 },
        { "area_name": "전문기술역량", "pass_rate": 88.0 },
        { "area_name": "인성/직업의식", "pass_rate": 95.0 },
        { "area_name": "인문학적 소양", "pass_rate": 84.5 },
        { "area_name": "외국어 능력", "pass_rate": 81.0 }
      ]
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 관리자 전용 권한 필요
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [STAT-02] 학교 인증 통계 파일 내보내기 (Bug 5 해결)
- **Method & Path**: `GET /api/v2/admin/export/stats`
- **인가(RBAC)**: 관리자 전용
- **Query Parameters**:
  - `year`: int (필수)
  - `grade`: int (선택: 학년별 분리 집계 필수 보장)
  - `format`: string (`"xlsx"` | `"csv"` | `"pdf"`)
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "통계 내보내기 파일이 생성되었습니다. (학년별 분리 집계 완료)",
    "data": {
      "download_ticket": "ticket_stat_export_8f3a",
      "download_url": "/uploads/exports/stats_2026_g2.xlsx?ticket=ticket_stat_export_8f3a",
      "file_name": "2026학년도_2학년_마이스터역량인증통계.xlsx",
      "expires_in": 60
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 관리자 전용 권한 필요
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [STAT-03] 전교생 점수 일괄 재계산 (Bug 1 해결)
- **Method & Path**: `POST /api/v2/admin/recalculate`
- **인가(RBAC)**: 관리자 전용
- **Request Body Example**:
  ```json
  {
    "year": 2026,
    "grade": 2,
    "fix_anomalies": true
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "전교생 점수 재계산 및 이상치 보정이 성공적으로 완료되었습니다.",
    "data": {
      "recalculated_count": 78,
      "fixed_anomalies_count": 2,
      "elapsed_time_ms": 1250
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 요청 파라미터 유효성 검증 실패 또는 필수 값 누락
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 관리자 전용 권한 필요
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [SYS-01] 스토리지 고아 파일 가비지 컬렉션 (GC)
- **Method & Path**: `POST /api/v2/admin/storage/gc`
- **인가(RBAC)**: 관리자 전용
- **Request Body Example**:
  ```json
  {
    "dry_run": false,
    "grace_period_hours": 1
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "스토리지 고아 파일 정리가 완료되었습니다.",
    "data": {
      "scanned_files": 1250,
      "orphan_files_found": 8,
      "deleted_files": 8,
      "freed_bytes": 41943040
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 요청 파라미터 유효성 검증 실패 또는 필수 값 누락
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 관리자 전용 권한 필요
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [SYS-02] 전역 코드북 드롭다운 데이터 조회
- **Method & Path**: `GET /api/v2/codebook`
- **인가(RBAC)**: 로그인 사용자 전원
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "전역 코드북 데이터를 조회했습니다.",
    "data": {
      "years": [2026, 2025],
      "positions": ["정담임", "부담임", "일반교사"],
      "delegated_permissions": ["EXCEL_UPLOAD", "BATCH_CONFIRM", "COMMITTEE_DELIBERATE"],
      "merit_rules": [
        { "code": "MR-01", "name": "교내 환경정화 우수", "points": 2.0 },
        { "code": "DM-05", "name": "실습실 안전수칙 위반", "points": -3.0 }
      ]
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 리소스 접근 권한 부족 또는 타인 리소스 IDOR 차단
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---

---

### [SYS-03] 소프트 삭제 데이터 영구 정리 (Purge)
- **Method & Path**: `POST /api/v2/admin/system/purge`
- **인가(RBAC)**: 최고 관리자 전용 (`role == "admin"`)
- **Request Body JSON Schema**:
  ```json
  {
    "type": "object",
    "properties": {
      "target": { "type": "string", "enum": ["all", "soft_deleted", "expired_students"], "default": "all" },
      "retention_days": { "type": "integer", "minimum": 1, "maximum": 3650, "default": 730, "description": "유예 보관 일수 (기본 2년)" },
      "dry_run": { "type": "boolean", "default": true, "description": "시뮬레이션 모드 여부 (기본 true)" }
    }
  }
  ```
- **Request Body Example**:
  ```json
  {
    "target": "all",
    "retention_days": 730,
    "dry_run": true
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "영구 정리 대상 시뮬레이션 결과를 조회했습니다.",
    "data": {
      "dry_run": true,
      "expired_students": 2,
      "deleted_submissions": 10,
      "deleted_volunteer_plans": 1,
      "deleted_volunteer_records": 3,
      "deleted_merits": 4,
      "deleted_files": 0
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 잘못된 target 값
  - `401 UNAUTHORIZED`: 미인증
  - `403 FORBIDDEN`: 최고 관리자 전용
  - `503 SERVICE_UNAVAILABLE`: 영구 삭제 트랜잭션 오류


### [AI-01] 제출 증빙 5개 영역 자동 분류 및 추천
- **Method & Path**: `POST /api/v2/ai/classify-submission`
- **인가(RBAC)**: 로그인 사용자 전원
- **Request Body Example**:
  ```json
  {
    "detail": "2026 정보처리기능사 필기 및 실기 최종 합격",
    "description": "한국산업인력공단 정기 기능사 3회차 소프트웨어 개발 전공 자격증 취득"
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "AI 증빙 자동 분류 결과입니다.",
    "data": {
      "recommended_area_id": 2,
      "recommended_area_name": "전문기술역량",
      "recommended_item_id": 105,
      "recommended_item_name": "정보처리기능사 취득",
      "confidence": 0.98,
      "reason": "국가기술자격증 정보처리기능사는 2영역 전문기술역량 공식 지표에 해당합니다.",
      "analysis_source": "LLM_GEMINI",
      "fallback_used": false
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 요청 파라미터 유효성 검증 실패 또는 필수 값 누락
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 리소스 접근 권한 부족 또는 타인 리소스 IDOR 차단
  - `429 RATE_LIMIT_EXCEEDED`: AI 서비스 호출 빈도 제한 초과
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [AI-02] 학생 취약 영역 진단 및 맞춤 활동 추천
- **Method & Path**: `POST /api/v2/ai/student/recommendations`
- **인가(RBAC)**: 학생 본인, 교사, 관리자
- **Request Body Example**:
  ```json
  {
    "student_id": 101
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "맞춤형 활동 추천 결과를 생성했습니다.",
    "data": {
      "student_id": 101,
      "unmet_areas": ["외국어 능력"],
      "recommendations": [
        {
          "area_name": "외국어 능력",
          "item_name": "TOEIC Speaking Level 6 취득",
          "guide": "방학 중 교내 어학캠프 참여 시 30점 추가 인정 가능",
          "estimated_score": 40.0
        }
      ],
      "analysis_source": "LLM_GEMINI",
      "fallback_used": false
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 요청 파라미터 유효성 검증 실패 또는 필수 값 누락
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 관리자 전용 권한 필요
  - `429 RATE_LIMIT_EXCEEDED`: AI 서비스 호출 빈도 제한 초과
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [AI-03] 학생 맞춤형 RAG 상담 챗봇
- **Method & Path**: `POST /api/v2/ai/student/chat`
- **인가(RBAC)**: 학생 본인 (`role == "student"`)
- **Request Body Example**:
  ```json
  {
    "conversation_id": "conv_stu_101_8f3a",
    "message": "선생님, 제가 졸업하기 위해서 앞으로 봉사시간이랑 외국어 점수가 얼마나 더 필요한가요?"
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "AI 답변이 생성되었습니다.",
    "data": {
      "conversation_id": "conv_stu_101_8f3a",
      "reply": "홍길동 학생, 현재 3년 누적 봉사시간은 36.5시간으로 졸업 기준인 85시간까지 **48.5시간**이 더 필요합니다. 외국어 능력 영역은 현재 140점으로 B등급을 달성 중이나, 20점을 추가 획득하면 A등급(160점)으로 상향될 수 있습니다.",
      "analysis_source": "RAG_STUDENT_CONTEXT",
      "fallback_used": false
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `403 FORBIDDEN`: 타인 소유 `conversation_id` 접근 시 즉시 차단

---

### [AI-04] 교사용 증빙 심사의견 및 배점 초안 작성
- **Method & Path**: `POST /api/v2/ai/teacher/review-draft`
- **인가(RBAC)**: 평가 권한 보유 교사
- **Request Body Example**:
  ```json
  {
    "submission_id": 205
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "심사의견 초안이 생성되었습니다.",
    "data": {
      "submission_id": 205,
      "recommended_status": "APPROVED",
      "recommended_score": 50.0,
      "teacher_comment_draft": "한국산업인력공단 발행 2026년 정기 기능사 정보처리기능사 취득 확인서 원본 대조 확인 완료. 규정에 따라 만점 50점 부여를 권장합니다.",
      "guideline_summary": "전문기술역량 제2영역 1항목 국가기술자격증 기준 준수",
      "analysis_source": "LLM_GEMINI"
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 요청 파라미터 유효성 검증 실패 또는 필수 값 누락
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 리소스 접근 권한 부족 또는 타인 리소스 IDOR 차단
  - `429 RATE_LIMIT_EXCEEDED`: AI 서비스 호출 빈도 제한 초과
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [AI-05] 교사용 학급 지도 Copilot 챗봇 (학급 격리 강제)
- **Method & Path**: `POST /api/v2/ai/teacher/chat`
- **인가(RBAC)**: 교사 (정담임은 본인 학급만 질의 가능)
- **Request Body Example**:
  ```json
  {
    "conversation_id": "conv_tch_11_2a",
    "grade": 2,
    "class_no": 1,
    "message": "우리 반에서 현재 봉사시간 85시간 달성률이 30% 미만인 취약 학생 명단과 지도 방안을 알려줘."
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "학급 지도 분석 답변이 생성되었습니다.",
    "data": {
      "conversation_id": "conv_tch_11_2a",
      "reply": "2학년 1반 담당 김교사님, 현재 학급 내 봉사시간 30% 미만 위험군 학생은 총 2명(박철수 12h, 최영희 18h)입니다. 방학 중 교내 IT 도우미 봉사(학기당 20h 이내) 및 주말 지역아동센터 봉사 사전 계획서 작성을 적극 독려하시기를 권장합니다.",
      "at_risk_students": [
        { "student_id": 105, "name": "박철수", "hours": 12.0 },
        { "student_id": 108, "name": "최영희", "hours": 18.0 }
      ],
      "analysis_source": "RAG_TEACHER_CLASS_CONTEXT",
      "fallback_used": false
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `403 FORBIDDEN_CLASS_ACCESS`: 일반 담임교사가 타 학급 번호로 질의 시 즉시 거부

---

### [AI-06] 관리자 학년도 총괄 리포트 생성
- **Method & Path**: `POST /api/v2/ai/admin/summary-report`
- **인가(RBAC)**: 관리자 전용 (`role == "admin"`)
- **Request Body Example**:
  ```json
  {
    "year": 2026,
    "grade": 2
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "학년도 총괄 분석 보고서가 생성되었습니다.",
    "data": {
      "year": 2026,
      "grade": 2,
      "status": "COMPLETED",
      "report_markdown": "# 2026학년도 2학년 마이스터 역량인증제 종합 평가 리포트\n\n## 1. 총평\n전체 2학년 학생 78명 중 82.5%가 5개 전 영역에서 B등급 이상을 획득하여 우수한 직무 기술 역량을 입증하였습니다...\n\n## 2. 영역별 취약점\n외국어 능력 영역의 미달률이 15.4%로 가장 높게 나타났으며...",
      "analysis_source": "LLM_GEMINI"
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 요청 파라미터 유효성 검증 실패 또는 필수 값 누락
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 관리자 전용 권한 필요
  - `429 RATE_LIMIT_EXCEEDED`: AI 서비스 호출 빈도 제한 초과
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


### [AI-07] 부정 의심 제출 및 이상 징후 감사
- **Method & Path**: `POST /api/v2/ai/admin/audit-anomalies`
- **인가(RBAC)**: 관리자 전용
- **Request Body Example**:
  ```json
  {
    "year": 2026,
    "threshold": 0.8,
    "limit": 50
  }
  ```
- **Response Body (`200 OK`)**:
  ```json
  {
    "status": 200,
    "code": "SUCCESS",
    "message": "AI 이상치 교차 감사가 완료되었습니다.",
    "data": {
      "year": 2026,
      "risk_score": 12.5,
      "anomaly_count": 1,
      "anomalies": [
        {
          "type": "RAPID_APPROVAL",
          "submission_id": 189,
          "student_name": "강학생",
          "item_name": "토익 850점 취득",
          "reason": "제출 후 2초 만에 야간(23:45) 승인 완료됨 (초고속 승인 이상 징후 감지)",
          "reviewer_name": "이교사",
          "confidence": 0.92
        }
      ],
      "audit_analysis": "전체 1,420건 중 1건의 초고속 심사 이상 징후가 포착되었으며 확인 조사를 권고합니다.",
      "analysis_source": "AI_AUDIT_ENGINE"
    },
    "metadata": null,
    "status_code": 200,
    "success": true,
    "error": null
  }
  ```
- **Error Responses**:
  - `400 VALIDATION_ERROR`: 요청 파라미터 유효성 검증 실패 또는 필수 값 누락
  - `401 UNAUTHORIZED`: 인증 헤더 누락 또는 만료된 액세스 토큰
  - `403 FORBIDDEN`: 관리자 전용 권한 필요
  - `429 RATE_LIMIT_EXCEEDED`: AI 서비스 호출 빈도 제한 초과
  - `503 SERVICE_UNAVAILABLE`: Redis/DB 일시적 장애 또는 Fail-Closed 차단

---


## 10. 파트 D 해야 할 일 목록 (TODO / 구현 체크리스트)

- [ ] **D-1. 진급 마법사 4단계 (Step 1~4) 엔진 구현**:
  - [ ] 불변 고유키(`student_id`, `uuid`) 기반 매칭 알고리즘 구현
  - [ ] 반편성 Excel 파싱 및 Dry-Run Preview 시뮬레이션 라우터 구현 (정상진급, 졸업, 전입, 전출, 유급 자동 분류)
  - [ ] 관리자 수동 예외 보정 및 새 학년도 `student_academic_records` 원자적 일괄 생성 트랜잭션 구현
  - [ ] 교사 담임/위임 권한 재배정 일괄 갱신 모듈 구현
- [ ] **D-2. 졸업생 2년 보관 규정 (`retention_until`) 및 GC 구현**:
  - [ ] 3학년 졸업 처리 시 `retention_until` 2년 자동 부여 로직 개발
  - [ ] `GET /api/v2/admin/graduates` 2년치 보관 조회 API 구현
  - [ ] 보관 기한 만료 데이터 영구 익명화 및 스토리지 파일 삭제 GC 스케줄러 구현
- [ ] **D-3. 사용자 계정/초대 관리 및 Soft-Delete 구현**:
  - [ ] 학생/교원 명단 Excel 일괄 등록 라우터 개발
  - [ ] 초대 코드 발급, 유효시간 검증, 폐기 모듈 개발
  - [ ] 계정 비활성화(Soft-Delete) 및 복구(Restore) API 구현
- [ ] **D-4. NEIS 교육행정정보시스템 연동 모듈 구현**:
  - [ ] NEIS Open API 기반 학교 정보, 개설 학급, 교원 조회 클라이언트 구현
  - [ ] NEIS 학생 명렬 일괄 동기화 트랜잭션 구현
  - [ ] NEIS 생활기록부 세특 반영 양식(TXT/XLSX) 내보내기 티켓 엔진 구현
- [ ] **D-5. 대용량 비동기 배치 (Task) 및 SSE 진행률 스트림 구축**:
  - [ ] `batch_tasks` 테이블 및 Task ID 발급/상태 관리 모듈 구현
  - [ ] `text/event-stream` SSE 프로토콜 기반 3초 keep-alive 및 실시간 진행률 스트림 구현
  - [ ] 행별 오류 검증 결과 UTF-8 BOM 에러 CSV 생성 및 60초 티켓 연동
- [ ] **D-6. 통계 내보내기 학년 분리 집계 (Bug 5 해결)**:
  - [ ] `export/stats`에서 `certification_areas.grade` 그룹핑을 통한 학년 분리 집계 쿼리 전면 개편
  - [ ] 학년별 인원 및 점수 왜곡 방지 단위 테스트 작성
- [ ] **D-7. 전교생 점수 재계산 SQL 컬럼 정합성 보완 (Bug 1 해결)**:
  - [ ] `recalculate` 실행 시 `submissions_logs` 실제 스키마 컬럼에 맞춘 INSERT 쿼리 수정 (500 에러 해결)
  - [ ] 이상치 보정(`fix_anomalies`) 옵션 트랜잭션 테스트 완료
- [ ] **D-8. AI 서비스 6종 연동 및 PII 마스킹 / 25초 타임아웃 Fallback 구축**:
  - [ ] 개인정보(주민번호, 전화번호) 정규식 마스킹 인터셉터 개발
  - [ ] 외부 LLM 호출 25초 타임아웃 및 장애 시 내장 키워드 매칭 엔진 Fallback 구현
  - [ ] 증빙 자동 분류, 취약 영역 활동 추천, 학생 RAG 챗봇(대화방 ID 소유권 검증) 구현
  - [ ] 교사용 심사의견 초안, 교사용 학급 지도 Copilot(학급 격리 강제) 구현
  - [ ] 관리자 총괄 리포트 생성 및 5대 부정 의심 룰 기반 이상치 감사 엔진 구현
- [ ] **D-9. 전역 코드북 드롭다운 캐시 API 구현**:
  - [ ] `/api/v2/codebook` 라우터 개발 (학년도, 직책, 위임권한, 규정 항목 통합 반환)

## Part C 최종 구현 규약 (2026-12-17, #37)

기존 예시와 충돌하는 구현 세부 규약은 이 절과 동기화된 OpenAPI의 `PartC*` DTO를 기준으로 한다. Part C 36개 API(기존 Part A unread-count 1개 재사용)의 경로를 모두 연결했다. Part A stream-ticket은 별도 범위다.

- **VOL-18~20**: 승인 `approved_hours`만 합산한다. 삭제/미승인/징계/비산입을 누적에서 제외하고 `calculator` SSOT의 충족 판정을 사용한다. 학생/학생 상세는 공통 `VolunteerStats` DTO를 쓰며 `goal_hours`/`target_hours`, `achievement_percentage`/`fulfillment_rate`, `is_satisfied`/`is_85h_fulfilled`는 같은 값을 제공한다. 교사 상세/요약은 조회 학년도 담임 배정으로 학급을 격리한다. `year`를 생략하면 ACTIVE 기준으로 인가한다. 집계 자체는 학생의 재학 중 누적이다. `semester_assistant_hours`는 조회 연도의 현재 KST 월에 해당하는 학기(3~8월 1학기, 나머지 2학기)만 집계한다. 요약은 `{total,items}`이며 size 최대100, page 최대10000이다.
- **VOL-22~23**: GET은 year 선택, 기본 ACTIVE. PUT은 ACTIVE 학년도 관리자로 제한한다. `volunteer_criteria`에 저장하며 미설정 연도는 공식 기본값을 쓴다. 졸업 목표 시간(`total_target_hours` → DB/응답 `graduation_goal_hours`, 마이그레이션 `0010_volunteer_goal_hours`)은 0.5~999.5h(0.5h 단위, 기본 85h)로 설정할 수 있으며, 평일 기본 최대2h·예외/휴일 최대8h·도우미 최대20h이며 0.5h 단위로 강화만 허용한다. 설정 변경 이후의 계획 작성/수정/승인과 실적 신청/승인/직접 부여/Excel 확정에 적용한다. 과거 승인 실적은 소급 감액하지 않는다. 계획 반려/취소는 상한 강화 때문에 차단하지 않는다. GET/PUT 응답은 `CriteriaView`의 동일 필드명을 사용한다.
- **VOL-16~17**: 관리자 및 EXCEL_UPLOAD 위임 교사만 허용합니다. 위임을 미리보기와 확정 시 각각 재검증합니다. 숫자형 UID·확인번호는 15자리 이하의 음이 아닌 정수일 때만 십진 문자열로 읽는다. 앞에 0이 있거나 16자리 이상인 식별자는 텍스트 셀로 입력한다. 미리보기는 같은 학생·날짜에서 먼저 통과한 행의 시간을 합산하고 확정은 최신 원장으로 재검증한다. 아래 표준 교환 템플릿 `.xlsx`를 지원한다. 공급자별 원시 다운로드 파일의 임의 열/이름을 추측하지 않으며 이 템플릿으로 정규화한다. source_type은 `1365`/`NEIS`, 1시트·헤더 제외 최대500행·9열이다. 수식/하이퍼링크/외부 링크/추가 시트는 거부하고 Zip Bomb/압축 해제/셀 상한을 코어로 검사한다. 오류 리포트에는 행 번호와 코드만 반환한다. 학생 이름·UID 원문은 오류/감사 로그에 남기지 않는다.
- Excel 미리보기는 사용자·용도·ACTIVE 연도에 바인딩된 600초 토큰이다. `skip_errors=false`에서 오류가 있으면 거부한다. 확정 시도에 토큰을 한 번 소비하며 실패 후에도 새 미리보기가 필요하다. 확정 시 최신 역할/학적/연도/일일 예산을 재검증하고 유효 행 전체를 하나의 트랜잭션으로 반영한다. 미리보기 후 원장이 바뀌어 확정 중 일일 합산 상한을 초과하면 전체 롤백된다. 서로 다른 토큰의 동시 확정도 UNIQUE 키로 중복을 차단한다. 원본 다인 Excel은 삭제하며 개인 첨부로 공유하지 않는다.
- **PNT-01/A/B/C**: 카탈로그 code/name은 DB rule_code/title, description은 신규 TEXT 컬럼이다. 규칙 points는 MERIT 양수/DEMERIT 음수이며 0/NaN/무한대/소수 둘째 자리 초과를 거부한다. 활성/비활성 목록은 year(기본 ACTIVE), type, is_active 필터를 지원하고 한 응답 최대1000개다. PUT은 필드 부분 갱신을 허용하며 null은 description과 related_area에만 허용한다. DELETE는 비활성화다. 기부여 내역은 규칙 개정에 소급 변경되지 않는다.
- **PNT-01**: 규정 생성·수정·조회에서 `related_area`를 지원한다. 수정에서 생략하면 기존 값을 유지하며 null은 연결을 해제한다. 변경은 이미 부여된 상벌점의 영역을 바꾸지 않는다.
- **PNT-02~05**: 신규 점수/부여 교사/연도는 서버가 결정한다. `related_area`를 보낼 경우 선택한 마스터의 값과 동일해야 한다. DB points는 양의 magnitude와 type +/-로 저장하고 API는 signed points와 MERIT/DEMERIT를 반환한다. 신규 응답은 `point_id`와 호환 `merits_point_id`를 함께 제공한다. 목록/변경 DTO는 `PointView` 기준이다. PATCH는 부호 변경 없이 points/reason/occurred_at 부분 수정만 허용하고 null/빈 변경을 거부한다. 신규는 ACTIVE, 수정/삭제는 ACTIVE/GRACE_PERIOD만 허용한다. 날짜는 해당 학년도 3/1~다음해2월 말 안이어야 한다. 부여자는 코어 인가를 잠금 아래 재검증한다. 생성/수정/삭제와 `merits_log`/감사/알림은 같은 트랜잭션이다.
- **PNT-07/10·20점 알림**: 순벌점은 calculator의 `calculate_merit_totals` Decimal 원액을 사용한다. 표시 반올림은 임계 판정에 쓰지 않는다. 당해 연도 학생 행 잠금 아래 기본 정담임/부담임+DEMERIT_ALERT_RECEIVER 교사에게 수신자별 한 번 발송한다. 관리자는 수신하지 않는다. 삭제/감액 후 재상승해도 같은 단계는 재발송하지 않는다. 신규 학년도에 기본10/20 임계 행을 최초 쓰기 때 초기화하며 기존 비활성 설정은 보존한다. 관리자는 전체 학급을 조회하고 위임 교사는 담당 학급 외에 본인이 받은 해당 단계 알림의 학생만 조회한다. 패널은 level10/20, year/grade/class_no 및 제한된 page/size를 지원한다.
- 모든 신규 경로는 JWT 선검증·실시간 Actor·일반60회/분 및 쓰기20회/분(POST/PUT/PATCH/DELETE) 공통 예산, Strict DTO, SrFormat 8필드, PII 없는 감사 로그를 적용한다. Decimal 연산과 JSON 숫자 표시는 분리한다.

### Excel 표준 교환 템플릿

첫 행은 다음 영문 헤더를 순서대로 사용한다. 앞6개는 필수, 뒤3개는 선택이며 생략 시 False/False/None이다.

| 열 | 값 |
| --- | --- |
| student_uid | 서버의 불변 학생 UID (이름/변동 학번 추측 금지) |
| confirmation_number | 공급자 내에서 활동 행을 유일하게 식별하는 **불변 외부 ID**. 여러 활동이 담긴 확인서라면 확인서ID:활동ID처럼 행별 ID로 정규화 |
| title | 활동명, 최대200자 |
| organization | 기관명, 최대150자 |
| activity_date | Excel 날짜 또는 YYYY-MM-DD |
| approved_hours | 0.5~8h, 0.5h 단위 |
| verified_is_holiday | 교사가 확인한 휴일 여부 |
| verified_has_no_classes | 교사가 확인한 수업 없는 날 여부 |
| verified_special_reason | 교사가 확인한 평일 예외 사유, 최대255자 |

중복 키는 학생ID+공급자+불변 외부ID의 SHA-256이다. 제목/날짜/시간을 바꿔 재업로드해도 같은 ID는 재반영되지 않는다. 공급자 간 다른 외부ID가 같은 실세계 활동인지의 진위 판단은 담당 교사의 업무이며 자동 진위 검증을 제공하지 않는다. 학생 UID는 토큰의 서버측 미리보기 데이터에서만 사용하고 응답/감사에는 노출하지 않는다.

### 배포·마이그레이션

현재 DDL은 38테이블이며 신규 `volunteer_criteria`, `volunteer_import_entries`, `merit_rules.description`을 포함한다. 기존 DB는 원격 develop의 `0003_user_policy_consents`에서 `alembic upgrade head`로 `0003_partc_criteria_imports`를 적용한다. 최신 databases_v2.sql로 신규 초기화했다면 `alembic stamp head`를 사용한다. 0003은 최신 DDL에 이미 존재하는 필드/테이블도 처리하며 실제 MySQL에서 upgrade/downgrade/upgrade를 검증한다. downgrade는 신규 설정/중복 이력을 삭제하므로 운영 롤백 전 별도 백업이 필요하다. core 변경은 모든 정상 XLSX가 `.tmp` 확장자 때문에 거부되던 공통 결함을 수정한 최소 스트림 전달 변경뿐이다.
