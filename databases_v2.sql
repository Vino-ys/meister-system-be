SET NAMES utf8mb4;

-- ============================================================================
-- 마이스터 역량인증제 데이터베이스 스키마 v2.0 (MySQL 8.0+)
-- V2 계약서(5대 영역·동적 급간·봉사시간 통합·상벌점·교사 위임 권한·일회용 임시 항목·낙관적 락·비동기 배치) 동기화
-- ============================================================================

CREATE TABLE academic_years
(
  year_id             INT  NOT NULL AUTO_INCREMENT COMMENT '학년도 ID',
  year                INT  NOT NULL COMMENT '대상 연도',
  is_activated        BOOL NULL     DEFAULT FALSE COMMENT '학년도 활성 여부 (ACTIVE 시 TRUE)',
  status              ENUM('ACTIVE', 'GRACE_PERIOD', 'CLOSED') NOT NULL DEFAULT 'CLOSED' COMMENT '학년도 운영 상태',
  copied_from_year_id INT  NULL     COMMENT '기준 복제 원본 학년도 ID',
  archived_at         DATETIME NULL COMMENT '학년도 마감/보관 시각',
  created_at DATETIME NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE INDEX uq_single_active ((CASE WHEN status='ACTIVE' THEN 1 ELSE NULL END)),
  PRIMARY KEY (year_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '학년도 관리 테이블';

ALTER TABLE academic_years
  ADD CONSTRAINT UQ_year UNIQUE (year);

CREATE TABLE certification_policies
(
  policy_id               INT          NOT NULL AUTO_INCREMENT COMMENT '인증 판정 정책 ID',
  year_id                 INT          NOT NULL COMMENT '대상 학년도(기수) ID',
  min_total_score         DECIMAL(6,2) NULL     COMMENT '졸업 인증 최소 총점 (NULL이면 총점 하한 미적용)',
  required_min_area_grade VARCHAR(10)  NOT NULL DEFAULT 'B' COMMENT '전 영역 최소 요구 등급 (예: B, A)',
  min_achieved_area_count TINYINT      NULL     COMMENT '전 영역 달성 기준 (NULL 또는 5만 허용, 계산기 검증)',
  pass_grades_json        JSON         NULL     COMMENT '인정 통과 등급 목록 (예: ["S","A","B"])',
  rule_description        TEXT         NULL     COMMENT '관리자용 판정 기준 설명 메모',
  updated_at              DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (policy_id),
  CONSTRAINT UQ_cert_policy_year UNIQUE (year_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '학년도별 최종 인증 판정 기준 정책 테이블';

CREATE TABLE certification_areas
(
  area_id       INT          NOT NULL AUTO_INCREMENT COMMENT '인증 영역 고유 ID',
  year_id       INT          NOT NULL COMMENT '대상 학년도(기수) ID',
  grade         TINYINT      NOT NULL DEFAULT 0 COMMENT '대상 학년 (0: 3년 누적 공통, 1~3: 학년별 영역 — Bug 5 학년 분리 집계 지원)',
  name          VARCHAR(60)  NOT NULL COMMENT '인증 영역',
  description   TEXT         NULL COMMENT '영역 설명',
  ratio_pct     DECIMAL(5,2) NULL     COMMENT '영역 배점 비율 (%)',
  max_score     DECIMAL(6,2) NOT NULL COMMENT '영역 3년 누적 최대 배점',
  display_order TINYINT      NOT NULL DEFAULT 0 COMMENT '화면 표시 순서',
  PRIMARY KEY (area_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '인증 영역 관리 테이블 (학년별·3년 누적 단위)';

CREATE TABLE area_grade_thresholds
(
  threshold_id    INT          NOT NULL AUTO_INCREMENT COMMENT '등급 커트라인 고유 ID',
  year_id         INT          NOT NULL COMMENT '대상 학년도 ID',
  grade           TINYINT      NOT NULL DEFAULT 0 COMMENT '대상 학년 (0: 3년 누적 공통, 1~3: 특정 학년)',
  area_id         INT          NOT NULL COMMENT '인증 영역 ID',
  s_threshold_pct DECIMAL(5,2) NOT NULL DEFAULT 90.00 COMMENT 'S등급 최소 달성 비율 (%)',
  a_threshold_pct DECIMAL(5,2) NOT NULL DEFAULT 80.00 COMMENT 'A등급 최소 달성 비율 (%)',
  b_threshold_pct DECIMAL(5,2) NOT NULL DEFAULT 70.00 COMMENT 'B등급 최소 달성 비율 (%)',
  s_min_score     DECIMAL(6,2) NULL     COMMENT 'S등급 최소 절대점수 (선택)',
  a_min_score     DECIMAL(6,2) NULL     COMMENT 'A등급 최소 절대점수 (선택)',
  b_min_score     DECIMAL(6,2) NULL     COMMENT 'B등급 최소 절대점수 (선택)',
  updated_at      DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (threshold_id),
  CONSTRAINT UQ_year_grade_area UNIQUE (year_id, grade, area_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '학년·영역별 동적 등급(S/A/B) 커트라인 테이블';

CREATE TABLE evaluation_item_groups
(
  group_id         INT          NOT NULL AUTO_INCREMENT COMMENT '평가 항목 통합 그룹 고유 ID',
  area_id          INT          NOT NULL COMMENT '상위 인증 영역 ID',
  name             VARCHAR(100) NOT NULL COMMENT '통합 그룹명 (예: 외국어공인인증, 직업기초능력평가)',
  max_score        DECIMAL(6,2) NOT NULL COMMENT '그룹 통합 3년 누적 최대 인정 점수',
  aggregation_type ENUM('SUM_CAP', 'BEST_ONLY', 'BEST_WITH_BONUS') NOT NULL DEFAULT 'SUM_CAP' COMMENT '하위 항목 점수 합산 방식',
  rule_config      JSON         NULL     COMMENT '그룹 단위 복합 배점 설정',
  PRIMARY KEY (group_id),
  CONSTRAINT UQ_area_group_name UNIQUE (area_id, name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '평가 항목 상위 통합 한도 그룹 테이블';

CREATE TABLE evaluation_items
(
  item_id               INT          NOT NULL AUTO_INCREMENT COMMENT '고유 ID',
  area_id               INT          NOT NULL COMMENT '인증 영역 고유 ID',
  group_id              INT          NULL     COMMENT '상위 통합 한도 그룹 ID (evaluation_item_groups 참조)',
  name                  VARCHAR(100) NULL     COMMENT '평가 항목 이름',
  target_grade          TINYINT      NULL     DEFAULT 0 COMMENT '대상 학년 (0: 전학년 누적, 1~3: 특정 학년 전용)',
  target_semester       TINYINT      NOT NULL DEFAULT 0 COMMENT '대상 학기 (0: 전체, 1~6: 특정 학기)',
  max_score             DECIMAL(5,2) NULL     COMMENT '3년 누적 최대 제한 점수',
  max_score_per_grade   DECIMAL(5,2) NULL     COMMENT '학년별 최대 제한 점수 (NULL이면 학년 제한 없이 3년 누적 max_score만 적용)',
  unit_type             VARCHAR(20)  NULL     COMMENT '측정 단위 (SCORE, HOURS, COUNT, GRADE, TEXT)',
  max_count_per_year    SMALLINT     NULL     COMMENT '연간 최대 인정 횟수',
  display_order         INT          NOT NULL DEFAULT 0 COMMENT '화면 표시 순서',
  scoring_type          TINYINT      NOT NULL COMMENT '점수 산정 방식',
  aggregation_scope     ENUM('CUMULATIVE_3Y', 'PER_GRADE', 'PER_SEMESTER') NOT NULL DEFAULT 'CUMULATIVE_3Y' COMMENT '점수 집계 단위 (3년 누적 / 학년별 합산 / 학기별 합산)',
  requires_evidence     BOOL         NOT NULL DEFAULT TRUE,
  rule_config           JSON         NULL     COMMENT '복합 배점 룰 설정 (가산점 캡, 감쇄비율 등)',
  is_temporary          BOOL         NOT NULL DEFAULT FALSE COMMENT '교사 임의 부여용 일회용 임시 항목 여부',
  created_by_teacher_id INT          NULL     COMMENT '임시 항목 생성 교사 ID',
  is_consumed           BOOL         NOT NULL DEFAULT FALSE COMMENT '일회용 임시 항목 사용 완료 여부',
  is_active             BOOL         NULL     DEFAULT FALSE COMMENT '활성 상태',
  PRIMARY KEY (item_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '세부 평가 항목 테이블';

CREATE TABLE evaluation_target_subjects
(
  subject_id    INT          NOT NULL AUTO_INCREMENT COMMENT '인정 과목 고유 ID',
  item_id       INT          NOT NULL COMMENT '평가 항목 ID',
  target_grade  TINYINT      NOT NULL COMMENT '대상 학년 (1, 2, 3)',
  subject_group VARCHAR(60)  NOT NULL COMMENT '교과군 (예: 정보·통신, 전기·전자, 영어, 국어)',
  subject_name  VARCHAR(100) NOT NULL COMMENT '과목명 (예: 프로그래밍(JAVA), 디지털 논리 회로)',
  is_active     BOOL         NOT NULL DEFAULT TRUE COMMENT '인정 여부',
  PRIMARY KEY (subject_id),
  CONSTRAINT UQ_item_grade_subject UNIQUE (item_id, target_grade, subject_name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '교과성적 평가 인정 과목 테이블';

CREATE TABLE scoring_rules
(
  rule_id         INT           NOT NULL AUTO_INCREMENT COMMENT '고유 ID',
  item_id         INT           NOT NULL COMMENT '평가 항목 고유 ID',
  rule_type       ENUM('EXACT', 'RANGE_MIN', 'RANGE_MAX', 'RANGE_BETWEEN', 'GRADE', 'UNIT_RATE', 'DEDUCTION', 'KEYWORD') NOT NULL DEFAULT 'EXACT' COMMENT '규칙 판정 유형',
  condition_value VARCHAR(100)  NULL     COMMENT '조건값 (표시 및 텍스트 매칭용)',
  min_value       DECIMAL(10,2) NULL     COMMENT '구간 하한값 (이상)',
  max_value       DECIMAL(10,2) NULL     COMMENT '구간 상한값 (이하)',
  grade_label     VARCHAR(20)   NULL     COMMENT '매핑 성취 등급 또는 수준 (S, A, B, IL 등)',
  target_grade    TINYINT       NOT NULL DEFAULT 0 COMMENT '적용 학년 (0: 전체, 1~3: 특정 학년)',
  target_semester TINYINT       NOT NULL DEFAULT 0 COMMENT '적용 학기 (0: 전체, 1~6: 특정 학기)',
  extra_tag       VARCHAR(50)   NULL     COMMENT '부가 구분 태그 (예: 전국, 시도)',
  score           DECIMAL(5,2)  NOT NULL COMMENT '부여 점수 (단가/감점 포함)',
  sort_order      INT           NOT NULL DEFAULT 0 COMMENT '규칙 평가 우선순위',
  PRIMARY KEY (rule_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '상세 점수 기준 테이블';

CREATE TABLE users
(
  uuid                 VARCHAR(36)  NOT NULL COMMENT '유저 고유 ID',
  id                   VARCHAR(50)  NOT NULL COMMENT '유저 ID',
  password             VARCHAR(255) NOT NULL COMMENT '유저 PW',
  email                VARCHAR(320) NULL     COMMENT '유저 이메일',
  role                 TINYINT      NOT NULL COMMENT '학생 / 교사 / 관리자 구분',
  must_change_password BOOL         NOT NULL DEFAULT TRUE COMMENT '첫 로그인 또는 초기화 후 비밀번호 강제 변경 여부',
  password_changed_at  DATETIME     NULL     COMMENT '최종 비밀번호 변경 시각',
  password_reset_by    VARCHAR(36)  NULL     COMMENT '관리자 비밀번호 초기화 실행자 UUID',
  last_login_at        DATETIME     NULL     COMMENT '최종 로그인 시각',
  created_at           DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  is_deleted           BOOL         NOT NULL DEFAULT FALSE COMMENT 'soft delete',
  PRIMARY KEY (uuid)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '사용자 관리 테이블';

ALTER TABLE users
  ADD CONSTRAINT UQ_id UNIQUE (id);

ALTER TABLE users
  ADD CONSTRAINT UQ_email UNIQUE (email);

CREATE TABLE password_reset_tokens
(
  token_id   BIGINT       NOT NULL AUTO_INCREMENT COMMENT '비밀번호 재설정 토큰 ID',
  user_uuid  VARCHAR(36)  NOT NULL COMMENT '대상 유저 UUID',
  token_hash VARCHAR(255) NOT NULL COMMENT '해싱된 재설정 토큰',
  expires_at DATETIME     NOT NULL COMMENT '만료 시각',
  used_at    DATETIME     NULL     COMMENT '사용 완료 시각',
  created_at DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (token_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '비밀번호 찾기/재설정 토큰 관리 테이블';

CREATE TABLE user_policy_consents
(
  consent_id     BIGINT                   NOT NULL AUTO_INCREMENT COMMENT '동의 이력 ID',
  user_uuid      VARCHAR(36)              NOT NULL COMMENT '유저 UUID',
  policy_type    ENUM('TERMS', 'PRIVACY') NOT NULL COMMENT '문서 유형 (이용약관 / 개인정보처리방침)',
  policy_version VARCHAR(20)              NOT NULL COMMENT '동의한 문서 버전 또는 시행일',
  agreed         BOOL                     NOT NULL DEFAULT TRUE COMMENT '동의 여부',
  agreed_at      DATETIME                 NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT '동의 시각',
  PRIMARY KEY (consent_id),
  UNIQUE KEY uq_user_policy_version (user_uuid, policy_type, policy_version),
  KEY idx_user_policy_consents_user (user_uuid)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '사용자 약관·개인정보 동의 이력 테이블';

CREATE TABLE invitations
(
  invitation_id   INT          NOT NULL AUTO_INCREMENT COMMENT '초대 코드 고유 ID',
  code            VARCHAR(64)  NOT NULL COMMENT '초대 코드 문자열',
  role            TINYINT      NOT NULL DEFAULT 0 COMMENT '가입 역할 (0: student, 1: teacher, 2: admin)',
  target_year     INT          NULL     COMMENT '대상 학년도',
  max_uses        INT          NOT NULL DEFAULT 1 COMMENT '최대 사용 가능 횟수',
  used_count      INT          NOT NULL DEFAULT 0 COMMENT '누적 사용 횟수',
  is_used         BOOL         NOT NULL DEFAULT FALSE COMMENT '사용 완료 여부',
  reason          VARCHAR(255) NULL     COMMENT '발급 사유 및 메모',
  expires_at      DATETIME     NOT NULL COMMENT '만료 시각',
  revoked_at      DATETIME     NULL     COMMENT '관리자 폐기 시각',
  created_by_uuid VARCHAR(36)  NULL     COMMENT '발급 관리자 UUID',
  created_at      DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT '발급 시각',
  PRIMARY KEY (invitation_id),
  CONSTRAINT UQ_invitations_code UNIQUE (code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '회원가입 초대 코드 관리 테이블';

CREATE TABLE students
(
  uuid              VARCHAR(36)  NULL     COMMENT '유저 고유 ID',
  student_id        INT          NOT NULL AUTO_INCREMENT COMMENT '학생 고유 ID',
  student_uid       VARCHAR(30)  NOT NULL COMMENT '학년이 바뀌어도 변하지 않는 학생 불변 고유번호',
  admission_year    SMALLINT     NOT NULL COMMENT '입학년도 (기수 — 3년 누적 기준표 매핑용)',
  name              VARCHAR(20)  NOT NULL COMMENT '학생 이름',
  email             VARCHAR(255) NOT NULL COMMENT '학생 이메일',
  enrollment_status ENUM('ENROLLED', 'GRADUATED', 'TRANSFERRED_OUT', 'LEAVE_OF_ABSENCE', 'DROPPED_OUT', 'RETAINED') NOT NULL DEFAULT 'ENROLLED' COMMENT '학적 변동 상태',
  graduated_at      DATE         NULL     COMMENT '졸업일 (또는 제적/전출 확정일)',
  retention_until   DATE         NULL     COMMENT '졸업/제적 후 데이터 보존 만료일 (기본 +2년)',
  is_deleted        BOOL         NULL     DEFAULT FALSE COMMENT 'Soft Delete',
  PRIMARY KEY (student_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '학생 정보 관리 테이블';

ALTER TABLE students
  ADD CONSTRAINT UQ_students_uuid UNIQUE (uuid);

ALTER TABLE students
  ADD CONSTRAINT UQ_students_email UNIQUE (email);

ALTER TABLE students
  ADD CONSTRAINT UQ_students_uid UNIQUE (student_uid);

CREATE TABLE student_academic_records
(
  record_id     INT         NOT NULL AUTO_INCREMENT,
  student_id    INT         NOT NULL COMMENT '학생 고유 ID',
  year_id       INT         NOT NULL COMMENT '학년도 ID',
  department    VARCHAR(60) NULL     COMMENT '소속 학과/계열 (예: 공통과정, 소프트웨어개발과, 임베디드소프트웨어과)',
  grade         TINYINT     NOT NULL,
  class         TINYINT     NOT NULL,
  number        TINYINT     NOT NULL,
  record_status ENUM('ACTIVE', 'PROMOTED', 'RETAINED', 'TRANSFERRED_IN', 'TRANSFERRED_OUT', 'LEAVE', 'DROPPED_OUT', 'GRADUATED') NOT NULL DEFAULT 'ACTIVE' COMMENT '해당 학년도 학적 상태',
  PRIMARY KEY (record_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '학생 학년도별 학적 이력 테이블';

CREATE TABLE teachers
(
  uuid        VARCHAR(36)  NULL     COMMENT '유저 고유 ID',
  teachers_id INT          NOT NULL AUTO_INCREMENT COMMENT '교사 고유 ID',
  name        VARCHAR(20)  NOT NULL COMMENT '교사 성명',
  position    ENUM('정담임', '부담임', '일반교사') NOT NULL DEFAULT '일반교사' COMMENT '교사 직책 (부서/교과전담 폐지)',
  grade       TINYINT      NULL     COMMENT '담당 학년',
  class       TINYINT      NULL     COMMENT '담당 반',
  email       VARCHAR(255) NOT NULL COMMENT '교사 이메일',
  is_deleted  BOOL         NULL     DEFAULT FALSE COMMENT 'Soft Delete',
  PRIMARY KEY (teachers_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '교사 정보 관리 테이블';

ALTER TABLE teachers
  ADD CONSTRAINT UQ_teachers_uuid UNIQUE (uuid);

ALTER TABLE teachers
  ADD CONSTRAINT UQ_teachers_email UNIQUE (email);

CREATE TABLE teacher_yearly_assignments
(
  assignment_id INT         NOT NULL AUTO_INCREMENT COMMENT '학년도별 교사 배정 고유 ID',
  teacher_id    INT         NOT NULL COMMENT '교사 고유 ID',
  year_id       INT         NOT NULL COMMENT '대상 학년도 ID',
  position      ENUM('정담임', '부담임', '일반교사') NOT NULL DEFAULT '일반교사' COMMENT '해당 학년도 교사 직책',
  grade         TINYINT     NULL     COMMENT '해당 학년도 담당 학년',
  class         TINYINT     NULL     COMMENT '해당 학년도 담당 반',
  is_active     BOOL        NOT NULL DEFAULT TRUE COMMENT '활성 배정 여부',
  created_at    DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (assignment_id),
  CONSTRAINT UQ_teacher_year UNIQUE (teacher_id, year_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '학년도별 교사 담임/직책 배정 이력 테이블';

CREATE TABLE teacher_delegated_permissions
(
  delegation_id   INT         NOT NULL AUTO_INCREMENT COMMENT '위임 권한 고유 ID',
  teacher_id      INT         NOT NULL COMMENT '위임 대상 교사 ID',
  permission_code ENUM('EXCEL_UPLOAD', 'BATCH_CONFIRM', 'COMMITTEE_DELIBERATE', 'DEMERIT_ALERT_RECEIVER') NOT NULL COMMENT '관리자 위임 권한 코드',
  granted_by_uuid VARCHAR(36) NOT NULL COMMENT '권한 부여 관리자 UUID',
  created_at      DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (delegation_id),
  CONSTRAINT UQ_teacher_permission UNIQUE (teacher_id, permission_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '관리자 지정 교사 위임 권한 테이블 (SUB-13/14/15, TCH-05)';

CREATE TABLE promotion_batches
(
  batch_id          INT          NOT NULL AUTO_INCREMENT COMMENT '진급 처리 배치 ID',
  source_year_id    INT          NOT NULL COMMENT '이전 학년도 ID',
  target_year_id    INT          NOT NULL COMMENT '신규 학년도 ID',
  status            ENUM('PREVIEW', 'CONFIRMED', 'CANCELLED') NOT NULL DEFAULT 'PREVIEW' COMMENT '미리보기/확정/취소 상태',
  roster_hash       BINARY(32)   NULL UNIQUE,
  source_hash       BINARY(32)   NULL,
  previewed_at      DATETIME     NULL,
  teacher_mappings  JSON         NULL,
  uploaded_filename VARCHAR(255) NULL     COMMENT '업로드한 반편성 파일명',
  created_by        VARCHAR(36)  NULL     COMMENT '배치 생성 관리자 UUID',
  confirmed_by      VARCHAR(36)  NULL     COMMENT '최종 진급 확정 관리자 UUID',
  created_at        DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  confirmed_at      DATETIME     NULL     COMMENT '진급 확정 시각',
  PRIMARY KEY (batch_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '학년도 진급 및 반편성 배치 관리 테이블';

CREATE TABLE promotion_batch_items
(
  batch_item_id   INT          NOT NULL AUTO_INCREMENT COMMENT '진급 대상 항목 ID',
  batch_id        INT          NOT NULL COMMENT '진급 배치 ID',
  student_id      INT          NULL     COMMENT '매칭된 학생 고유 ID (신입/미매칭 시 NULL)',
  student_uid     VARCHAR(30)  NOT NULL COMMENT '불변 학생 고유번호',
  student_name    VARCHAR(20)  NOT NULL COMMENT '학생 성명',
  prev_grade      TINYINT      NULL     COMMENT '이전 학년',
  prev_class      TINYINT      NULL     COMMENT '이전 반',
  prev_number     TINYINT      NULL     COMMENT '이전 번호',
  next_grade      TINYINT      NULL     COMMENT '진급 후 학년',
  next_class      TINYINT      NULL     COMMENT '진급 후 반',
  next_number     TINYINT      NULL     COMMENT '진급 후 번호',
  next_department VARCHAR(60)  NULL     COMMENT '진급 후 학과/계열',
  change_type     ENUM('PROMOTE', 'GRADUATE', 'RETAIN', 'TRANSFER_IN', 'TRANSFER_OUT', 'LEAVE', 'DROP_OUT', 'UNMATCHED') NOT NULL COMMENT '진급/졸업/유급/전입/전출/휴학/자퇴/미매칭 구분',
  needs_review    BOOL         NOT NULL DEFAULT FALSE COMMENT '변동사항 관리자 재확인 필요 여부',
  review_note     VARCHAR(255) NULL     COMMENT '변동 사유 및 확인 메모',
  is_confirmed    BOOL         NOT NULL DEFAULT FALSE COMMENT '개별 항목 확인 완료 여부',
  PRIMARY KEY (batch_item_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '진급 미리보기 및 학적 변동 확인 상세 테이블';

CREATE TABLE student_certification_snapshots
(
  snapshot_id      INT          NOT NULL AUTO_INCREMENT COMMENT '인증 스냅샷 ID',
  student_id       INT          NOT NULL COMMENT '학생 고유 ID',
  policy_year_id   INT          NOT NULL COMMENT '적용 기준 학년도(기수) ID',
  snapshot_type    ENUM('GRADE_1', 'GRADE_2', 'GRADE_3', 'GRADUATION_FINAL') NOT NULL COMMENT '스냅샷 시점 (1~3학년 말 / 졸업 최종)',
  total_score      DECIMAL(6,2) NOT NULL DEFAULT 0.00 COMMENT '3년 누적 총점',
  is_certified     BOOL         NOT NULL DEFAULT FALSE COMMENT '최종 인증 달성 여부',
  cert_grade       VARCHAR(10)  NULL     COMMENT '종합 인증 등급 (예: S, A, 미달성)',
  area_scores_json JSON         NOT NULL COMMENT '영역별 누적 점수/등급/충족 여부 JSON 스냅샷',
  calculated_at    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT '산출 시각',
  finalized_by     VARCHAR(36)  NULL     COMMENT '최종 확정자 UUID',
  finalized_at     DATETIME     NULL     COMMENT '최종 확정 시각',
  PRIMARY KEY (snapshot_id),
  CONSTRAINT UQ_student_snapshot_type UNIQUE (student_id, snapshot_type)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '학생 3년 누적 및 졸업 최종 인증 스냅샷 테이블';

CREATE TABLE certification_awards
(
  award_id        BIGINT       NOT NULL AUTO_INCREMENT,
  student_id      INT          NOT NULL,
  year_id         INT          NOT NULL,
  serial_no       VARCHAR(100) NULL,
  award_date      DATE         NOT NULL,
  awarded_by_uuid VARCHAR(36)  NOT NULL,
  assessment_json JSON         NOT NULL,
  created_at      DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (award_id),
  CONSTRAINT uq_certification_awards_student UNIQUE (student_id),
  CONSTRAINT uq_certification_awards_serial UNIQUE (serial_no),
  CONSTRAINT fk_certification_award_student FOREIGN KEY (student_id) REFERENCES students(student_id),
  CONSTRAINT fk_certification_award_year FOREIGN KEY (year_id) REFERENCES academic_years(year_id),
  CONSTRAINT fk_certification_award_actor FOREIGN KEY (awarded_by_uuid) REFERENCES users(uuid)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '공식 인증서 수여 및 사정 스냅샷';

CREATE TABLE submissions_status
(
  status_code TINYINT     NOT NULL AUTO_INCREMENT COMMENT '자료 상태 코드',
  description VARCHAR(30) NOT NULL COMMENT '자료 상태 설명',
  PRIMARY KEY (status_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '증빙자료 상태 관리 테이블';

CREATE TABLE submission_import_batches
(
  batch_id          INT          NOT NULL AUTO_INCREMENT COMMENT '실적 일괄 등록 배치 ID',
  year_id           INT          NOT NULL COMMENT '활동 학년도 ID',
  item_id           INT          NULL     COMMENT '대상 평가 항목 ID (복수 항목 시트면 NULL)',
  source_type       ENUM('TEACHER_BULK', 'NEIS_VOLUNTEER', 'NEIS_GRADE', 'EXCEL_UPLOAD') NOT NULL COMMENT '일괄 등록 유입 유형',
  uploaded_by       VARCHAR(36)  NULL     COMMENT '등록 교사/관리자 UUID',
  original_filename VARCHAR(255) NULL     COMMENT '업로드 원본 파일명',
  total_rows        INT          NOT NULL DEFAULT 0 COMMENT '전체 행 수',
  success_rows      INT          NOT NULL DEFAULT 0 COMMENT '성공 건수',
  failed_rows       INT          NOT NULL DEFAULT 0 COMMENT '실패 건수',
  created_at        DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (batch_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '교사 실적 및 NEIS 봉사시간 일괄 등록 배치 테이블';

CREATE TABLE submissions
(
  submission_id       INT           NOT NULL AUTO_INCREMENT COMMENT '증빙자료 고유 ID',
  student_id          INT           NOT NULL COMMENT '학생 고유 ID',
  item_id             INT           NOT NULL COMMENT '제출 대상 평가 항목',
  activity_year_id    INT           NULL     COMMENT '활동 수행 학년도 ID (academic_years 참조)',
  activity_grade      TINYINT       NULL     COMMENT '활동 당시 학년 (1, 2, 3)',
  activity_semester   TINYINT       NULL     COMMENT '활동 당시 학기 (1, 2)',
  detail              VARCHAR(200)  NULL     COMMENT '세부 활동명 또는 자격명',
  achieved_value      VARCHAR(100)  NULL     COMMENT '취득 등급/결과/수상명 (예: 교내외대회 1위, IM 3 이상)',
  numeric_value       DECIMAL(10,2) NULL     COMMENT '정량 수치 (어학점수 505, 봉사시간 1.0 등)',
  unit_type           VARCHAR(20)   NULL     COMMENT '수치 단위 (SCORE, HOURS, COUNT, GRADE)',
  organization_name   VARCHAR(150)  NULL     COMMENT '활동/발급 기관명 (예: 봉사기관, 주관기관)',
  activity_date       DATE          NULL     COMMENT '활동 및 취득일',
  file_path           VARCHAR(500)  NULL     COMMENT '파일 저장 경로',
  original_filename   VARCHAR(255)  NULL     COMMENT '업로드 원본 파일명',
  link_url            VARCHAR(500)  NULL     COMMENT '링크 주소',
  description         TEXT          NULL     COMMENT '학생의 설명',
  status_code         TINYINT       NOT NULL DEFAULT 1 COMMENT '자료 상태 코드',
  granted_score       DECIMAL(5,2)  NULL     COMMENT '최종 점수',
  reviewer_id         INT           NULL     COMMENT '검토 교사 ID',
  reviewed_at         DATETIME      NULL     COMMENT '교사 검토 일시',
  teacher_comment     TEXT          NULL     COMMENT '교사 의견',
  appeal_reason       TEXT          NULL     COMMENT '학생 이의신청 사유',
  appeal_submitted_at DATETIME      NULL     COMMENT '이의신청 접수 일시',
  appeal_reviewer_id  INT           NULL     COMMENT '2차 재심사 교사 ID',
  data_source         ENUM('STUDENT_SUBMISSION', 'TEACHER_DIRECT', 'NEIS_IMPORT') NOT NULL DEFAULT 'STUDENT_SUBMISSION' COMMENT '데이터 유입 경로 (학생 제출 / 교사 직접·일괄 등록 / NEIS 연동 업로드)',
  import_batch_id     INT           NULL     COMMENT '일괄 등록 배치 ID (submission_import_batches 참조)',
  registered_by_uuid      VARCHAR(36)   NULL     COMMENT '최초 등록자 UUID (교사 일괄 등록 등)',
  approval_stage          ENUM('DRAFT', 'SUBMITTED', 'TEACHER_CONFIRMED', 'COMMITTEE_APPROVED', 'AWARDED', 'REJECTED') NOT NULL DEFAULT 'SUBMITTED' COMMENT '공식 4단계 인증 승인 상태',
  committee_resolution_no VARCHAR(60)   NULL     COMMENT '3단계 인증위원회 심의 의결 번호',
  version                 INT           NOT NULL DEFAULT 1 COMMENT '낙관적 락 동시성 제어 버전',
  created_at              DATETIME      NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at              DATETIME      NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP COMMENT '최종 수정일시',
  is_deleted              BOOL          NULL     DEFAULT FALSE COMMENT 'Soft Delete',
  PRIMARY KEY (submission_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '증빙자료 및 인증 실적 관리 테이블';

CREATE TABLE submissions_logs
(
  log_id          INT          NOT NULL AUTO_INCREMENT COMMENT '기록 고유 ID',
  submission_id   INT          NOT NULL COMMENT '수정할 항목 ID',
  modifier_uuid   VARCHAR(36)  NULL     COMMENT '수정자 UUID',
  action_type     VARCHAR(20)  NOT NULL COMMENT '행위 구분',
  old_status_code TINYINT      NULL     COMMENT '변경 전 상태 코드',
  new_status_code TINYINT      NOT NULL COMMENT '변경 후 상태 코드',
  old_score       DECIMAL(5,2) NULL     COMMENT '변경 전 부여 점수',
  new_score       DECIMAL(5,2) NULL     COMMENT '변경 후 부여 점수',
  comment         TEXT         NULL     COMMENT '변경 사유',
  created_at      DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT '변경 일시',
  PRIMARY KEY (log_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '증빙자료 심사 이력 테이블';

CREATE TABLE monthly_evaluation_closures
(
  closure_id     INT         NOT NULL AUTO_INCREMENT COMMENT '월별 평가 마감 ID',
  year_id        INT         NOT NULL COMMENT '대상 학년도 ID',
  grade          TINYINT     NOT NULL DEFAULT 3 COMMENT '대상 학년 (3학년 전용)',
  eval_month     TINYINT     NOT NULL COMMENT '평가 월 (3~7)',
  is_closed      BOOL        NOT NULL DEFAULT TRUE COMMENT '마감 확정 여부',
  closed_by_uuid VARCHAR(36) NULL     COMMENT '마감 확정자 UUID (admin 또는 지정 교사)',
  comment        TEXT        NULL     COMMENT '마감 비고',
  closed_at      DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT '마감 일시',
  PRIMARY KEY (closure_id),
  CONSTRAINT UQ_monthly_eval_closure UNIQUE (year_id, grade, eval_month)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '3학년 1학기 월별 평가 차수 마감 관리 테이블';

CREATE TABLE batch_tasks
(
  task_id           VARCHAR(36)  NOT NULL COMMENT '비동기 배치 작업 UUID',
  task_type         VARCHAR(50)  NOT NULL COMMENT '배치 유형 (STUDENTS_EXCEL, TEACHERS_EXCEL, VOLUNTEER_EXCEL, SUBMISSIONS_EXCEL 등)',
  status            ENUM('PENDING', 'PROCESSING', 'SUCCESS', 'FAILED') NOT NULL DEFAULT 'PENDING' COMMENT '작업 상태',
  total_rows        INT          NOT NULL DEFAULT 0 COMMENT '전체 행 수',
  processed_rows    INT          NOT NULL DEFAULT 0 COMMENT '처리 완료 행 수',
  success_count     INT          NOT NULL DEFAULT 0 COMMENT '성공 건수',
  error_count       INT          NOT NULL DEFAULT 0 COMMENT '오류 건수',
  error_report_path VARCHAR(500) NULL     COMMENT 'UTF-8 BOM 에러 CSV 경로',
  created_by_uuid   VARCHAR(36)  NULL     COMMENT '작업 요청자 UUID',
  created_at        DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  completed_at      DATETIME     NULL     COMMENT '작업 완료 시각',
  PRIMARY KEY (task_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '대용량 Excel 비동기 배치 및 SSE 진행률 관리 테이블';

CREATE TABLE volunteer_criteria
(
 year_id INT NOT NULL PRIMARY KEY,
 graduation_goal_hours DECIMAL(5,2) NOT NULL DEFAULT 85.00,
 weekday_daily_cap_hours DECIMAL(5,2) NOT NULL DEFAULT 2.00,
 weekday_max_special_cap_hours DECIMAL(5,2) NOT NULL DEFAULT 8.00,
 holiday_daily_cap_hours DECIMAL(5,2) NOT NULL DEFAULT 8.00,
 assistant_semester_cap_hours DECIMAL(5,2) NOT NULL DEFAULT 20.00,
 CONSTRAINT fk_volunteer_criteria_year FOREIGN KEY(year_id) REFERENCES academic_years(year_id) ON DELETE CASCADE,
 CONSTRAINT ck_volunteer_criteria_bounds CHECK (
 graduation_goal_hours=85 AND weekday_daily_cap_hours>0 AND weekday_daily_cap_hours<=2
 AND weekday_max_special_cap_hours>=weekday_daily_cap_hours AND weekday_max_special_cap_hours<=8
 AND holiday_daily_cap_hours>=weekday_daily_cap_hours AND holiday_daily_cap_hours<=8
 AND assistant_semester_cap_hours>0 AND assistant_semester_cap_hours<=20)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE volunteer_plans
(
  plan_id           INT          NOT NULL AUTO_INCREMENT COMMENT '봉사 사전 계획서 고유 ID',
  student_id        INT          NOT NULL COMMENT '학생 고유 ID',
  year_id           INT          NOT NULL COMMENT '대상 학년도 ID',
  title             VARCHAR(200) NOT NULL COMMENT '봉사활동명/목적',
  location_type     ENUM('INSCHOOL', 'OUTSCHOOL') NOT NULL COMMENT '교내(INSCHOOL) / 교외(OUTSCHOOL)',
  category          ENUM('GENERAL', 'ASSISTANT') NOT NULL DEFAULT 'GENERAL' COMMENT '일반(GENERAL) / 교내도우미(ASSISTANT)',
  organization      VARCHAR(150) NOT NULL COMMENT '주관 기관/단체명',
  start_date        DATE         NOT NULL COMMENT '시작일',
  end_date          DATE         NOT NULL COMMENT '종료일',
  estimated_hours   DECIMAL(5,2) NOT NULL COMMENT '총 예정 시간',
  is_holiday        BOOL         NOT NULL DEFAULT FALSE COMMENT '휴일/공휴일 여부',
  has_no_classes    BOOL         NOT NULL DEFAULT FALSE COMMENT '수업 없는 날 여부',
  special_reason    VARCHAR(255) NULL     COMMENT '평일 2시간 초과 인정 사유',
  plan_content      TEXT         NOT NULL COMMENT '활동 세부 계획 내용',
  file_path         VARCHAR(500) NULL     COMMENT '계획서 첨부 파일 경로',
  original_filename VARCHAR(255) NULL     COMMENT '원본 파일명',
  status            ENUM('SUBMITTED', 'APPROVED', 'REJECTED', 'CANCELLED') NOT NULL DEFAULT 'SUBMITTED' COMMENT '계획서 상태',
  reviewer_id       INT          NULL     COMMENT '심사 교사 ID (정담임/부담임)',
  review_comment    TEXT         NULL     COMMENT '심사 의견',
  reviewed_at       DATETIME     NULL     COMMENT '심사 일시',
  version           INT          NOT NULL DEFAULT 1 COMMENT '낙관적 락 버전',
  created_at        DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at        DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  is_deleted        BOOL         NOT NULL DEFAULT FALSE COMMENT 'Soft Delete',
  PRIMARY KEY (plan_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '비포털 개인 봉사활동 사전 계획서 테이블';

CREATE TABLE volunteer_records
(
  volunteer_id            INT          NOT NULL AUTO_INCREMENT COMMENT '봉사 실적 고유 ID',
  student_id              INT          NOT NULL COMMENT '학생 고유 ID',
  year_id                 INT          NOT NULL COMMENT '대상 학년도 ID',
  semester                TINYINT      NULL     COMMENT '학기 (1, 2 — 교내도우미 학기당 20h 상한 검증)',
  plan_id                 INT          NULL     COMMENT '연계 사전 계획서 ID',
  title                   VARCHAR(200) NOT NULL COMMENT '봉사활동명',
  location_type           ENUM('INSCHOOL', 'OUTSCHOOL') NOT NULL COMMENT '교내(INSCHOOL) / 교외(OUTSCHOOL)',
  category                ENUM('GENERAL', 'ASSISTANT') NOT NULL DEFAULT 'GENERAL' COMMENT '일반(GENERAL) / 교내도우미(ASSISTANT)',
  assistant_type          ENUM('MEAL', 'BROADCAST', 'LIBRARY', 'ENV') NULL COMMENT '교내도우미 세부 구분',
  organization            VARCHAR(150) NOT NULL COMMENT '주관 기관명',
  activity_date           DATE         NOT NULL COMMENT '활동 일자',
  applied_hours           DECIMAL(5,2) NOT NULL COMMENT '신청/등록 시간',
  approved_hours          DECIMAL(5,2) NULL     COMMENT '최종 인정 시간',
  is_holiday              BOOL         NOT NULL DEFAULT FALSE COMMENT '휴일/공휴일 여부',
  has_no_classes          BOOL         NOT NULL DEFAULT FALSE COMMENT '수업 없는 날 여부',
  special_reason          VARCHAR(255) NULL     COMMENT '평일 2시간 초과 사유',
  activity_content        TEXT         NULL     COMMENT '활동 내용 요약',
  confirmation_number     VARCHAR(100) NULL     COMMENT '1365 확인서 발급번호',
  file_path               VARCHAR(500) NULL     COMMENT '확인서/증빙 파일 경로',
  original_filename       VARCHAR(255) NULL     COMMENT '원본 파일명',
  source                  ENUM('STUDENT', 'TEACHER', 'EXCEL_1365', 'EXCEL_NEIS') NOT NULL DEFAULT 'STUDENT' COMMENT '등록 출처',
  status                  ENUM('SUBMITTED', 'APPROVED', 'REJECTED', 'CANCELLED') NOT NULL DEFAULT 'SUBMITTED' COMMENT '실적 상태',
  is_counted_as_volunteer BOOL         NOT NULL DEFAULT TRUE COMMENT '졸업 85시간 및 인증 점수 산입 여부 (징계 봉사는 FALSE 강제)',
  is_disciplinary         BOOL         NOT NULL DEFAULT FALSE COMMENT '징계(선도) 봉사 여부 (VOL-21)',
  reviewer_id             INT          NULL     COMMENT '심사 교사 ID (정담임/부담임)',
  review_comment          TEXT         NULL     COMMENT '심사 의견',
  reviewed_at             DATETIME     NULL     COMMENT '심사 일시',
  registered_by_uuid      VARCHAR(36)  NULL     COMMENT '최초 등록자 UUID',
  version                 INT          NOT NULL DEFAULT 1 COMMENT '낙관적 락 버전',
  created_at              DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at              DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  is_deleted              BOOL         NOT NULL DEFAULT FALSE COMMENT 'Soft Delete',
  PRIMARY KEY (volunteer_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '봉사활동 실적 원장 테이블 (징계 봉사 격리 포함)';

CREATE TABLE volunteer_import_entries
(
 fingerprint CHAR(64) NOT NULL PRIMARY KEY,
 year_id INT NOT NULL,
 volunteer_id INT NULL,
 CONSTRAINT fk_volunteer_import_year FOREIGN KEY(year_id) REFERENCES academic_years(year_id),
 CONSTRAINT fk_volunteer_import_record FOREIGN KEY(volunteer_id) REFERENCES volunteer_records(volunteer_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE merit_rules
(
  rule_id        INT          NOT NULL AUTO_INCREMENT COMMENT '생활규정 상벌점 항목 ID',
  year_id        INT          NOT NULL COMMENT '대상 학년도 ID',
  rule_code      VARCHAR(20)  NOT NULL COMMENT '생활규정 코드 (MR-01, DM-05 등)',
  type           ENUM('MERIT', 'DEMERIT') NOT NULL COMMENT '상점(MERIT) / 벌점(DEMERIT) 구분',
  category       VARCHAR(50)  NOT NULL COMMENT '규정 분류 (예: 출결, 기숙사, 교칙, 선행)',
  title          VARCHAR(150) NOT NULL COMMENT '생활규정 사유 항목명',
  description TEXT NULL,
  default_points DECIMAL(5,2) NOT NULL COMMENT '자동 부여 기본 점수',
  related_area   VARCHAR(100) NULL     COMMENT '연계 인증 영역 (예: 인성/직업의식)',
  is_active      BOOL         NOT NULL DEFAULT TRUE COMMENT '사용 여부',
  display_order  INT          NOT NULL DEFAULT 0 COMMENT '표시 순서',
  created_at     DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (rule_id),
  CONSTRAINT UQ_merit_rule_year_code UNIQUE (year_id, rule_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '학교 생활규정 기반 상벌점 항목 카탈로그 테이블';

CREATE TABLE merits
(
  merits_point_id INT          NOT NULL AUTO_INCREMENT COMMENT '사안 ID',
  student_id      INT          NOT NULL COMMENT '학생 고유 ID',
  teachers_id     INT          NULL     COMMENT '부여 교사 ID (PNT-02 교사 전용; 부여 교사 is_deleted=TRUE 또는 NULL 시 admin 권한 이관)',
  year_id         INT          NULL     COMMENT '대상 학년도 ID (학년별 그린마일리지 집계용)',
  grade           TINYINT      NULL     COMMENT '부여 당시 학년 (1, 2, 3)',
  rule_id         INT          NULL     COMMENT '적용 생활규정 항목 ID (merit_rules 참조)',
  type            VARCHAR(1)   NULL     DEFAULT '-' COMMENT '상/벌점 구분 (+ / -)',
  points          DECIMAL(5,2) NULL     DEFAULT 1.00 COMMENT '상벌점 점수',
  reason          TEXT         NOT NULL COMMENT '부여 사유',
  related_area    VARCHAR(100) NULL     COMMENT '반영 영역',
  occurred_at     DATE         NOT NULL COMMENT '발생일 (필수)',
  created_at      DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  is_reflected    BOOL         NOT NULL DEFAULT TRUE,
  is_deleted      BOOL         NULL     DEFAULT FALSE COMMENT 'Soft Delete',
  deleted_at      DATETIME     NULL     COMMENT 'Soft Delete 시각 (UTC)',
  version          INT NOT NULL DEFAULT 1,
  PRIMARY KEY (merits_point_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '상/벌점 테이블';

CREATE TABLE merits_log
(
  log_id          INT          NOT NULL AUTO_INCREMENT COMMENT '기록 고유 ID',
  merits_point_id INT          NOT NULL COMMENT '수정할 사안 ID',
  modifier_uuid   VARCHAR(36)  NULL     COMMENT '변경자의 UUID',
  action_type     VARCHAR(20)  NOT NULL COMMENT '수정 / 삭제 구분자',
  old_points      DECIMAL(5,2) NULL     COMMENT '변경 전 점수',
  new_points      DECIMAL(5,2) NULL     COMMENT '변경 후 점수',
  modify_reason   TEXT         NULL     COMMENT '수정 사유',
  created_at      DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT '변경 시각',
  PRIMARY KEY (log_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '상벌점 수정 기록 테이블';

CREATE TABLE merit_alert_thresholds
(
  threshold_id      INT          NOT NULL AUTO_INCREMENT COMMENT '벌점 경고 임계치 ID',
  year_id           INT          NOT NULL COMMENT '대상 학년도 ID',
  threshold_points  DECIMAL(5,2) NOT NULL COMMENT '발동 기준 누적 벌점 (예: 10.00, 20.00)',
  alert_level       VARCHAR(20)  NOT NULL COMMENT '경고 단계 (예: CAUTION, WARNING, CRITICAL)',
  target_roles_json JSON         NOT NULL COMMENT '알림 수신 대상 (기본 정담임/부담임 ["HOMEROOM"] + teacher_delegated_permissions DEMERIT_ALERT_RECEIVER 지정 교사, admin 제외)',
  message_template  VARCHAR(255) NOT NULL COMMENT '알림 메시지 템플릿',
  is_active         BOOL         NOT NULL DEFAULT TRUE COMMENT '활성 여부',
  PRIMARY KEY (threshold_id),
  CONSTRAINT UQ_merit_threshold UNIQUE (year_id, threshold_points)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '벌점 단계별 알림 임계치 설정 테이블';

CREATE TABLE notifications
(
  notification_id BIGINT       NOT NULL AUTO_INCREMENT COMMENT '알림 고유 ID',
  recipient_uuid  VARCHAR(36)  NOT NULL COMMENT '수신자 유저 UUID',
  category        ENUM('DEMERIT_ALERT', 'SUBMISSION_REVIEW', 'APPEAL', 'VOLUNTEER', 'PROMOTION', 'SYSTEM') NOT NULL COMMENT '알림 유형',
  title           VARCHAR(120) NOT NULL COMMENT '알림 제목',
  message         TEXT         NOT NULL COMMENT '알림 상세 내용',
  target_type     VARCHAR(50)  NULL     COMMENT '연관 대상 엔티티 유형',
  target_id       VARCHAR(100) NULL     COMMENT '연관 대상 식별자',
  is_read         BOOL         NOT NULL DEFAULT FALSE COMMENT '읽음 여부',
  created_at      DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  read_at         DATETIME     NULL     COMMENT '읽은 시각',
  PRIMARY KEY (notification_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '교사/관리자/학생 대시보드 알림 테이블';

CREATE TABLE system_audit_logs
(
  log_id      INT          NOT NULL AUTO_INCREMENT COMMENT '감사 로그 고유 ID',
  actor_uuid  VARCHAR(36)  NULL     COMMENT '행위자 UUID',
  actor_id    VARCHAR(50)  NULL     COMMENT '행위자 계정 ID',
  actor_name  VARCHAR(50)  NULL     COMMENT '행위자 이름',
  actor_role  VARCHAR(20)  NOT NULL COMMENT 'student, teacher, admin, system',
  action_type VARCHAR(50)  NOT NULL COMMENT '액션 유형',
  target_type VARCHAR(50)  NOT NULL COMMENT '대상 엔티티 유형',
  target_id   VARCHAR(100) NULL     COMMENT '대상 식별자',
  target_name VARCHAR(100) NULL     COMMENT '대상 명칭',
  ip_address  VARCHAR(45)  NULL     COMMENT 'IP 주소',
  details     JSON         NULL     COMMENT '상세 내역',
  created_at  DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT '발생 시각',
  PRIMARY KEY (log_id),
  INDEX idx_audit_action (action_type),
  INDEX idx_audit_role (actor_role),
  INDEX idx_audit_created_at (created_at),
  INDEX idx_audit_created_log_desc (created_at DESC, log_id DESC)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT '시스템 전방위 종합 감사 로그';

CREATE TABLE chat_conversations
(
  conversation_id VARCHAR(64)  NOT NULL,
  user_uuid       VARCHAR(36)  NOT NULL COMMENT '유저 고유 ID',
  title           VARCHAR(100) NULL    ,
  created_at      DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at      DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (conversation_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE chat_messages
(
  message_id      BIGINT      NOT NULL AUTO_INCREMENT,
  conversation_id VARCHAR(64) NOT NULL,
  sender_role     VARCHAR(10) NOT NULL COMMENT 'USER/ASSISTANT',
  content         TEXT        NOT NULL,
  created_at      DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (message_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ============================================================================
-- 외래 키(Foreign Key) 제약조건
-- ============================================================================

ALTER TABLE academic_years
  ADD CONSTRAINT FK_academic_years_TO_copied_from
    FOREIGN KEY (copied_from_year_id)
    REFERENCES academic_years (year_id)
    ON DELETE SET NULL;

ALTER TABLE certification_policies
  ADD CONSTRAINT FK_academic_years_TO_certification_policies
    FOREIGN KEY (year_id)
    REFERENCES academic_years (year_id)
    ON DELETE CASCADE;

ALTER TABLE certification_areas
  ADD CONSTRAINT FK_academic_years_TO_certification_areas
    FOREIGN KEY (year_id)
    REFERENCES academic_years (year_id);

ALTER TABLE area_grade_thresholds
  ADD CONSTRAINT FK_academic_years_TO_area_grade_thresholds
    FOREIGN KEY (year_id)
    REFERENCES academic_years (year_id)
    ON DELETE CASCADE;

ALTER TABLE area_grade_thresholds
  ADD CONSTRAINT FK_certification_areas_TO_area_grade_thresholds
    FOREIGN KEY (area_id)
    REFERENCES certification_areas (area_id)
    ON DELETE CASCADE;

ALTER TABLE evaluation_item_groups
  ADD CONSTRAINT FK_certification_areas_TO_evaluation_item_groups
    FOREIGN KEY (area_id)
    REFERENCES certification_areas (area_id)
    ON DELETE CASCADE;

ALTER TABLE evaluation_items
  ADD CONSTRAINT FK_certification_areas_TO_evaluation_items
    FOREIGN KEY (area_id)
    REFERENCES certification_areas (area_id);

ALTER TABLE evaluation_items
  ADD CONSTRAINT FK_evaluation_item_groups_TO_evaluation_items
    FOREIGN KEY (group_id)
    REFERENCES evaluation_item_groups (group_id)
    ON DELETE SET NULL;

ALTER TABLE evaluation_items
  ADD CONSTRAINT FK_teachers_TO_eval_items_creator
    FOREIGN KEY (created_by_teacher_id)
    REFERENCES teachers (teachers_id)
    ON DELETE SET NULL;

ALTER TABLE evaluation_target_subjects
  ADD CONSTRAINT FK_evaluation_items_TO_evaluation_target_subjects
    FOREIGN KEY (item_id)
    REFERENCES evaluation_items (item_id)
    ON DELETE CASCADE;

ALTER TABLE scoring_rules
  ADD CONSTRAINT FK_evaluation_items_TO_scoring_rules
    FOREIGN KEY (item_id)
    REFERENCES evaluation_items (item_id);

ALTER TABLE users
  ADD CONSTRAINT FK_users_TO_password_reset_by
    FOREIGN KEY (password_reset_by)
    REFERENCES users (uuid)
    ON DELETE SET NULL;

ALTER TABLE password_reset_tokens
  ADD CONSTRAINT FK_users_TO_password_reset_tokens
    FOREIGN KEY (user_uuid)
    REFERENCES users (uuid)
    ON DELETE CASCADE;

ALTER TABLE user_policy_consents
  ADD CONSTRAINT FK_users_TO_user_policy_consents
    FOREIGN KEY (user_uuid)
    REFERENCES users (uuid)
    ON DELETE CASCADE;

ALTER TABLE invitations
  ADD CONSTRAINT FK_users_TO_invitations_creator
    FOREIGN KEY (created_by_uuid)
    REFERENCES users (uuid)
    ON DELETE SET NULL;

ALTER TABLE students
  ADD CONSTRAINT FK_users_TO_students
    FOREIGN KEY (uuid)
    REFERENCES users (uuid);

ALTER TABLE student_academic_records
  ADD CONSTRAINT FK_academic_years_TO_student_academic_records
    FOREIGN KEY (year_id)
    REFERENCES academic_years (year_id);

ALTER TABLE student_academic_records
  ADD CONSTRAINT FK_students_TO_student_academic_records
    FOREIGN KEY (student_id)
    REFERENCES students (student_id);

ALTER TABLE teachers
  ADD CONSTRAINT FK_users_TO_teachers
    FOREIGN KEY (uuid)
    REFERENCES users (uuid);

ALTER TABLE teacher_yearly_assignments
  ADD CONSTRAINT FK_teachers_TO_teacher_yearly_assignments
    FOREIGN KEY (teacher_id)
    REFERENCES teachers (teachers_id)
    ON DELETE CASCADE;

ALTER TABLE teacher_yearly_assignments
  ADD CONSTRAINT FK_academic_years_TO_teacher_yearly_assignments
    FOREIGN KEY (year_id)
    REFERENCES academic_years (year_id)
    ON DELETE CASCADE;

ALTER TABLE teacher_delegated_permissions
  ADD CONSTRAINT FK_teachers_TO_delegated_permissions
    FOREIGN KEY (teacher_id)
    REFERENCES teachers (teachers_id)
    ON DELETE CASCADE;

ALTER TABLE teacher_delegated_permissions
  ADD CONSTRAINT FK_users_TO_delegated_permissions_grantor
    FOREIGN KEY (granted_by_uuid)
    REFERENCES users (uuid);

ALTER TABLE promotion_batches
  ADD CONSTRAINT FK_academic_years_TO_promotion_batches_src
    FOREIGN KEY (source_year_id)
    REFERENCES academic_years (year_id);

ALTER TABLE promotion_batches
  ADD CONSTRAINT FK_academic_years_TO_promotion_batches_tgt
    FOREIGN KEY (target_year_id)
    REFERENCES academic_years (year_id);

ALTER TABLE promotion_batches
  ADD CONSTRAINT FK_users_TO_promotion_batches_created
    FOREIGN KEY (created_by)
    REFERENCES users (uuid)
    ON DELETE SET NULL;

ALTER TABLE promotion_batches
  ADD CONSTRAINT FK_users_TO_promotion_batches_confirmed
    FOREIGN KEY (confirmed_by)
    REFERENCES users (uuid)
    ON DELETE SET NULL;

ALTER TABLE promotion_batch_items
  ADD CONSTRAINT FK_promotion_batches_TO_promotion_batch_items
    FOREIGN KEY (batch_id)
    REFERENCES promotion_batches (batch_id)
    ON DELETE CASCADE;

ALTER TABLE promotion_batch_items
  ADD CONSTRAINT FK_students_TO_promotion_batch_items
    FOREIGN KEY (student_id)
    REFERENCES students (student_id)
    ON DELETE SET NULL;

ALTER TABLE student_certification_snapshots
  ADD CONSTRAINT FK_students_TO_snapshots
    FOREIGN KEY (student_id)
    REFERENCES students (student_id);

ALTER TABLE student_certification_snapshots
  ADD CONSTRAINT FK_academic_years_TO_snapshots
    FOREIGN KEY (policy_year_id)
    REFERENCES academic_years (year_id);

ALTER TABLE student_certification_snapshots
  ADD CONSTRAINT FK_users_TO_snapshots_finalized
    FOREIGN KEY (finalized_by)
    REFERENCES users (uuid)
    ON DELETE SET NULL;

ALTER TABLE submission_import_batches
  ADD CONSTRAINT FK_academic_years_TO_submission_import_batches
    FOREIGN KEY (year_id)
    REFERENCES academic_years (year_id);

ALTER TABLE submission_import_batches
  ADD CONSTRAINT FK_evaluation_items_TO_submission_import_batches
    FOREIGN KEY (item_id)
    REFERENCES evaluation_items (item_id)
    ON DELETE SET NULL;

ALTER TABLE submission_import_batches
  ADD CONSTRAINT FK_users_TO_submission_import_batches
    FOREIGN KEY (uploaded_by)
    REFERENCES users (uuid)
    ON DELETE SET NULL;

ALTER TABLE submissions
  ADD CONSTRAINT FK_students_TO_submissions
    FOREIGN KEY (student_id)
    REFERENCES students (student_id);

ALTER TABLE submissions
  ADD CONSTRAINT FK_submissions_status_TO_submissions
    FOREIGN KEY (status_code)
    REFERENCES submissions_status (status_code);

ALTER TABLE submissions
  ADD CONSTRAINT FK_teachers_TO_submissions
    FOREIGN KEY (reviewer_id)
    REFERENCES teachers (teachers_id);

ALTER TABLE submissions
  ADD CONSTRAINT FK_teachers_TO_submissions_appeal
    FOREIGN KEY (appeal_reviewer_id)
    REFERENCES teachers (teachers_id);

ALTER TABLE submissions
  ADD CONSTRAINT FK_evaluation_items_TO_submissions
    FOREIGN KEY (item_id)
    REFERENCES evaluation_items (item_id);

ALTER TABLE submissions
  ADD CONSTRAINT FK_academic_years_TO_submissions_activity
    FOREIGN KEY (activity_year_id)
    REFERENCES academic_years (year_id);

ALTER TABLE submissions
  ADD CONSTRAINT FK_submission_import_batches_TO_submissions
    FOREIGN KEY (import_batch_id)
    REFERENCES submission_import_batches (batch_id)
    ON DELETE SET NULL;

ALTER TABLE submissions
  ADD CONSTRAINT FK_users_TO_submissions_registered_by
    FOREIGN KEY (registered_by_uuid)
    REFERENCES users (uuid)
    ON DELETE SET NULL;

ALTER TABLE submissions_logs
  ADD CONSTRAINT FK_submissions_TO_submissions_logs
    FOREIGN KEY (submission_id)
    REFERENCES submissions (submission_id);

ALTER TABLE submissions_logs
  ADD CONSTRAINT FK_users_TO_submissions_logs
    FOREIGN KEY (modifier_uuid)
    REFERENCES users (uuid);

ALTER TABLE merit_rules
  ADD CONSTRAINT FK_academic_years_TO_merit_rules
    FOREIGN KEY (year_id)
    REFERENCES academic_years (year_id)
    ON DELETE CASCADE;

ALTER TABLE merits
  ADD CONSTRAINT FK_teachers_TO_merits
    FOREIGN KEY (teachers_id)
    REFERENCES teachers (teachers_id);

ALTER TABLE merits
  ADD CONSTRAINT FK_students_TO_merits
    FOREIGN KEY (student_id)
    REFERENCES students (student_id);

ALTER TABLE merits
  ADD CONSTRAINT FK_academic_years_TO_merits
    FOREIGN KEY (year_id)
    REFERENCES academic_years (year_id);

ALTER TABLE merits
  ADD CONSTRAINT FK_merit_rules_TO_merits
    FOREIGN KEY (rule_id)
    REFERENCES merit_rules (rule_id)
    ON DELETE SET NULL;

ALTER TABLE merits_log
  ADD CONSTRAINT FK_merits_TO_merits_log
    FOREIGN KEY (merits_point_id)
    REFERENCES merits (merits_point_id);

ALTER TABLE merits_log
  ADD CONSTRAINT FK_users_TO_merits_log
    FOREIGN KEY (modifier_uuid)
    REFERENCES users (uuid);

ALTER TABLE merit_alert_thresholds
  ADD CONSTRAINT FK_academic_years_TO_merit_alert_thresholds
    FOREIGN KEY (year_id)
    REFERENCES academic_years (year_id)
    ON DELETE CASCADE;

ALTER TABLE notifications
  ADD CONSTRAINT FK_users_TO_notifications
    FOREIGN KEY (recipient_uuid)
    REFERENCES users (uuid)
    ON DELETE CASCADE;

ALTER TABLE chat_conversations
  ADD CONSTRAINT FK_users_TO_chat_conversations
    FOREIGN KEY (user_uuid)
    REFERENCES users (uuid);

ALTER TABLE chat_messages
  ADD CONSTRAINT FK_chat_conversations_TO_chat_messages
    FOREIGN KEY (conversation_id)
    REFERENCES chat_conversations (conversation_id);

ALTER TABLE monthly_evaluation_closures
  ADD CONSTRAINT FK_academic_years_TO_monthly_closures
    FOREIGN KEY (year_id)
    REFERENCES academic_years (year_id)
    ON DELETE CASCADE;

ALTER TABLE monthly_evaluation_closures
  ADD CONSTRAINT FK_users_TO_monthly_closures_closer
    FOREIGN KEY (closed_by_uuid)
    REFERENCES users (uuid)
    ON DELETE SET NULL;

ALTER TABLE batch_tasks
  ADD CONSTRAINT FK_users_TO_batch_tasks_creator
    FOREIGN KEY (created_by_uuid)
    REFERENCES users (uuid)
    ON DELETE SET NULL;

ALTER TABLE volunteer_plans
  ADD CONSTRAINT FK_students_TO_volunteer_plans
    FOREIGN KEY (student_id)
    REFERENCES students (student_id);

ALTER TABLE volunteer_plans
  ADD CONSTRAINT FK_academic_years_TO_volunteer_plans
    FOREIGN KEY (year_id)
    REFERENCES academic_years (year_id);

ALTER TABLE volunteer_plans
  ADD CONSTRAINT FK_teachers_TO_volunteer_plans_reviewer
    FOREIGN KEY (reviewer_id)
    REFERENCES teachers (teachers_id)
    ON DELETE SET NULL;

ALTER TABLE volunteer_records
  ADD CONSTRAINT FK_students_TO_volunteer_records
    FOREIGN KEY (student_id)
    REFERENCES students (student_id);

ALTER TABLE volunteer_records
  ADD CONSTRAINT FK_academic_years_TO_volunteer_records
    FOREIGN KEY (year_id)
    REFERENCES academic_years (year_id);

ALTER TABLE volunteer_records
  ADD CONSTRAINT FK_volunteer_plans_TO_volunteer_records
    FOREIGN KEY (plan_id)
    REFERENCES volunteer_plans (plan_id)
    ON DELETE SET NULL;

ALTER TABLE volunteer_records
  ADD CONSTRAINT FK_teachers_TO_volunteer_records_reviewer
    FOREIGN KEY (reviewer_id)
    REFERENCES teachers (teachers_id)
    ON DELETE SET NULL;

ALTER TABLE volunteer_records
  ADD CONSTRAINT FK_users_TO_volunteer_records_register
    FOREIGN KEY (registered_by_uuid)
    REFERENCES users (uuid)
    ON DELETE SET NULL;

-- ============================================================================
-- 고유 제약조건 및 성능 인덱스
-- ============================================================================

CREATE INDEX IX_academic_records_lookup
  ON student_academic_records (year_id ASC, grade ASC, class ASC);

CREATE INDEX IX_submissions_status_date
  ON submissions (status_code ASC, created_at DESC);

ALTER TABLE student_academic_records ADD CONSTRAINT UQ_student_year UNIQUE (student_id, year_id);
ALTER TABLE certification_areas ADD CONSTRAINT UQ_year_grade_area_name UNIQUE (year_id, grade, name);

CREATE INDEX idx_eval_items_area_temp
  ON evaluation_items (area_id, is_temporary, is_consumed, is_active);

CREATE INDEX idx_eval_items_creator
  ON evaluation_items (created_by_teacher_id, is_temporary, is_consumed);

CREATE INDEX idx_cert_areas_year
  ON certification_areas (year_id, grade, display_order);

CREATE INDEX idx_eval_items_group_id
  ON evaluation_items (group_id);

CREATE INDEX idx_scoring_rules_item_order
  ON scoring_rules (item_id, target_grade, target_semester, sort_order);

CREATE INDEX idx_prt_user_expires
  ON password_reset_tokens (user_uuid, expires_at);

CREATE INDEX idx_invitations_role_expires
  ON invitations (role, expires_at, is_used, revoked_at);

CREATE INDEX idx_invitations_created_by
  ON invitations (created_by_uuid);

CREATE INDEX idx_students_admission_status
  ON students (admission_year, enrollment_status, is_deleted);

CREATE INDEX idx_students_retention
  ON students (retention_until);

CREATE INDEX idx_tya_year_homeroom
  ON teacher_yearly_assignments (year_id, grade, class);

CREATE INDEX idx_pbi_batch_review
  ON promotion_batch_items (batch_id, needs_review, change_type);

-- 학생별 증빙 목록 및 상태별 집계 쿼리 최적화
CREATE INDEX idx_submissions_student_deleted
  ON submissions (student_id, is_deleted, status_code);

CREATE INDEX idx_submissions_activity_year
  ON submissions (activity_year_id, student_id);

CREATE INDEX idx_submissions_import_batch
  ON submissions (import_batch_id);

CREATE INDEX idx_submissions_registered_by
  ON submissions (registered_by_uuid, is_deleted);

-- 학생별 반영 상벌점 일자 및 학년도/학년 범위 검색 최적화
CREATE INDEX idx_merits_lookup
  ON merits (student_id, is_reflected, is_deleted, occurred_at);

CREATE INDEX idx_merits_year_grade_student
  ON merits (year_id, grade, student_id, is_deleted);

CREATE INDEX idx_merit_rules_year_type
  ON merit_rules (year_id, type, is_active);

CREATE INDEX idx_tdp_permission_code
  ON teacher_delegated_permissions (permission_code, teacher_id);

CREATE INDEX idx_volunteer_plans_student
  ON volunteer_plans (student_id, year_id, status, is_deleted);

CREATE INDEX idx_volunteer_records_student
  ON volunteer_records (student_id, is_counted_as_volunteer, status, is_deleted);

CREATE INDEX idx_volunteer_records_date
  ON volunteer_records (student_id, activity_date, is_deleted);

CREATE INDEX idx_volunteer_records_assistant
  ON volunteer_records (student_id, year_id, semester, category, is_deleted);

CREATE INDEX idx_batch_tasks_creator
  ON batch_tasks (created_by_uuid, created_at DESC);

CREATE INDEX idx_notifications_recipient
  ON notifications (recipient_uuid, is_read, created_at DESC);

CREATE INDEX idx_notifications_sse_poll
  ON notifications (recipient_uuid, notification_id);

CREATE INDEX idx_notifications_target
  ON notifications (recipient_uuid, target_type, target_id(64));

CREATE INDEX idx_audit_batch_target
  ON system_audit_logs (action_type, target_type, target_id, created_at);

CREATE INDEX idx_submissions_purge
  ON submissions (is_deleted, updated_at);

-- 제출 내역 정렬 최적화 복합 인덱스
CREATE INDEX idx_submissions_history
  ON submissions (student_id, is_deleted, created_at DESC, submission_id DESC);

-- 상벌점 내역 정렬 최적화 복합 인덱스
CREATE INDEX idx_merits_history
  ON merits (student_id, is_deleted, occurred_at DESC, merits_point_id DESC);

-- 교사 대시보드 및 심사 대기 목록 조회 최적화 복합 인덱스
CREATE INDEX idx_submissions_teacher_filter
  ON submissions (is_deleted, status_code, created_at DESC, submission_id DESC);

-- 감사 로그 정렬 최적화 복합 인덱스
CREATE INDEX idx_submissions_logs_sort
  ON submissions_logs (created_at DESC, log_id DESC);

CREATE INDEX idx_merits_log_sort
  ON merits_log (created_at DESC, log_id DESC);

-- 졸업 연도 범위 및 사용자 목록·이름 검색
CREATE INDEX idx_partd_graduates ON students (enrollment_status, graduated_at);
CREATE INDEX idx_partd_student_name ON students (name);
CREATE INDEX idx_partd_teacher_name ON teachers (name);
CREATE INDEX idx_partd_user_list ON users (is_deleted, created_at DESC, uuid);

-- AI 챗봇 대화 세션 및 메시지 조회 최적화 인덱스
CREATE INDEX idx_chat_conversations_user
  ON chat_conversations (user_uuid, updated_at DESC);

CREATE INDEX idx_chat_messages_conversation
  ON chat_messages (conversation_id, created_at ASC);

-- 대량 동시 접속 및 심사 대시보드 쿼리 가속 인덱스
CREATE INDEX idx_submissions_student_item_perf
  ON submissions (student_id, item_id, is_deleted);

CREATE INDEX idx_submissions_status_review_perf
  ON submissions (status_code, is_deleted);

-- PERF-01: 파일 소유권 검증(/uploads/ticket) 3중 Full Scan 방지용 file_path 인덱스
CREATE INDEX idx_submissions_file_path
  ON submissions (file_path(255));

CREATE INDEX idx_volunteer_plans_file_path
  ON volunteer_plans (file_path(255));

CREATE INDEX idx_volunteer_records_file_path
  ON volunteer_records (file_path(255));

-- ============================================================================
-- 초기 기초 데이터 시드 (OPS-01)
-- ============================================================================
INSERT INTO submissions_status (status_code, description) VALUES
  (1, '제출완료'),
  (2, '검토중'),
  (3, '인정완료'),
  (4, '반려'),
  (5, '재제출요청'),
  (6, '이의신청'),
  (7, '인증위심의완료'),
  (8, '학교장수여완료')
ON DUPLICATE KEY UPDATE description = VALUES(description);

-- ============================================================================
-- 초기 기본 관리자 계정 부트스트랩 안내 (SEC-05)
-- 하드코딩된 기본 비밀번호 시드는 보안상 제거되었습니다.
-- 최초 배포 시 INITIAL_ADMIN_PASSWORD 환경변수를 설정한 뒤 아래 CLI로 1회 생성하십시오:
--   python scripts/bootstrap_admin.py
-- ============================================================================

-- ============================================================================
-- 감사 로그 테이블(system_audit_logs) 최소권한(Append-Only) 운영 가이드 (VULN-08)
-- 운영 DB에서는 앱 계정(meister_app)의 감사 로그 위변조/삭제를 차단하기 위해
-- 스키마 전역 권한 대신 테이블별 최소권한을 부여하고 system_audit_logs에는
-- SELECT, INSERT 권한만 허용(UPDATE, DELETE, DROP, TRUNCATE 금지)하십시오:
--
--   -- 주의: DB 전역 권한(swMeister.*)을 먼저 회수해야 테이블별 최소권한이 적용됩니다.
--   REVOKE ALL PRIVILEGES ON swMeister.* FROM 'meister_app'@'%';
--   -- 일반 업무 테이블에 SELECT, INSERT, UPDATE, DELETE 부여 후 감사 로그만 Append-Only 제한:
--   GRANT SELECT, INSERT ON swMeister.system_audit_logs TO 'meister_app'@'%';
--   FLUSH PRIVILEGES;
-- ============================================================================

-- ============================================================================
-- [참고] 2026학년도 공식 5대 영역(총 900점 만점), 동적 급간 및 벌점 알림 정책 예시
-- ============================================================================
/*
INSERT INTO academic_years (year, is_activated, status) VALUES (2026, TRUE, 'ACTIVE');
SET @y2026 = LAST_INSERT_ID();

INSERT INTO certification_policies (year_id, min_total_score, required_min_area_grade, pass_grades_json, rule_description)
VALUES (@y2026, 630.00, 'B', JSON_ARRAY('S', 'A', 'B'), '5대 영역 모두 B등급 이상, 3년 누적 봉사 85시간 이상 충족 시 졸업 인증 적격');

INSERT INTO certification_areas (year_id, grade, name, ratio_pct, max_score, display_order) VALUES
  (@y2026, 0, '직업기초능력', 10.00, 90.00, 1),
  (@y2026, 0, '전문기술역량', 30.00, 270.00, 2),
  (@y2026, 0, '인성/직업의식', 20.00, 180.00, 3),
  (@y2026, 0, '인문학적 소양', 20.00, 180.00, 4),
  (@y2026, 0, '외국어 능력', 20.00, 180.00, 5);

-- 동적 등급 급간 예시 (area_grade_thresholds)
-- INSERT INTO area_grade_thresholds (year_id, grade, area_id, s_threshold_pct, a_threshold_pct, b_threshold_pct)
-- VALUES (@y2026, 0, <area_id>, 90.00, 80.00, 70.00);

INSERT INTO merit_alert_thresholds (year_id, threshold_points, alert_level, target_roles_json, message_template) VALUES
  (@y2026, 10.00, 'WARNING', JSON_ARRAY('HOMEROOM'), '{student_name} 학생의 누적 벌점이 {points}점에 도달했습니다 (1단계 주의).'),
  (@y2026, 20.00, 'CRITICAL', JSON_ARRAY('HOMEROOM'), '{student_name} 학생의 누적 벌점이 {points}점을 초과했습니다 (2단계 경고).');
*/
