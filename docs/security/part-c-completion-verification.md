# Part C 전체 구현·보안 검증 (#37)

기준 develop `0d405df`, 최종 운영 코드 `b1b85c9`. 기존 PR #38의 1차 20개에 남은16개를 연결해 **36/36 API를 구현**했다. unread-count 1개는 Part A 구현을 재사용하며 stream-ticket은 범위 밖이다. PR 머지/배포와 코드 구현 완료를 구분한다.

## 구현 및 실제 재현

- **VOL-18~20 통계**: 승인 인정 시간만 합산하며 삭제/징계/비산입/대기 건을 제외한다. calculator의 봉사 충족 판정을 호출하고 학급 요약은 DB 집계로 N+1을 피한다. 담임의 다른 학급/일반교사 접근 차단, 빈 페이지 전체 건수 보존을 실제 HTTP로 확인했다.
- **VOL-22~23 기준**: 연도별 SQL 저장과 공식 기본값, 관리자만 ACTIVE 설정, 법정85h 및 일일/도우미 최대 상한 강화만 허용한다. 상한은 계획/실적/승인/직접부여/Excel에 연결했다. 연도 배타 잠금으로 기존 쓰기와 직렬화한다. 기존 승인은 소급 감액하지 않는다.
- **VOL-16~17 Excel**: 코어 스트리밍 저장·압축 폭탄·워크북 상한, 1시트/500행/9열, 수식/하이퍼링크/외부링크 거부, 불변 UID 매칭, 행 번호/오류 코드만 반환한다. 파일 파싱 중 DB 연결을 보유하지 않고 파일 처리 후 JWT/Redis/Actor를 재인증한다. 원본 다인 파일은 삭제하고 개인 첨부로 공유하지 않는다.
- **단회·중복·롤백**: 소유자/목적/ACTIVE 연도 바인딩600초 토큰, Redis 원자 소비, DB UNIQUE fingerprint, 확정 시 최신 예산 재검증과 학생 정렬 잠금. 다른 교사의 토큰 소비/재사용/제목 변경 재업로드/동시 미리보기 확정/연도 변경/합산 초과/감사 장애를 실제 MySQL·Redis로 재현했다. 실패 시 원장·중복 예약·알림이 함께 롤백된다.
- **PNT-01/A/B/C**: 관리자 카탈로그 CRUD(삭제는 비활성화), 점수 부호 검증, 기존 부여 건의 점수 보존, 설명 필드 SQL 저장, 요청 DTO 주입/NaN/null/빈 수정 차단.
- **PNT-02~05**: 신규는 교사 전용(관리자 금지), 본인 부여만 수정/삭제, 부여자 퇴직/삭제/NULL에서만 관리자 이관을 코어로 잠금 아래 재검증한다. `merits_log`/감사/알림은 같은 트랜잭션이다.
- **PNT-07·알림**: calculator Decimal 원액 SSOT, 표시 반올림 이전10/20 판정, 학생별 직렬화, 담당 정담임/부담임+위임 교사에게 수신자별 중복 없이 발송, 관리자 제외. 동시5+5점 부여에서 단계 알림이 한 번만 생성되고9.99점은 조기 알림을 만들지 않음을 확인했다. 레거시 NULL type과 패널도 같은 집계 규약을 사용한다.
- **후속 감사 보완**: 조회 트랜잭션 롤백에 학급 위반 감사가 유실되지 않도록 거부 시 감사 기록을 복구한다. DB에 위반 로그 존속 및 감사 장애 시 코어 예외(500)로 Fail-Closed 되는 보안 회귀를 추가했다.
- 전16개 신규 경로에서 토큰 누락 시 DB/Redis 팩토리와 본문 파싱보다 먼저401을 반환하는 재현을 포함한다. 모든 API는 Strict DTO, SrFormat, 역할/행 인가, 일반60회·쓰기20회/분(PUT 포함) 예산을 사용한다.

## 검증 결과

| 검사 | 최종 결과 |
| --- | --- |
| Ruff | PASS |
| Domain SAST | 75 files / 0 ERROR / 0 WARNING / 0 suppressed |
| pytest -q | 303 passed, 12 skipped in 344.65s (0:05:44) |
| pytest -q -m security | 219 passed, 10 skipped, 86 deselected in 290.43s (0:04:50) |
| 실제 MySQL8.0/Redis7 | 신규7개 + 기존 계획/실적/Redis3개 = 10 passed |
| Alembic | 최신 DDL과 기존 DB upgrade/downgrade/upgrade 검증 (신규 통합7개에 포함) |
| Semgrep Part C + 수정 core | 157 rules / 39 files / 0 findings / 0 errors |
| Semgrep 전체 | 기존6 findings / 0 scanner errors |
| CodeQL security-extended | 기존13건 + 신규 경로 경고1건 =14건. 신규1건 수동 검토 아래 참조 |
| Ruff S | 전체1090건 / 변경 운영 코드0건 |
| pip-audit strict | 알려진 취약점 없음 |
| 스토리지 경계 회귀 | 정상 XLSX 수락, 손상 거부, filename/카테고리 경로순회 차단 |
| OpenAPI | 런타임36개 operation 동기화, 미해결 schema ref 0 |

기본 skip12개 중 Part C 실제 인프라10개는 격리 환경에서 별도로 모두 실행했다. 나머지2개 Part B 외부 인프라는 검증하지 않았다. Bandit/Trivy/Gitleaks는 PATH/venv에 없어 미실행이다. Ruff S 전체는 테스트 assert와 기존 경고를 포함하므로 전체0건이라고 보고하지 않는다.

## 동결 코어 예외와 CodeQL 신규 경고 검토

`core/storage.py`는 모든 정상 XLSX를 `.tmp` 확장자 때문에 openpyxl이 거부하던 공통 업로드 장애를 최소 수정했다. 동일한 서버 생성 UUID 임시 파일을 바이너리 스트림으로 넘기는 변경이며, 확장자/매직바이트/50MB/Zip Bomb/워크북/경로 검증을 생략하지 않는다. 별도 코어 커밋과 전용 회귀 테스트를 분리했다. 다른 core 파일은 변경하지 않았다.

CodeQL `py/path-injection` 신규1건은 `core/storage.py:426`의 `tmp_path.open("rb")`다. 추적은 uploads의 category → storage의 clean_category → target_dir → resolved_dir → UUID tmp_path → open이다. 다음 근거로 **수동 검토상 오탐으로 판단**하며 스캐너 경고 자체는 숨기거나 억제하지 않았다.

1. 라우터 및 스토리지가 카테고리 화이트리스트를 검사한다. `.strip()` 후 정확한 `ALLOWED_CATEGORIES` 멤버만 허용한다.
2. target_dir의 심볼릭 링크·resolve/is_relative_to 저장소 경계를 확인한다.
3. 임시 파일명은 클라이언트 이름이 아닌 서버 `uuid4().hex + '.tmp'`다. 새 읽기는 직전 코어 스트리밍 쓰기가 생성한 같은 파일을 검증한다.
4. `../../official.xlsx` 파일명은 UUID로 저장되고, `../../outside`·`/tmp`·`volunteer_records/../../outside` 카테고리는 거부되는 회귀가 통과했다.

CodeQL CLI2.27.6/python-queries1.9.2의 security-extended를 사용했다. 최신 develop 기준 SARIF와 rule/file/line hash/column fingerprint로 비교해 기존13건의 위치 이동과 신규1건을 구분했다. 기존13건은 core/storage6, core/email4, core/audit1, routers/system2다. 신규 Part C 도메인 운영 파일의 CodeQL 탐지는0건이다. 기존 Semgrep6건은 main.py/bootstrap_admin.py 설정이다. 기존 경고는 해결했다고 주장하지 않는다.

## 계약·배포 및 검증 범위

표준 교환 템플릿은 `docs/V2_API_CONTRACT.md`의 최종 구현 규약과 `docs/openapi_v2.yaml`을 따른다. 임의 공급자 원시 파일의 열을 추측 매핑하지 않는다. confirmation_number는 공급자 내 **불변 활동 행 ID**이며, 여러 활동이 든 확인서는 행별 ID로 정규화해야 한다. 학생+공급자+외부ID 중복은 차단하지만 공급자 간 다른 ID의 동일 실세계 활동 여부와 증빙 진위는 담당 교사가 확인해야 한다. 외부 침투/운영 부하/실제 포털 파일 진위 검증을 수행했다고 주장하지 않는다.

DDL은37테이블이며 `0003_partc_criteria_imports`를 기존0002_years 이후 적용한다. 최신 DDL로 초기화한 DB는 `alembic stamp head`를 사용한다. 운영 반영 전 팀의 마이그레이션 검토가 필요하다. downgrade는 신규 설정/중복 이력을 삭제하므로 백업이 필요하다. 구현·검사 통과가 모든 취약점 부재 보장 또는 운영 배포 승인을 의미하지 않는다.

## 재현 및 원본

```sh
ruff check . && python3 scripts/sast_domain_check.py && pytest -q
pytest -q -m security
PARTC_MYSQL_CONFIG=<전용 loopback partc_test JSON> PARTC_REDIS_CONFIG=<전용 Redis JSON> \
  pytest -q tests/integration/test_partc_completion_mysql.py \
  tests/integration/test_volunteer_plans_mysql.py tests/integration/test_volunteer_records_mysql.py \
  tests/integration/test_volunteer_uploads_redis.py
ruff check --select S .
pip-audit --strict --no-deps --disable-pip -r <pip-freeze-requirements>
PYTHONPATH=. python scripts/sync_partc_openapi.py
```

Semgrep 명령/범위는 `.github/workflows/ci.yml`의 `part-c-semgrep`과 동일하다. 원본 로그/JSON/SARIF와 baseline 비교는 프로젝트 상위 `검사결과/part-c-final/`에 보존한다. 임시 테스트 컨테이너와 접속정보는 검증 후 제거한다. feature만 Push하고 develop 대상 Draft PR #38을 갱신하며 머지하지 않는다. GitHub CI 최종 링크/상태는 PR 본문에 첨부한다.
