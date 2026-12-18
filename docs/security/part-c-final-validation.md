# Part C 최종 CodeQL·외부 인프라·실제 서버 검증

검증 운영 코드 `af58156`, 기준 develop `0d405df`. 이전 검사 보류를 해제한 사용자 요청에 따라 CodeQL 재검증 및 기본 skip12개를 모두 활성화했다. API 구현 수(36개), 백엔드 기능 검증, 팀 공통 연동 인수를 구분한다. 세부 인수 상태는 `docs/plans/part-c-acceptance-status.md`를 따른다.

## API 외에 확인한 사항

- **스키마**: 실제 MySQL에 DDL을 적용했다. 도메인37테이블+Alembic 관리 테이블=38개, Part C 테이블/인덱스 존재, revision `0003_partc_criteria_imports`를 확인했다.
- **마이그레이션**: 기존 통합 테스트가 최신 DDL/bootstrap 및 upgrade/downgrade/upgrade를 실행한다.
- **실제 애플리케이션 기동**: dependency override 없는 별도 Uvicorn 프로세스에서 실제 MySQL/Redis 풀을 초기화하고 `/health/ready=200`, 무토큰 `/volunteer/stats/me=401`, Part C36개 operation 등록을 확인했다. 프로세스는 점검 후 종료했다. Redis는 중앙 설정의 REDIS_URL을 사용한다.
- **업무 로직/권한/실패 처리**: 신청→심사→승인 시간→통계→알림 저장/읽음, 상벌점 부여자 권한/임계 알림, 징계 배제, Excel 단회/중복/원자성, 파일 처리 중 세션/연도 변경, DB 감사 장애, 낙관적 충돌을 실제 MySQL/Redis 통합으로 검증했다.
- **반복 실행 문제 수정**: 계획서 통합 fixture가 생성한2026 학년도/학생/계획 데이터를 남겨 같은 DB에서 재실행 시 중복 오류가 났다. test 전용 loopback partc_test에서 해당 실행이 만든 UUID/학생/연도만 정리하도록 고쳤다. 동일 DB에서 테스트 연속2회 통과를 확인했다. 운영 데이터를 삭제한 것이 아니다.

## 최종 결과

| 검사 | 결과 |
| --- | --- |
| 전체 pytest, 실제 인프라 활성화 | 321 passed in 329.40s (0:05:29) / 0 skipped |
| 보안 마커, 실제 인프라 활성화 | 235 passed, 86 deselected in 274.97s (0:04:34) / 0 skipped |
| 외부 인프라 tests/integration | **12 passed / 0 skipped** |
| 반복 실행 경계 | 계획서 통합 같은 DB에서1 passed +1 passed |
| Ruff | PASS |
| Domain SAST | 75 files /0 ERROR /0 WARNING /0 suppressed |
| Semgrep Part C·수정 core | 157 rules /39 files /0 findings·errors |
| Ruff S | 전체1103건 /기존/테스트 포함. 범위별 원본 JSON 보존 |
| pip-audit strict | 알려진 취약점 없음 |
| CodeQL security-extended | **15 raw findings**, XLSX 경로 재열기 sink 제거. 아래 분류 참조 |

전체 테스트의 최초 반복에서는 fixture 누출로1 failed/320 passed였고, 이 실패를 숨기지 않고 fixture 수정을 재현한 뒤 전체를 재실행했다. 최종 표는 수정 후 로그를 기준으로 한다. Bandit/Trivy/Gitleaks는 PATH/venv에 없어 미실행이다.

## CodeQL 결과 분류와 실제 수정의 효과

CLI2.27.6 / python-queries1.9.2의 python-security-extended로 **최신 파일 핸들 구현을 새 DB로 추출·분석**했다. 이전 쿼리 팩이 임시 폴더 정리로 없어져 최초 analyze가 실행되지 않았던 기록도 남겼으며, 같은 버전을 다운로드한 뒤 재분석에 성공했다.

1. 이전에 문제였던 `tmp_path.open("rb")`를 통한 **파일 내용 재열기 경고는 없어졌다**. 동일 핸들 검증, 배타 생성, dev/inode 대조와 실패 정리를 유지한다. 경고를 suppress하거나 쿼리에서 제외한 것이 아니다.
2. **raw15건**은 core/storage8, core/email4, core/audit1, routers/system2다. 신규 Part C 도메인 서비스/라우터 파일의 CodeQL 탐지는0건이다. 전체0건이라고 보고하지 않는다.
3. baseline13건과 비교하면 기존 경로/로그 경고는 남아 있고, 변경된 cleanup의 `exists/is_symlink` 및 dev/inode 확인용 `stat(follow_symlinks=False)`가 경로 오염 추적으로 표시된다. 단순 fingerprint 차이는 이동/조건 변경도 포함하므로 이를 모두 새 취약점으로 단정하지 않는다.
4. 달라진 추가 메타데이터 경고는 파일 **내용을 읽는 sink가 아니라 경로의 존재/링크/식별자를 검사**하는 위치다. category 화이트리스트, 서버 UUID, root 경계, 생성 성공 플래그, no-follow 식별자 비교로 범위를 제한한다. 경로순회/파일 교체/충돌/실패 정리 회귀와 실제 Excel 흐름이 통과한다. 이 조건을 근거로 원격 입력에 의한 임의 파일 내용 읽기라고 판정하지 않으며 raw 경고와 수동 검토 근거를 그대로 남긴다.
5. 같은 서비스 계정 권한으로 저장소를 임의 변경할 수 있는 악성 프로세스까지 완전히 격리한다고 주장하지 않는다. 검사-rename 사이의 권한 경계 및 비신뢰 저장소 쓰기 금지 운영 조건은 유지한다. Windows 열린 핸들 rename 호환성은 이번 Linux CI/macOS 검사 범위 밖이다.

따라서 결과는 ‘CodeQL 전체0’이나 ‘무조건 오탐’이 아니라, **재현된 재열기 문제는 수정됐고 남은 정적 경고는 위치/동작/운영 경계로 분류한 상태**다. 기존 frozen core/Part A 경고를 임의로 수정하거나 숨기지 않았다.

## 아직 인수 완료로 표시하지 않는 연동

실제 서버 OpenAPI에서 다음 공통 경로가 없는 것을 확인했다.

- **Part B STU-01/02**: 학생 종합 인증/대시보드 HTTP 경로. Part C 승인 시간과 calculator 검증은 있어도 종합 화면까지의 연결을 완료했다고 주장하지 않는다.
- **Part D TASK-04**: `/notifications/stream` SSE 게이트웨이 및 실시간 이벤트 전달. Part C DB 알림 생성/조회와 실시간 전송은 별개다. C-9 SSE 체크는 미완료로 정정했다.

사용자 제공 디자인 프롬프트를 읽었으며, 현재 저장소에는 프론트 프로젝트와 DESIGN.md가 없다. 사용자 확인에 따라 웹 UI는 이번 범위에서 제외한다. 실제1365/NEIS 원시 양식 샘플 검수·증빙 진위·운영 배포·학교 계정 사용자 인수도 이번 격리 검증과 구분한다. Part C API36개 구현을 제품 전체 또는 이 미연결 항목까지 완성한 것으로 표현하지 않는다.

## 재현 조건과 증거

- 전용 loopback MySQL8.0/Redis7, DB 이름 partc_test, UTC 세션·READ COMMITTED. 운영 DB·계정은 사용하지 않았다.
- Part C 테스트: PARTC_MYSQL_CONFIG/PARTC_REDIS_CONFIG에 임시 접속 JSON을 지정한다.
- 공통2개 통합 테스트: RUN_INTEGRATION_TESTS=1, DATABASE_HOST/PORT/NAME/USER/PASSWORD를 같은 전용 DB로 지정한다. REDIS_URL도 전용 Redis로 지정한다. get_settings 중앙 진입점을 그대로 사용한다.
- 실행: `pytest -q tests/integration`, `pytest -q`, `pytest -q -m security`.
- 원본: 프로젝트 상위 `검사결과/part-c-final-validation/`의 integration.log, pytest-all-infrastructure-final.log, security-all-infrastructure.log, plan-repeat-*.log, runtime-smoke.json, schema-evidence.json, codeql.sarif, codeql-triage.json 및 SAST/SCA 로그.

검증 완료 후 전용 컨테이너/임시 접속정보/별도 서버 프로세스를 정리한다. 최신 develop 반영 후 feature만 Push하고 PR #38에 결과/인수 경계를 갱신한다. 머지하지 않는다.
