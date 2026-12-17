# Part C 1차 기능 완성 검증 (#37)

기준 develop `0d405df`, 운영 코드 검증 HEAD `5765dcc`. 봉사 심사·직접/일괄 부여·징계 등록·실적 다운로드와 알림 센터를 추가했다. 기존 11개 + VOL 5개 + 알림 4개(기존 unread-count 재사용 1개 포함) = **20/36개 구현**이다. 남은 통계·기준·Excel 7개, 상벌점 9개는 미구현이며 주간 계획에서 별도 추적한다. 이 PR은 전체 완료가 아니다.

## 보안 변경과 재현

- CLOSED 학년도 단건/명시적 연도 목록의 읽기 일관성을 맞추되 실제 연도·학급 코어 인가를 유지하고 CLOSED 쓰기는 차단한다. 공백 special_reason은 일일 상한 확장 근거가 아니다.
- 심사/부여는 학생 FOR UPDATE 이후 범위·버전·시간 예산을 재검증한다. 승인 시 학생 신청 예외를 신뢰하지 않고 교사 확인 값으로 검증/저장한다. 반려 시 학생 신청 값은 재제출을 위해 보존한다. 승인 전후 시간과 확인 근거를 감사 기록한다.
- 일괄 부여는 최대 100명·정렬 잠금·전부 성공/전부 롤백 정책이다. 감사/알림 INSERT 실패 시 승인/부여도 롤백한다. 징계는 비산입으로 강제하고 calculator 누적에서 제외되는지 실제 DB로 확인했다.
- 알림은 관리자도 본인 recipient_uuid에 한정한다. 타인/미존재는 동일 404, 읽음 처리는 최초 read_at을 유지한다. 다운로드는 행/파일 소유권 인가 후 단회 60초 ticket을 발행한다.
- 신규 API는 기존 인증 선검증/요청 Actor 재사용 가드, RBAC, 공통 Rate Limit, Strict DTO, SrFormat을 사용한다. core/DDL/Alembic 변경 없음.

## 검증 결과

| 검사 | 결과 |
| --- | --- |
| Ruff | PASS |
| Domain SAST | 58 files / 0 ERROR / 0 WARNING / 0 suppressed |
| pytest -q | 265 passed / 5 skipped |
| pytest -q -m security | 181 passed / 3 skipped / 86 deselected |
| 실제 MySQL 8.0 + Redis 7 | 계획/실적·심사·부여·알림/Redis 3 passed, 최종 실적·Redis 재검증 2 passed |
| Semgrep Part C | 157 rules / 21 files / 0 findings / 0 errors |
| Semgrep 전체 | 61 files / 기존 6 findings |
| CodeQL security-extended | develop/변경 각각 13건 / rule·file·line 기준 신규 0건 / Part C 운영 코드 0건 |
| Ruff S | 전체 1008건 / Part C 운영 코드 0건 |
| pip-audit strict | 알려진 취약점 없음 |

CodeQL CLI 2.27.6 / python-queries 1.9.2. 기존 탐지는 core/storage.py 6, core/email.py 4, routers/system.py 2, core/audit.py 1이다. Semgrep 기존 6건은 main.py/bootstrap_admin.py 설정이다. Ruff S는 테스트 assert와 기존 코드도 포함한다. 파트 밖 기존 경고는 해결했다고 주장하지 않는다. Bandit/Trivy/Gitleaks는 PATH/venv에 없어 미실행이다.

기본 skip 5개 중 Part C 외부 인프라 테스트 3개는 전용 loopback MySQL/Redis에서 별도 실행했다. Part B 외부 인프라 skip까지 검증했다고 주장하지 않는다. 임시 컨테이너/접속정보는 정리했다. 실제 포털 파일 진위·외부 침투·미구현 16개 기능은 검사 범위 밖이다. 검사 통과는 모든 취약점 부재 보장이 아니다.

## 재현

```sh
ruff check . && python3 scripts/sast_domain_check.py && pytest -q
pytest -q -m security
semgrep scan --config p/python --config .semgrep/part-c.yml \
  --include 'routers/volunteer*.py' --include 'services/volunteer*.py' --include 'schemas/volunteer*.py' \
  --include 'routers/notifications.py' --include 'services/notifications.py' --include 'schemas/notifications.py' \
  --error --strict --metrics=off --disable-version-check .
ruff check --select S .
pip-audit --strict --no-deps --disable-pip -r <pip-freeze-requirements>
```

원본 로그/JSON/SARIF는 프로젝트 상위 `검사결과/part-c-37/`에 보존했다. PR에는 본 보고서와 CI Semgrep artifact를 연결한다. 최신 develop 반영 후 feature 브랜치만 push하며 머지하지 않는다.
