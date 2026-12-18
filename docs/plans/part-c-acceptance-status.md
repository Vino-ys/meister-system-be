# Part C 백엔드 구현·검증·연동 인수표

API 수만으로 완료를 판정하지 않는다. 사용자 확인 범위는 백엔드 Part C 검증·연동이며 프론트 구축은 제외한다. 36개 API는 구현됐지만 아래 공통 기능 연동이 끝나기 전 제품 전체/완전한 Part C 인수 완료라고 표현하지 않는다.

| 항목 | 현재 상태 | 근거/제약 |
| --- | --- | --- |
| 계획·실적·심사·단일/일괄 부여·징계 | 구현·실제 DB 검증 | volunteer 서비스 및 MySQL 통합 |
| 통계·법정85h·일일/도우미 상한 | 구현·실제 DB 검증 | 승인 시간만 산입, 징계 배제, calculator SSOT |
| Strict DTO·역할/행 인가·감사·원자성·버전 | 구현·정상/실패/경쟁 검증 | 타 학급 차단, 감사 실패 롤백, 동시 갱신 재현 |
| 스키마·인덱스·마이그레이션 | 구현·실제 DB 적용 | DDL37테이블 + Alembic 관리 테이블, revision0003, upgrade/downgrade/upgrade |
| 교사 예외 확인·Excel 단회/중복 방지 | 구현·실제 Redis/MySQL 검증 | 표준 교환 XLSX, UID/외부 불변ID, 행 수/파일 방어 |
| 상벌점 규칙·부여자 권한·10/20 임계 | 구현·실제 DB 경쟁 검증 | 교사 전용 부여, 관리자 이관, 수신자별 중복 방지 |
| 알림 저장·목록·읽음·미확인 수 | 구현·HTTP 검증 | 요청별 수신자 격리, 관리자도 본인 알림만 |
| 실제 FastAPI 시작·DB/Redis 풀·readiness | 격리 환경 확인 | 별도 프로세스 /health/ready=200, 무토큰 stats=401 |
| 종합 인증/대시보드 STU-01/02 연결 | **미완료: Part B 공통 기능 의존** | 현재 앱에 해당 라우터가 없으며 calculator의 합산/충족 검증을 HTTP 종합 인증 연동 완료로 간주하지 않음 |
| 실시간 알림 SSE TASK-04 | **미완료: Part D 공통 게이트웨이 의존** | DB 알림 생성은 동작하지만 /notifications/stream 라우터와 Pub/Sub 전달은 현재 없음 |
| 공급자 원시1365/NEIS 파일 실사용 검수 | **미확인** | 표준 교환 템플릿으로 정규화한 파일만 검증. 실제 공급자 샘플/운영 파일 진위 확인 제외 |
| 운영 배포·학교 계정 사용자 인수 | **미실시** | 운영 DB/계정을 사용하지 않고 전용 loopback 테스트 환경만 사용 |
| 웹 화면·시각 디자인·프론트 연동 | **이번 범위 제외** | 현재 폴더는 BE만 존재. 사용자 제공 디자인 프롬프트를 읽었으나 DESIGN.md/프론트 저장소는 없음 |

## 팀 공통 기능 연결 시 지켜야 할 계약

- Part B STU-01/02가 실제 student/year scope로 조회한 APPROVED·비삭제·비징계·산입 volunteer_records의 approved_hours와 당해/누적 merits를 calculator SSOT에 넘겨야 한다. 임의 고정 환산식이나 학생 신청 시간을 인정 시간으로 쓰면 안 된다. 시간→영역 점수 정책은 관리자가 설정한 평가항목/스코어링 규칙을 따라야 하며 Part C가 임의 매핑하지 않는다.
- Part D TASK-04는 실시간 인증/세션 폐기와 수신자 UUID 격리를 유지해야 한다. DB notifications가 내구성 있는 원장이며, 롤백 전 이벤트를 발행하거나 Redis 성공을 DB commit 대신 사용하면 안 된다. Part C는 현재 notification DB 생성까지 제공한다. 실시간 발행/게이트웨이 전달 완료로 표시하지 않는다.
- 종합 인증·SSE의 공유 엔드포인트는 담당 모듈과 통합할 때 실제 HTTP 테스트를 추가한다. 이번에 다른 Part의 미등록 라우터를 임의로 중복 구현하지 않았다.

## 제공 디자인 프롬프트의 백엔드 데이터 연결점

| 화면 요소 | 현재 제공 데이터 | 연결 상태 |
| --- | --- | --- |
| 누적 인정 봉사시간 / 남은 시간 | GET /volunteer/stats/me의 cumulative_hours, goal_hours, hours_needed | Part C API 준비 |
| 봉사 신청·계획·실적·교사 심사 | /volunteer/plans, /volunteer/records, review/grant/batch-grant | Part C API 준비 |
| 상벌점 내역 / 담임 임계 패널 | GET /points, GET /points/notifications/threshold | Part C API 준비 |
| 알림 배지·최근 알림 | /notifications/unread-count, GET /notifications | 공통/Part C API 준비 |
| 714/900점·5영역 등급·종합 상벌점 요약 | STU-01/02 등 Part B 인증 종합 API | 현재 라우터 미등록, 화면의 예시 수치를 실제 데이터로 오인하지 않음 |
| 실시간 종 아이콘 갱신 | TASK-04 /notifications/stream | 현재 미연결 |

디자인 프롬프트의 색상·레이아웃·가상 학생 정보는 서버 비즈니스 규칙이나 실제 개인정보로 사용하지 않는다. 최종 검사 결과는 docs/security/part-c-final-validation.md 및 PR #38 본문을 따른다.
