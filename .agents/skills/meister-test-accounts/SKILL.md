---
name: meister-test-accounts
description: >-
  Runbook for creating, verifying, and cleaning up test accounts (student, teacher,
  admin) in the BSSM Meister V2 system using email-first auto-issued initial passwords
  and forced first-login password change. Use when a teammate needs to provision
  sandbox/QA accounts for local or staging testing.
---

# Meister V2 테스트 계정 발급·검증 런북

## 1. 사전 확인 및 안전 수칙
- **대상 환경**: 반드시 로컬(`http://127.0.0.1:8000` / `http://localhost:3000`) 또는 스테이징에서만 실행한다. **운영 DB 실행 금지.**
- **네이밍 규칙** (실데이터 충돌 방지):
  - 이메일: `test.<role>.<tag>@bssm.hs.kr` (예: `test.stu.a@bssm.hs.kr`, `test.tch.a@bssm.hs.kr`)
  - 학생 고유번호: `TEST2026xxxx`
  - 학년/반/번호: 기존 재학생과 겹치지 않는 조합 사용 (예: 1학년 4반 20번 이후)
- **비밀번호 보안**: 자동 발급된 12자 초기 비밀번호(`issued_credentials` / `initial_password`)는 1회 배부 용도로만 사용하고, Git·로그·채팅·PR 본문에 평문으로 남기지 않는다.

## 2. 최초 관리자 계정 부트스트랩 (빈 DB 최초 1회)
```bash
docker compose -p meister_local -f be/docker-compose.yml --env-file be/.env \
  exec -e INITIAL_ADMIN_PASSWORD='<12자_이상_대소문자_숫자_특수문자>' \
  backend python scripts/bootstrap_admin.py
```

## 3. 테스트 계정 생성 3가지 경로

### A. 단건 생성 (권장 — UI `/admin/users` 또는 API)
관리자 Access Token 발급 후 호출한다. `initial_password`를 생략하면 12자 랜덤 비밀번호가 자동 발급되어 **응답에 1회만 반환**되고 `must_change_password=true`로 저장된다.

- **학생 등록 (`POST /api/v2/admin/users/students`)**
  ```bash
  curl -sS -X POST "http://127.0.0.1:8000/api/v2/admin/users/students" \
    -H "Authorization: Bearer $ADMIN_TOKEN" \
    -H "Content-Type: application/json" \
    -d '{
      "name": "테스트학생",
      "student_uid": "TEST20260001",
      "grade": 1,
      "class_no": 4,
      "number": 21,
      "target_year": 2026,
      "email": "test.stu.01@bssm.hs.kr"
    }'
  ```
  - UI 사용 시: `/admin/users` → `학생 등록` 버튼 → 생성 직후 뜨는 1회성 초기 비밀번호 확인/복사 모달에서 확인.

- **교사 등록 (`POST /api/v2/admin/users/teachers`)**
  ```bash
  curl -sS -X POST "http://127.0.0.1:8000/api/v2/admin/users/teachers" \
    -H "Authorization: Bearer $ADMIN_TOKEN" \
    -H "Content-Type: application/json" \
    -d '{
      "name": "테스트교사",
      "email": "test.tch.01@bssm.hs.kr",
      "position": "일반교사"
    }'
  ```
  - 담임 테스트 시 `"position": "정담임"` 또는 `"부담임"`과 함께 `"grade"`, `"class_no"`, `"year"`를 추가한다.
  - UI 사용 시: `/admin/users` → `교사 등록` 버튼.

### B. 다수 일괄 생성 (UI `/admin/import` 또는 Excel 업로드 API)
- `아이디(id)` 열 생략 가능 (**이메일 우선**):
  - 학생 양식 열: `email,name,student_uid,grade,class_no,number,id,department,admission_year` (`id` 선택)
  - 교사 양식 열: `email,name,id` (`id` 선택)
- **업로드 엔드포인트**:
  - 학생: `POST /api/v2/admin/users/batch/students` (`multipart/form-data`: `file`, `target_year`)
  - 교사: `POST /api/v2/admin/users/batch/teachers` (`multipart/form-data`: `file`)
- **초기 비밀번호 배부**:
  - API 응답의 `data.issued_credentials` (`[{email, name, initial_password, id, student_uid?}]`)를 사용한다.
  - UI(`/admin/import`)에서는 업로드 직후 표시되는 **`초기 비밀번호 CSV 다운로드`** 버튼(UTF-8 BOM CSV)으로 1회 내려받는다.
- **NEIS 포트폴리오 15열 양식(`.xlsx`)**: `email` 없는 사전 명단으로 등록되며 초기 비밀번호 대신 `INVITE_ONLY_MARKER`가 설정된다(`/signup` 이메일 대조 활성화 테스트용).

### C. 초대 코드 가입 테스트
```bash
curl -sS -X POST "http://127.0.0.1:8000/api/v2/admin/users/invitations" \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"role": "student", "count": 1, "expires_days": 7, "memo": "QA 테스트"}'
```
- UI(`/admin/users` → `초대 코드` 탭)에서도 발급 가능. 이후 `/signup`의 `초대·관리자 코드로 가입하기`로 검증한다.

## 4. 이메일 로그인 및 최초 비밀번호 강제 변경 검증
1. **초기 로그인** (`must_change_password: true` 확인)
   ```bash
   curl -sS -X POST "http://127.0.0.1:8000/api/v2/auth/login" \
     -H "Content-Type: application/json" \
     -d '{"username": "test.stu.01@bssm.hs.kr", "password": "<ISSUED_PW>"}'
   ```
2. **변경 전 일반 API 차단 확인** (`HTTP 403` 기대)
   ```bash
   curl -s -o /dev/null -w "%{http_code}\n" \
     -H "Authorization: Bearer $USER_TOKEN" \
     "http://127.0.0.1:8000/api/v2/criteria"
   ```
3. **강제 비밀번호 변경** (`must_change_password: false` 전환 확인)
   ```bash
   curl -sS -X POST "http://127.0.0.1:8000/api/v2/auth/force-change-password" \
     -H "Authorization: Bearer $USER_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"current_password": "<ISSUED_PW>", "new_password": "<NEW_STRONG_PW>"}'
   ```
4. **FE 실화면 확인**: `http://localhost:3000/login`에서 **이메일 + 초기 비밀번호** 로그인 → `/change-password` 자동 이동 → 새 비밀번호 변경 → 역할별 대시보드(`/student`, `/teacher`, `/admin`) 진입 확인.

## 5. 테스트 종료 후 계정 정리
```bash
curl -sS -X PATCH "http://127.0.0.1:8000/api/v2/admin/users/<USER_UUID>/soft-delete" \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"reason": "테스트 계정 정리"}'
```
- 또는 UI `/admin/users`에서 대상 계정 선택 후 `계정 비활성화 (Soft Delete)`.
