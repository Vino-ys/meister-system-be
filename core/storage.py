"""
core/storage.py - 심층 방어 파일 업로드/다운로드/고아 파일 GC 스토리지 모듈.

- 64KB 청크 `.tmp` 스트리밍, 50MB(52,428,800B) 상한, 0B 차단
- 19종 확장자 + 엄격한 첫 32B 매직바이트 검사 (ISO BMFF `ftyp` 브랜드, `.mov`, `.txt` 바이너리 차단)
- 심볼릭 링크 차단 및 `resolve().is_relative_to(UPLOAD_ROOT.resolve())` 경로순회 방어
- `os.replace` 원자적 저장 + `finally` `.tmp` 무조건 삭제
- `Content-Disposition: attachment` + `X-Content-Type-Options: nosniff` 스트림 다운로드
- 3테이블(`submissions`, `volunteer_plans`, `volunteer_records`) 기준 >1h 고아 파일 GC
"""

from __future__ import annotations

import asyncio
import codecs
import contextlib
import logging
import os
import re
import uuid
from collections.abc import AsyncIterator
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

from fastapi import UploadFile
from fastapi.responses import StreamingResponse

from core.config import get_settings
from core.exceptions import AppException, ErrorCode
from core.security_utils import validate_xlsx_workbook_limits, validate_zip_bomb

logger = logging.getLogger("meister.storage")

ALLOWED_EXTENSIONS: set[str] = {
    # 이미지 (7)
    ".jpg",
    ".jpeg",
    ".png",
    ".gif",
    ".webp",
    ".heic",
    ".heif",
    # 영상 (4)
    ".mp4",
    ".mov",
    ".avi",
    ".webm",
    # 문서/압축 (8)
    ".pdf",
    ".zip",
    ".hwp",
    ".hwpx",
    ".docx",
    ".xlsx",
    ".pptx",
    ".txt",
}

ALLOWED_CATEGORIES = frozenset(
    {
        "submissions",
        "volunteer_plans",
        "volunteer_records",
        "volunteer",
        "system",
        "exports",
    }
)
GC_SCANNABLE_CATEGORIES = frozenset(
    {
        "submissions",
        "volunteer_plans",
        "volunteer_records",
        "volunteer",
    }
)

MAX_FILE_SIZE_BYTES: int = 52_428_800  # 50MB
CHUNK_SIZE_BYTES: int = 256 * 1024     # 256KB

_PREFIX_SIGNATURES: dict[str, tuple[bytes, ...]] = {
    ".jpg": (b"\xFF\xD8\xFF",),
    ".jpeg": (b"\xFF\xD8\xFF",),
    ".png": (b"\x89PNG\r\n\x1a\n",),
    ".gif": (b"GIF87a", b"GIF89a"),
    ".webm": (b"\x1A\x45\xDF\xA3",),
    ".pdf": (b"%PDF-",),
    ".zip": (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"),
    ".hwp": (b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1",),
    ".hwpx": (b"PK\x03\x04",),
    ".docx": (b"PK\x03\x04",),
    ".xlsx": (b"PK\x03\x04",),
    ".pptx": (b"PK\x03\x04",),
}

_HEIC_BRANDS = frozenset({b"heic", b"heix", b"hevc", b"hevx", b"mif1", b"msf1"})
_HEIF_BRANDS = frozenset({b"heif", b"mif1", b"msf1"})
_MP4_BRANDS = frozenset(
    {b"isom", b"iso2", b"mp41", b"mp42", b"avc1", b"M4V ", b"f4v ", b"dash", b"msnv", b"NDSC", b"3gp4", b"3gp5"}
)
_MOV_FTYP_BRANDS = frozenset({b"qt  "})
_MOV_NON_FTYP_BOXES = frozenset({b"moov", b"free", b"mdat", b"wide", b"skip", b"pnot"})

_DISALLOWED_TEXT_BYTES = frozenset(
    {0x00, *range(0x01, 0x09), 0x0B, 0x0C, *range(0x0E, 0x20), 0x7F}
)
_BINARY_EXPLOIT_PREFIXES = (
    b"MZ",
    b"\x7fELF",
    b"\xca\xfe\xba\xbe",
    b"\xcf\xfa\xed\xfe",
    b"\xce\xfa\xed\xfe",
    b"%PDF-",
    b"PK\x03\x04",
    b"\x89PNG\r\n\x1a\n",
    b"\xFF\xD8\xFF",
    b"\xD0\xCF\x11\xE0",
)


def get_upload_root(base_upload_dir: str | Path | None = None) -> Path:
    """정규화된 업로드 루트 Path를 반환합니다."""
    if base_upload_dir is not None:
        return Path(base_upload_dir).resolve()
    return Path(get_settings().UPLOAD_ROOT).resolve()


def get_upload_base_dir() -> str:
    """업로드 루트 절대 경로 문자열을 반환합니다."""
    return str(get_upload_root())


def get_file_extension(filename: str | None) -> str:
    """파일명에서 소문자 확장자를 추출합니다."""
    if not filename or "." not in filename:
        return ""
    _, ext = os.path.splitext(filename)
    return ext.lower().strip()


def sanitize_filename(filename: str | None) -> str:
    """원본 파일명에서 경로 구분자, 널 바이트, 제어 문자 및 트래버설 패턴을 정제합니다."""
    if not filename:
        return "unnamed_file"
    clean_name = filename.replace("\\", "/").rstrip("/").split("/")[-1]
    clean_name = clean_name.replace("\x00", "").replace("\r", "").replace("\n", "")
    clean_name = re.sub(r"\.\.+", ".", clean_name)
    clean_name = re.sub(r'[\/\\:\*\?"<>|;]', "_", clean_name).strip()
    if not clean_name or clean_name == ".":
        return "unnamed_file"
    if len(clean_name) > 200:
        name_part, ext_part = os.path.splitext(clean_name)
        clean_name = name_part[: max(1, 200 - len(ext_part))] + ext_part
    return clean_name


def validate_file_extension(filename: str | None) -> str:
    """19종 허용 확장자 화이트리스트를 검증합니다."""
    ext = get_file_extension(filename)
    if not ext or ext not in ALLOWED_EXTENSIONS:
        raise AppException(
            ErrorCode.INVALID_FILE_TYPE,
            f"허용되지 않은 파일 형식({ext or '없음'})입니다.",
        )
    return ext


def _extract_ftyp_brands(header_bytes: bytes) -> set[bytes]:
    """ISO BMFF `ftyp` 박스의 major brand(8:12) 및 compatible brands(16:32)를 4바이트 단위로 추출합니다."""
    brands: set[bytes] = set()
    limit = min(len(header_bytes), 32)
    if limit >= 12:
        brands.add(header_bytes[8:12])
    for offset in range(16, limit - 3, 4):
        brands.add(header_bytes[offset : offset + 4])
    return brands


def _is_valid_text_sample(sample: bytes) -> bool:
    """`.txt` 파일이 실행파일/바이너리가 아닌 유효 텍스트(UTF-8/CP949)인지 검사합니다."""
    if not sample:
        return False
    for prefix in _BINARY_EXPLOIT_PREFIXES:
        if sample.startswith(prefix):
            return False
    if any(b in _DISALLOWED_TEXT_BYTES for b in sample):
        return False

    # 32바이트 절단 경계의 불완전 멀티바이트 시퀀스를 고려하여 끝 최대 3바이트까지 트리밍 허용
    for trim in range(min(4, len(sample))):
        chunk = sample[: len(sample) - trim] if trim > 0 else sample
        if not chunk:
            continue
        try:
            chunk.decode("utf-8", errors="strict")
            return True
        except UnicodeDecodeError:
            pass
        try:
            chunk.decode("cp949", errors="strict")
            return True
        except UnicodeDecodeError:
            pass
    return False


def validate_magic_bytes(header_bytes: bytes, ext: str) -> bool:
    """첫 32바이트 바이너리 시그니처와 확장자의 일치를 엄격 검증합니다."""
    if not header_bytes:
        return False
    norm_ext = ext.lower().strip()
    if norm_ext not in ALLOWED_EXTENSIONS:
        return False

    sample = header_bytes[:32]

    if norm_ext == ".webp":
        return len(sample) >= 12 and sample[:4] == b"RIFF" and sample[8:12] == b"WEBP"

    if norm_ext == ".avi":
        return len(sample) >= 12 and sample[:4] == b"RIFF" and sample[8:12] == b"AVI "

    if norm_ext == ".heic":
        if len(sample) < 12 or sample[4:8] != b"ftyp":
            return False
        return bool(_extract_ftyp_brands(sample) & _HEIC_BRANDS)

    if norm_ext == ".heif":
        if len(sample) < 12 or sample[4:8] != b"ftyp":
            return False
        return bool(_extract_ftyp_brands(sample) & _HEIF_BRANDS)

    if norm_ext == ".mp4":
        if len(sample) < 12 or sample[4:8] != b"ftyp":
            return False
        return bool(_extract_ftyp_brands(sample) & _MP4_BRANDS)

    if norm_ext == ".mov":
        if len(sample) < 8:
            return False
        box_size = int.from_bytes(sample[:4], "big")
        box_type = sample[4:8]
        if box_type == b"ftyp":
            return len(sample) >= 12 and bool(_extract_ftyp_brands(sample) & _MOV_FTYP_BRANDS)
        if box_type not in _MOV_NON_FTYP_BOXES:
            return False
        if box_size == 0:
            return False
        if box_type == b"wide" and box_size != 8:
            return False
        if box_size == 1:
            if len(sample) < 16:
                return False
            ext_size = int.from_bytes(sample[8:16], "big")
            return 16 <= ext_size <= MAX_FILE_SIZE_BYTES
        return 8 <= box_size <= MAX_FILE_SIZE_BYTES

    if norm_ext == ".txt":
        return _is_valid_text_sample(sample)

    signatures = _PREFIX_SIGNATURES.get(norm_ext)
    if not signatures:
        return False
    return any(sample.startswith(sig) for sig in signatures)


def _normalize_relative_path(raw_path: str) -> str:
    if not raw_path or "\x00" in raw_path:
        raise AppException(ErrorCode.VALIDATION_ERROR, "유효하지 않은 파일 경로입니다.")

    cleaned = raw_path.strip().replace("\\", "/")
    if cleaned.startswith("/uploads/"):
        cleaned = cleaned[len("/uploads/") :]
    elif cleaned.startswith("uploads/"):
        cleaned = cleaned[len("uploads/") :]
    cleaned = cleaned.lstrip("/")

    if not cleaned:
        raise AppException(ErrorCode.VALIDATION_ERROR, "파일 경로가 비어 있습니다.")

    parts = [p for p in cleaned.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise AppException(ErrorCode.VALIDATION_ERROR, "허용되지 않은 경로 탐색 문자열이 포함되어 있습니다.")

    return "/".join(parts)


def _assert_no_symlinks_under_root(root: Path, target: Path) -> None:
    """루트와 대상 경로 사이의 모든 경로 구성 요소에 심볼릭 링크가 없는지 검사합니다."""
    if root.is_symlink():
        raise AppException(ErrorCode.VALIDATION_ERROR, "허용되지 않은 심볼릭 링크 경로입니다.")
    try:
        rel_parts = target.relative_to(root).parts
    except ValueError as exc:
        raise AppException(ErrorCode.VALIDATION_ERROR, "저장소 루트 외부 경로에 접근할 수 없습니다.") from exc

    cur = root
    for part in rel_parts:
        cur = cur / part
        if cur.is_symlink():
            raise AppException(ErrorCode.VALIDATION_ERROR, "심볼릭 링크 파일은 허용되지 않습니다.")


def validate_file_path_under_root(
    file_path: str,
    base_upload_dir: str | Path | None = None,
) -> Path:
    """
    상대/웹 경로(`/uploads/...`)가 UPLOAD_ROOT 내부인지 검증하고
    심볼릭 링크·경로순회를 차단한 안전한 절대 Path를 반환합니다.
    """
    root = get_upload_root(base_upload_dir)
    rel_clean = _normalize_relative_path(file_path)
    candidate = root / rel_clean

    _assert_no_symlinks_under_root(root, candidate)

    resolved = candidate.resolve()
    if not resolved.is_relative_to(root):
        raise AppException(ErrorCode.VALIDATION_ERROR, "저장소 루트를 벗어난 경로입니다.")
    return resolved


def _validate_and_write_txt_chunk(
    out_fp: Any,
    chunk: bytes,
    utf8_decoder: Any,
    cp949_decoder: Any,
    utf8_valid: bool,
    cp949_valid: bool,
) -> tuple[bool, bool]:
    if set(chunk) & _DISALLOWED_TEXT_BYTES:
        raise AppException(ErrorCode.INVALID_FILE_TYPE)
    if utf8_valid and utf8_decoder is not None:
        try:
            utf8_decoder.decode(chunk, final=False)
        except UnicodeDecodeError:
            utf8_valid = False
    if cp949_valid and cp949_decoder is not None:
        try:
            cp949_decoder.decode(chunk, final=False)
        except UnicodeDecodeError:
            cp949_valid = False
    if not utf8_valid and not cp949_valid:
        raise AppException(ErrorCode.INVALID_FILE_TYPE)
    out_fp.write(chunk)
    return utf8_valid, cp949_valid


async def save_upload_file(
    file: UploadFile,
    category: str = "submissions",
    max_size_bytes: int = MAX_FILE_SIZE_BYTES,
    base_upload_dir: str | Path | None = None,
) -> dict[str, Any]:
    """
    64KB 청크 `.tmp` 스트리밍 + 50MB 상한 + 0B 차단 + 19종 확장자 & 32B 매직바이트 검증 +
    심볼릭 링크 차단 + `os.replace` 원자적 저장을 수행합니다.
    """
    if not file or not file.filename:
        raise AppException(ErrorCode.VALIDATION_ERROR, "업로드할 파일이 제공되지 않았습니다.")

    clean_category = (category or "submissions").strip()
    if clean_category not in ALLOWED_CATEGORIES:
        raise AppException(ErrorCode.VALIDATION_ERROR, f"허용되지 않은 업로드 카테고리입니다: {clean_category}")

    ext = validate_file_extension(file.filename)
    upload_root = get_upload_root(base_upload_dir)

    now = datetime.now()
    target_dir = upload_root / clean_category / now.strftime("%Y") / now.strftime("%m")
    _assert_no_symlinks_under_root(upload_root, target_dir)
    await asyncio.to_thread(target_dir.mkdir, parents=True, exist_ok=True)
    _assert_no_symlinks_under_root(upload_root, target_dir)

    resolved_dir = target_dir.resolve()
    if not resolved_dir.is_relative_to(upload_root):
        raise AppException(ErrorCode.VALIDATION_ERROR, "유효하지 않은 저장 디렉터리입니다.")

    file_uuid = uuid.uuid4().hex
    tmp_path = resolved_dir / f"{file_uuid}.tmp"
    final_path = resolved_dir / f"{file_uuid}{ext}"

    total_bytes = 0
    first_chunk_checked = False
    header_buffer = bytearray()
    utf8_decoder = codecs.getincrementaldecoder("utf-8")(errors="strict") if ext == ".txt" else None
    cp949_decoder = codecs.getincrementaldecoder("cp949")(errors="strict") if ext == ".txt" else None
    utf8_valid = ext == ".txt"
    cp949_valid = ext == ".txt"

    created = False
    try:
        out_fp = await asyncio.to_thread(open, tmp_path, "x+b")
        created = True
        try:
            while True:
                chunk = await file.read(CHUNK_SIZE_BYTES)
                if not chunk:
                    break

                total_bytes += len(chunk)
                if total_bytes > max_size_bytes:
                    raise AppException(ErrorCode.FILE_TOO_LARGE)

                if not first_chunk_checked:
                    header_buffer.extend(chunk[: 32 - len(header_buffer)])
                    if len(header_buffer) >= 32:
                        first_chunk_checked = True
                        if not validate_magic_bytes(bytes(header_buffer), ext):
                            raise AppException(ErrorCode.INVALID_FILE_TYPE)

                if ext == ".txt":
                    utf8_valid, cp949_valid = await asyncio.to_thread(
                        _validate_and_write_txt_chunk,
                        out_fp,
                        chunk,
                        utf8_decoder,
                        cp949_decoder,
                        utf8_valid,
                        cp949_valid,
                    )
                else:
                    await asyncio.to_thread(out_fp.write, chunk)
            if total_bytes == 0:
                raise AppException(ErrorCode.INVALID_FILE_TYPE, "빈 파일(0바이트)은 업로드할 수 없습니다.")

            if not first_chunk_checked and not validate_magic_bytes(bytes(header_buffer), ext):
                raise AppException(ErrorCode.INVALID_FILE_TYPE)

            if ext == ".txt":
                if utf8_valid and utf8_decoder is not None:
                    try:
                        utf8_decoder.decode(b"", final=True)
                    except UnicodeDecodeError:
                        utf8_valid = False
                if cp949_valid and cp949_decoder is not None:
                    try:
                        cp949_decoder.decode(b"", final=True)
                    except UnicodeDecodeError:
                        cp949_valid = False
                if not utf8_valid and not cp949_valid:
                    raise AppException(ErrorCode.INVALID_FILE_TYPE)

            await asyncio.to_thread(out_fp.flush)
            if ext == ".xlsx":
                # 경로로 다시 열지 않고 작성한 동일 파일 핸들을 검증합니다.
                await asyncio.to_thread(out_fp.seek, 0)
                await asyncio.to_thread(validate_xlsx_workbook_limits, out_fp)
            elif ext in (".zip", ".docx", ".pptx", ".hwpx"):
                await asyncio.to_thread(out_fp.seek, 0)
                await asyncio.to_thread(validate_zip_bomb, out_fp)

            _assert_no_symlinks_under_root(upload_root, tmp_path)
            _assert_no_symlinks_under_root(upload_root, final_path)
            if not final_path.resolve().is_relative_to(upload_root):
                raise AppException(ErrorCode.VALIDATION_ERROR, "저장소 경계 검증 실패")

            written = os.fstat(out_fp.fileno())
            candidate = tmp_path.stat(follow_symlinks=False)
            if (written.st_dev, written.st_ino) != (candidate.st_dev, candidate.st_ino):
                raise AppException(ErrorCode.VALIDATION_ERROR, "임시 파일이 변경되었습니다.")
            await asyncio.to_thread(os.replace, tmp_path, final_path)
        finally:
            await asyncio.to_thread(out_fp.close)
    finally:
        if created and (tmp_path.exists() or tmp_path.is_symlink()):
            try:
                await asyncio.to_thread(tmp_path.unlink)
            except OSError:
                pass
        with contextlib.suppress(Exception):
            await file.seek(0)

    rel_path = final_path.relative_to(upload_root).as_posix()
    web_path = f"/uploads/{rel_path}"

    return {
        "file_path": web_path,
        "relative_path": rel_path,
        "disk_path": str(final_path),
        "original_filename": sanitize_filename(file.filename),
        "file_size": total_bytes,
        "content_type": file.content_type or "application/octet-stream",
    }


def _close_and_maybe_unlink(fp: Any, path: Path, delete_after_stream: bool) -> None:
    try:
        fp.close()
    finally:
        if delete_after_stream:
            with contextlib.suppress(OSError):
                path.unlink(missing_ok=True)


async def _iter_file_chunks(
    path: Path,
    chunk_size: int = CHUNK_SIZE_BYTES,
    *,
    delete_after_stream: bool = False,
) -> AsyncIterator[bytes]:
    fp = await asyncio.to_thread(open, path, "rb")
    try:
        while True:
            data = await asyncio.to_thread(fp.read, chunk_size)
            if not data:
                break
            yield data
    finally:
        try:
            await asyncio.shield(asyncio.to_thread(_close_and_maybe_unlink, fp, path, delete_after_stream))
        except BaseException:
            # 클라이언트 연결 중단/태스크 취소 시에도 파일 핸들 반환 및 exports/ 임시 PII 삭제 보장
            _close_and_maybe_unlink(fp, path, delete_after_stream)
            raise


def _build_ascii_fallback_filename(filename: str) -> str:
    """HTTP Content-Disposition `filename="..."`용 순수 ASCII 폴백 파일명을 생성합니다."""
    base, ext = os.path.splitext(filename)
    ascii_base = re.sub(r"[^A-Za-z0-9._() -]+", "_", base).strip(" ._")
    ascii_ext = re.sub(r"[^A-Za-z0-9.]+", "", ext)
    if not ascii_base:
        ascii_base = "download"
    candidate = f"{ascii_base}{ascii_ext}"
    if len(candidate) > 200:
        candidate = ascii_base[: max(1, 200 - len(ascii_ext))] + ascii_ext
    return candidate


def open_download_stream(
    file_path: str,
    original_filename: str | None = None,
    base_upload_dir: str | Path | None = None,
    *,
    delete_after_download: bool = False,
) -> StreamingResponse:
    """
    경로 검증 후 64KB 청크 스트리밍과 다운로드 보안 헤더(`Content-Disposition: attachment`,
    `X-Content-Type-Options: nosniff`)를 적용한 StreamingResponse를 반환합니다.
    `delete_after_download=True` 지정 시 스트리밍 종료 즉시 임시/내보내기 파일을 삭제합니다.
    """
    resolved = validate_file_path_under_root(file_path, base_upload_dir=base_upload_dir)
    if resolved.is_symlink() or not resolved.is_file():
        raise AppException(ErrorCode.NOT_FOUND, "요청한 파일을 찾을 수 없습니다.")

    safe_name = sanitize_filename(original_filename or resolved.name)
    ascii_fallback = _build_ascii_fallback_filename(safe_name)
    encoded_name = quote(safe_name, safe="")
    headers = {
        "Content-Disposition": f"attachment; filename=\"{ascii_fallback}\"; filename*=UTF-8''{encoded_name}",
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
        "Content-Length": str(resolved.stat().st_size),
    }
    return StreamingResponse(
        _iter_file_chunks(resolved, delete_after_stream=delete_after_download),
        media_type="application/octet-stream",
        headers=headers,
    )


def _scan_and_clean_disk_orphans(
    upload_root: Path,
    active_rel_paths: set[str],
    max_age_seconds: int = 3600,
    dry_run: bool = True,
) -> dict[str, Any]:
    now_ts = datetime.now().timestamp()
    scanned_count = 0
    orphan_count = 0
    cleaned_count = 0
    freed_bytes = 0
    cleaned_files: list[str] = []

    category_dirs = [
        upload_root / cat
        for cat in sorted(GC_SCANNABLE_CATEGORIES)
        if (upload_root / cat).exists()
        and not (upload_root / cat).is_symlink()
        and (upload_root / cat).is_dir()
    ]

    for cat_dir in category_dirs:
        for root_dir, _, files in os.walk(cat_dir, followlinks=False):
            root_path = Path(root_dir)
            for fname in files:
                file_path = root_path / fname
                if file_path.is_symlink():
                    continue
                scanned_count += 1
                try:
                    stat = file_path.stat()
                except OSError:
                    continue

                if now_ts - stat.st_mtime < max_age_seconds:
                    continue

                try:
                    rel_norm = file_path.resolve().relative_to(upload_root).as_posix()
                except ValueError:
                    continue

                if rel_norm not in active_rel_paths:
                    orphan_count += 1
                    if dry_run:
                        freed_bytes += stat.st_size
                        cleaned_files.append(f"/uploads/{rel_norm}")
                    else:
                        try:
                            file_path.unlink()
                        except OSError:
                            continue
                        cleaned_count += 1
                        freed_bytes += stat.st_size
                        cleaned_files.append(f"/uploads/{rel_norm}")

        if not dry_run:
            for root_dir, _, _ in os.walk(cat_dir, topdown=False, followlinks=False):
                cur = Path(root_dir)
                if cur != cat_dir and cur != upload_root and not cur.is_symlink():
                    try:
                        if not any(cur.iterdir()):
                            cur.rmdir()
                    except OSError:
                        pass

    return {
        "scanned": scanned_count,
        "orphans_found": orphan_count,
        "orphans_cleaned": 0 if dry_run else cleaned_count,
        "bytes_freed": freed_bytes,
        "cleaned_files": cleaned_files,
        "dry_run": dry_run,
    }


async def find_and_clean_orphan_files(
    conn: Any,
    base_upload_dir: str | Path | None = None,
    max_age_seconds: int = 3600,
    dry_run: bool = True,
) -> dict[str, Any]:
    """
    `submissions`, `volunteer_plans`, `volunteer_records` 3개 테이블의 전체 참조 경로
    (소프트 삭제 2년 보관분 포함)를 조회한 뒤, 1시간(max_age_seconds) 이상 경과한
    DB 참조 카테고리의 미참조 고아 파일만 탐지/정리합니다.
    """
    upload_root = get_upload_root(base_upload_dir)
    if not upload_root.exists():
        return {
            "scanned": 0,
            "orphans_found": 0,
            "orphans_cleaned": 0,
            "bytes_freed": 0,
            "cleaned_files": [],
            "dry_run": dry_run,
        }

    queries = (
        "SELECT file_path FROM submissions WHERE file_path IS NOT NULL AND file_path != ''",
        "SELECT file_path FROM volunteer_plans WHERE file_path IS NOT NULL AND file_path != ''",
        "SELECT file_path FROM volunteer_records WHERE file_path IS NOT NULL AND file_path != ''",
    )

    active_rel_paths: set[str] = set()
    async with conn.cursor() as cur:
        for sql in queries:
            await cur.execute(sql)
            rows = await cur.fetchall() or []
            for row in rows:
                raw_path = row[0] if isinstance(row, (list, tuple)) else row.get("file_path")
                if not raw_path or not isinstance(raw_path, str):
                    continue
                try:
                    active_rel_paths.add(_normalize_relative_path(raw_path))
                except AppException:
                    continue

    return await asyncio.to_thread(
        _scan_and_clean_disk_orphans,
        upload_root=upload_root,
        active_rel_paths=active_rel_paths,
        max_age_seconds=max_age_seconds,
        dry_run=dry_run,
    )


def _unlink_paths_sync(file_paths: list[str], base_upload_dir: str | Path | None = None) -> int:
    deleted = 0
    for fp in file_paths:
        if not fp or not isinstance(fp, str):
            continue
        try:
            abs_path = validate_file_path_under_root(fp, base_upload_dir=base_upload_dir)
            if abs_path.is_file():
                abs_path.unlink()
                deleted += 1
        except OSError as exc:
            logger.warning("물리 증빙 파일 파기 실패 (path=%s, err=%s)", fp, type(exc).__name__)
            continue
        except AppException:
            continue
    return deleted


async def delete_upload_files_safely(
    file_paths: list[str],
    *,
    base_upload_dir: str | Path | None = None,
) -> int:
    """파기(purge) 완료 후 연관 물리 증빙 파일을 저장소 경계 검증 하에 안전하게 삭제합니다."""
    if not file_paths:
        return 0
    return await asyncio.to_thread(_unlink_paths_sync, list(file_paths), base_upload_dir)


def _scan_and_clean_exports_sync(
    upload_root: Path,
    max_age_seconds: int = 600,
    dry_run: bool = True,
) -> dict[str, Any]:
    exports_dir = upload_root / "exports"
    if not exports_dir.exists() or exports_dir.is_symlink() or not exports_dir.is_dir():
        return {
            "scanned": 0,
            "orphans_found": 0,
            "orphans_cleaned": 0,
            "bytes_freed": 0,
            "cleaned_files": [],
            "dry_run": dry_run,
        }

    now_ts = datetime.now().timestamp()
    scanned_count = 0
    expired_count = 0
    cleaned_count = 0
    freed_bytes = 0
    cleaned_files: list[str] = []

    for root_dir, _, files in os.walk(exports_dir, followlinks=False):
        root_path = Path(root_dir)
        for fname in files:
            file_path = root_path / fname
            if file_path.is_symlink():
                continue
            scanned_count += 1
            try:
                stat = file_path.stat()
            except OSError:
                continue
            if now_ts - stat.st_mtime < max_age_seconds:
                continue
            try:
                rel_norm = file_path.resolve().relative_to(upload_root).as_posix()
            except ValueError:
                continue

            expired_count += 1
            if dry_run:
                freed_bytes += stat.st_size
                cleaned_files.append(f"/uploads/{rel_norm}")
            else:
                try:
                    file_path.unlink()
                except OSError:
                    continue
                cleaned_count += 1
                freed_bytes += stat.st_size
                cleaned_files.append(f"/uploads/{rel_norm}")

    if not dry_run:
        for root_dir, _, _ in os.walk(exports_dir, topdown=False, followlinks=False):
            cur = Path(root_dir)
            if cur != exports_dir and cur != upload_root and not cur.is_symlink():
                try:
                    if not any(cur.iterdir()):
                        cur.rmdir()
                except OSError:
                    pass

    return {
        "scanned": scanned_count,
        "orphans_found": expired_count,
        "orphans_cleaned": 0 if dry_run else cleaned_count,
        "bytes_freed": freed_bytes,
        "cleaned_files": cleaned_files,
        "dry_run": dry_run,
    }


async def clean_expired_export_files(
    base_upload_dir: str | Path | None = None,
    max_age_seconds: int = 600,
    dry_run: bool = True,
) -> dict[str, Any]:
    """미다운로드 상태로 TTL(기본 10분)이 경과한 `exports/` 임시 PII 내보내기 파일을 정리합니다."""
    upload_root = get_upload_root(base_upload_dir)
    if not upload_root.exists():
        return {
            "scanned": 0,
            "orphans_found": 0,
            "orphans_cleaned": 0,
            "bytes_freed": 0,
            "cleaned_files": [],
            "dry_run": dry_run,
        }
    return await asyncio.to_thread(
        _scan_and_clean_exports_sync,
        upload_root=upload_root,
        max_age_seconds=max_age_seconds,
        dry_run=dry_run,
    )
