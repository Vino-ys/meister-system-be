"""XLSX 검증은 경로 재열기 대신 작성한 동일 파일 핸들을 사용해야 합니다."""

import asyncio
import hashlib
import io
from pathlib import Path

import openpyxl
import pytest
from fastapi import UploadFile

from core import storage
from core.exceptions import AppException

pytestmark = pytest.mark.security


def book(label):
    output = io.BytesIO()
    wb = openpyxl.Workbook()
    wb.active.append([label])
    wb.save(output)
    wb.close()
    return output.getvalue()


async def test_no_foreign_workbook_read_when_temp_is_replaced_after_close(tmp_path, monkeypatch):
    original, foreign = book("original"), book("foreign-controlled-fixture")
    outside = tmp_path / "outside.xlsx"
    outside.write_bytes(foreign)
    target = tmp_path / "uploads"
    seen = []
    swapped = []
    real_thread = asyncio.to_thread
    real_validate = storage.validate_xlsx_workbook_limits

    def observe(source):
        source.seek(0)
        seen.append(hashlib.sha256(source.read()).digest())
        source.seek(0)
        return real_validate(source)

    async def thread(function, *args, **kwargs):
        result = await real_thread(function, *args, **kwargs)
        owner = getattr(function, "__self__", None)
        if getattr(function, "__name__", "") == "close" and hasattr(owner, "name"):
            p = Path(owner.name)
            if p.suffix == ".tmp" and p.exists():
                p.unlink()
                p.symlink_to(outside)
                swapped.append(True)
        return result

    monkeypatch.setattr(storage, "validate_xlsx_workbook_limits", observe)
    monkeypatch.setattr(asyncio, "to_thread", thread)
    upload = UploadFile(io.BytesIO(original), filename="safe.xlsx")
    try:
        try:
            result = await storage.save_upload_file(upload, base_upload_dir=target)
        except AppException:
            result = None
        assert seen == [hashlib.sha256(original).digest()]
        assert not swapped and result is not None
        assert Path(result["disk_path"]).read_bytes() == original
        assert outside.read_bytes() == foreign
    finally:
        await upload.close()


@pytest.mark.parametrize("replacement", ["symlink", "regular", "dangling"])
async def test_replaced_temp_is_not_validated_or_published(tmp_path, monkeypatch, replacement):
    original, foreign = book("original"), book("foreign")
    outside = tmp_path / "outside.xlsx"
    outside.write_bytes(foreign)
    target = tmp_path / "uploads"
    seen = []
    swapped = []
    real_thread = asyncio.to_thread
    real_validate = storage.validate_xlsx_workbook_limits

    def observe(source):
        source.seek(0)
        seen.append(hashlib.sha256(source.read()).digest())
        source.seek(0)
        return real_validate(source)

    async def thread(function, *args, **kwargs):
        result = await real_thread(function, *args, **kwargs)
        owner = getattr(function, "__self__", None)
        if not swapped and getattr(function, "__name__", "") == "flush" and hasattr(owner, "name"):
            p = Path(owner.name)
            if p.suffix == ".tmp":
                p.unlink()
                if replacement in {"symlink", "dangling"}:
                    p.symlink_to(outside if replacement == "symlink" else tmp_path / "missing.xlsx")
                else:
                    p.write_bytes(foreign)
                swapped.append(True)
        return result

    monkeypatch.setattr(storage, "validate_xlsx_workbook_limits", observe)
    monkeypatch.setattr(asyncio, "to_thread", thread)
    upload = UploadFile(io.BytesIO(original), filename="safe.xlsx")
    try:
        with pytest.raises(AppException):
            await storage.save_upload_file(upload, base_upload_dir=target)
        assert swapped and seen == [hashlib.sha256(original).digest()]
        assert outside.read_bytes() == foreign
        assert not list(target.rglob("*.xlsx")) and not list(target.rglob("*.tmp"))
    finally:
        await upload.close()


async def test_exclusive_temp_creation_preserves_existing_file(tmp_path, monkeypatch):
    from datetime import datetime
    from types import SimpleNamespace

    now = datetime(2026, 12, 17)
    monkeypatch.setattr(storage, "datetime", SimpleNamespace(now=lambda: now))
    monkeypatch.setattr(storage.uuid, "uuid4", lambda: SimpleNamespace(hex="fixed-test-id"))
    folder = tmp_path / "uploads" / "volunteer_records" / "2026" / "12"
    folder.mkdir(parents=True)
    existing = folder / "fixed-test-id.tmp"
    existing.write_bytes(b"preexisting harmless fixture")
    upload = UploadFile(io.BytesIO(book("normal")), filename="safe.xlsx")
    try:
        with pytest.raises(FileExistsError):
            await storage.save_upload_file(upload, category="volunteer_records", base_upload_dir=tmp_path / "uploads")
        assert existing.read_bytes() == b"preexisting harmless fixture"
        assert not list(folder.glob("*.xlsx"))
    finally:
        await upload.close()


async def test_validation_failure_closes_handle_and_removes_owned_temp(tmp_path, monkeypatch):
    handles = []

    def fail(source):
        handles.append(source)
        raise AppException(storage.ErrorCode.INVALID_FILE_TYPE)

    monkeypatch.setattr(storage, "validate_xlsx_workbook_limits", fail)
    upload = UploadFile(io.BytesIO(book("normal")), filename="safe.xlsx")
    try:
        with pytest.raises(AppException):
            await storage.save_upload_file(upload, base_upload_dir=tmp_path / "uploads")
        assert handles and all(h.closed for h in handles)
        assert not list((tmp_path / "uploads").rglob("*.tmp"))
        assert not list((tmp_path / "uploads").rglob("*.xlsx"))
    finally:
        await upload.close()
