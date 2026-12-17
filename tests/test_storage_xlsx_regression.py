"""정상 XLSX 임시 파일 검증의 전역 회귀."""

import io

import openpyxl
import pytest
from fastapi import UploadFile

from core.config import get_settings
from core.exceptions import AppException
from core.storage import save_upload_file

pytestmark = pytest.mark.security


async def test_core_xlsx_tmp_suffix_accepts_normal_and_rejects_malformed(tmp_path, monkeypatch):
    monkeypatch.setattr(get_settings(), "UPLOAD_ROOT", str(tmp_path / "uploads"))
    p = tmp_path / "book.xlsx"
    workbook = openpyxl.Workbook()
    workbook.active.append(["safe"])
    workbook.save(p)
    workbook.close()
    file = UploadFile(io.BytesIO(p.read_bytes()), filename="../../official.xlsx")
    try:
        saved = await save_upload_file(file, category="volunteer_records")
        assert saved["file_path"].endswith(".xlsx")
        assert ".." not in saved["relative_path"]
        assert not (tmp_path / "official.xlsx").exists()
    finally:
        await file.close()
    bad = UploadFile(io.BytesIO(b"PK\x03\x04" + b"x" * 100), filename="bad.xlsx")
    try:
        with pytest.raises(AppException):
            await save_upload_file(bad, category="volunteer_records")
    finally:
        await bad.close()
    assert not list((tmp_path / "uploads").rglob("*.tmp"))

    for category in ("../../outside", "/tmp", "volunteer_records/../../outside"):
        unsafe = UploadFile(io.BytesIO(p.read_bytes()), filename="official.xlsx")
        try:
            with pytest.raises(AppException):
                await save_upload_file(unsafe, category=category)
        finally:
            await unsafe.close()
