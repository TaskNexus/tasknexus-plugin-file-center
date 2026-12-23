from __future__ import annotations

import math
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO
from urllib.parse import quote

from .drivers import FileCenterError, build_driver_for_source
from .drivers.base import FileEntry, FileStreamResponse, normalize_relative_path
from .models import FileAuditLog, FileSource

DEFAULT_DL_GEM_SLUG = "dl-gem-io"
DEFAULT_ENTRIES_PAGE_SIZE = 50
MAX_ENTRIES_PAGE_SIZE = 200


def parse_positive_int(raw_value: Any, default: int, field_label: str) -> int:
    if raw_value is None or raw_value == "":
        return default
    if isinstance(raw_value, bool):
        raise FileCenterError(f"{field_label}必须为正整数。", 400)
    try:
        parsed = int(raw_value)
    except (TypeError, ValueError) as error:
        raise FileCenterError(f"{field_label}必须为正整数。", 400) from error
    if parsed < 1:
        raise FileCenterError(f"{field_label}必须为正整数。", 400)
    return parsed


def paginate_entries(
    entries: list[FileEntry],
    page: int,
    page_size: int,
) -> tuple[list[FileEntry], dict[str, Any]]:
    clamped_size = min(page_size, MAX_ENTRIES_PAGE_SIZE)
    total = len(entries)
    total_pages = max(1, math.ceil(total / clamped_size))
    current_page = min(page, total_pages)
    start = (current_page - 1) * clamped_size
    end = start + clamped_size
    return entries[start:end], {
        "page": current_page,
        "page_size": clamped_size,
        "total": total,
        "total_pages": total_pages,
        "has_next": current_page < total_pages,
        "has_previous": current_page > 1,
    }


def serialize_file_entry(entry: FileEntry) -> dict[str, Any]:
    return {
        "name": entry.name,
        "path": entry.path,
        "is_dir": entry.is_dir,
        "size": entry.size,
        "mtime_ms": entry.mtime_ms,
        "content_type": entry.content_type,
        "public_url": entry.public_url,
    }


def record_audit_log(
    *,
    source: FileSource | None,
    operator,
    action: str,
    path: str,
    target_path: str = "",
    size_bytes: int = 0,
    succeeded: bool = True,
    error_message: str = "",
) -> FileAuditLog:
    return FileAuditLog.objects.create(
        source=source,
        source_slug=source.slug if source is not None else "",
        operator=operator if getattr(operator, "is_authenticated", False) else None,
        action=action,
        path=path[:1024],
        target_path=target_path[:1024],
        size_bytes=max(0, int(size_bytes or 0)),
        succeeded=succeeded,
        error_message=error_message[:2000],
    )


def seed_default_dl_gem_source() -> tuple[FileSource, bool]:
    existing = FileSource.objects.filter(slug=DEFAULT_DL_GEM_SLUG).first()
    if existing is not None:
        return existing, False
    has_default = FileSource.objects.filter(is_default=True).exists()
    source = FileSource.objects.create(
        name="内网文件服务 (dl.gem.io)",
        slug=DEFAULT_DL_GEM_SLUG,
        driver=FileSource.Drivers.DUFS,
        base_url="http://dl.gem.io/",
        root_path="/",
        public_url_prefix="http://dl.gem.io",
        allow_write=True,
        allow_delete=True,
        is_default=not has_default,
        enabled=True,
        description="局域网 dufs 文件服务器（http://dl.gem.io/），支持浏览、上传、修改、删除与自动化测试产物直传。",
    )
    return source, True


def resolve_enabled_source(source_slug: str = "") -> FileSource:
    cleaned = str(source_slug or "").strip()
    if cleaned:
        source = FileSource.objects.filter(slug=cleaned, enabled=True).first()
        if source is None:
            raise FileCenterError(f"文件源不存在或未启用：{cleaned}", 404)
        return source
    source = (
        FileSource.objects.filter(enabled=True, is_default=True).first()
        or FileSource.objects.filter(enabled=True).order_by("id").first()
    )
    if source is None:
        raise FileCenterError("尚未配置可用的文件中心文件源，请先在文件中心添加或初始化文件源。", 404)
    return source


def build_browser_link(source_slug: str, relative_path: str) -> dict[str, str]:
    clean_rel = normalize_relative_path(relative_path, allow_root=True)
    parent_dir = str(PurePosixPath(clean_rel).parent) if clean_rel else ""
    if parent_dir == ".":
        parent_dir = ""
    query_parts = [f"source={quote(source_slug, safe='')}"]
    if parent_dir:
        query_parts.append(f"path={quote(parent_dir, safe='/')}")
    return {
        "source": source_slug,
        "dir_path": parent_dir,
        "file_path": clean_rel,
        "url": f"/file-center?{'&'.join(query_parts)}",
    }


class FileCenterStorageService:
    def list_sources(self) -> list[dict[str, Any]]:
        sources = FileSource.objects.filter(enabled=True).order_by("-is_default", "name", "id")
        return [
            {
                "id": item.id,
                "name": item.name,
                "slug": item.slug,
                "driver": item.driver,
                "base_url": item.base_url,
                "public_url_prefix": item.public_url_prefix,
                "allow_write": item.allow_write,
                "allow_delete": item.allow_delete,
                "is_default": item.is_default,
            }
            for item in sources
        ]

    def resolve_source_slug(self, source_slug: str = "") -> str:
        return resolve_enabled_source(source_slug).slug

    def get_direct_upload_target(self, source_slug: str, relative_path: str) -> dict[str, Any] | None:
        source = resolve_enabled_source(source_slug)
        if not source.allow_write:
            raise FileCenterError(f"文件源「{source.name}」未开放写入权限。", 403)
        clean_path = normalize_relative_path(relative_path, allow_root=False)
        driver = build_driver_for_source(source)
        target = driver.get_direct_upload_target(clean_path)
        if target is None:
            return None
        return {
            **target,
            "source_slug": source.slug,
            "relative_path": clean_path,
        }

    def save_bytes(
        self,
        source_slug: str,
        relative_path: str,
        payload: bytes,
        content_type: str = "application/octet-stream",
    ) -> dict[str, Any]:
        source = resolve_enabled_source(source_slug)
        if not source.allow_write:
            raise FileCenterError(f"文件源「{source.name}」未开放写入权限。", 403)
        clean_path = normalize_relative_path(relative_path, allow_root=False)
        driver = build_driver_for_source(source)
        written = driver.upload_bytes(clean_path, payload, content_type=content_type)
        return {
            "source_slug": source.slug,
            "relative_path": clean_path,
            "size_bytes": written,
            "public_url": driver.public_url_for(clean_path, is_dir=False),
        }

    def save_file_path(
        self,
        source_slug: str,
        relative_path: str,
        local_file_path: str | Path,
        content_type: str = "application/octet-stream",
    ) -> dict[str, Any]:
        source = resolve_enabled_source(source_slug)
        if not source.allow_write:
            raise FileCenterError(f"文件源「{source.name}」未开放写入权限。", 403)
        clean_path = normalize_relative_path(relative_path, allow_root=False)
        driver = build_driver_for_source(source)
        written = driver.upload_file_path(clean_path, Path(local_file_path), content_type=content_type)
        return {
            "source_slug": source.slug,
            "relative_path": clean_path,
            "size_bytes": written,
            "public_url": driver.public_url_for(clean_path, is_dir=False),
        }

    def save_stream(
        self,
        source_slug: str,
        relative_path: str,
        stream: BinaryIO,
        *,
        size_bytes: int | None = None,
        content_type: str = "application/octet-stream",
    ) -> dict[str, Any]:
        source = resolve_enabled_source(source_slug)
        if not source.allow_write:
            raise FileCenterError(f"文件源「{source.name}」未开放写入权限。", 403)
        clean_path = normalize_relative_path(relative_path, allow_root=False)
        driver = build_driver_for_source(source)
        written = driver.upload_stream(clean_path, stream, size_bytes=size_bytes, content_type=content_type)
        return {
            "source_slug": source.slug,
            "relative_path": clean_path,
            "size_bytes": written,
            "public_url": driver.public_url_for(clean_path, is_dir=False),
        }

    def read_bytes(self, source_slug: str, relative_path: str) -> bytes:
        source = resolve_enabled_source(source_slug)
        driver = build_driver_for_source(source)
        return driver.read_bytes(relative_path)

    def open_stream(self, source_slug: str, relative_path: str) -> FileStreamResponse:
        source = resolve_enabled_source(source_slug)
        driver = build_driver_for_source(source)
        return driver.download_stream(relative_path, archive=False)

    def delete(self, source_slug: str, relative_path: str) -> None:
        source = FileSource.objects.filter(slug=source_slug, enabled=True).first()
        if source is None or not source.allow_delete:
            return
        driver = build_driver_for_source(source)
        driver.delete(relative_path)

    def get_public_url(self, source_slug: str, relative_path: str, *, is_dir: bool = False) -> str:
        source = FileSource.objects.filter(slug=source_slug, enabled=True).first()
        if source is None:
            return ""
        driver = build_driver_for_source(source)
        return driver.public_url_for(relative_path, is_dir=is_dir)

    def get_browser_link(self, source_slug: str, relative_path: str) -> dict[str, str]:
        return build_browser_link(source_slug, relative_path)


file_center_storage_service = FileCenterStorageService()
