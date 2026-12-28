from __future__ import annotations

from datetime import timedelta

from django.db import transaction

from plugin_system.base import PluginCleanupProvider, PluginCleanupResult
from time_utils.utils import now

from .models import FileAuditLog


def _iter_chunks(items: list[int], chunk_size: int):
    step = max(1, chunk_size)
    for start in range(0, len(items), step):
        yield items[start : start + step]


def preview_audit_logs(
    retention_days: int,
    keep_min: int,
    max_items: int,
) -> PluginCleanupResult:
    cutoff = now() - timedelta(days=retention_days)
    candidate_ids = list(
        FileAuditLog.objects.filter(created_at__lt=cutoff)
        .order_by("created_at", "id")
        .values_list("id", flat=True)[:max_items]
    )
    return PluginCleanupResult(deleted_count=len(candidate_ids))


def execute_audit_logs(
    retention_days: int,
    keep_min: int,
    batch_size: int,
    max_items: int,
) -> PluginCleanupResult:
    cutoff = now() - timedelta(days=retention_days)
    candidate_ids = list(
        FileAuditLog.objects.filter(created_at__lt=cutoff)
        .order_by("created_at", "id")
        .values_list("id", flat=True)[:max_items]
    )
    deleted_count = 0
    for chunk in _iter_chunks(candidate_ids, batch_size):
        with transaction.atomic():
            FileAuditLog.objects.filter(id__in=chunk).delete()
        deleted_count += len(chunk)
    return PluginCleanupResult(deleted_count=deleted_count)


def build_file_center_cleanup_providers() -> list[PluginCleanupProvider]:
    return [
        PluginCleanupProvider(
            key="audit_logs",
            name_zh="文件中心操作审计日志",
            name_en="File Center Audit Logs",
            description_zh="清理超过保留天数的文件上传、编辑、移动与删除审计记录。",
            description_en="Delete file center operation audit logs past retention.",
            preview=preview_audit_logs,
            execute=execute_audit_logs,
            default_enabled=True,
            default_retention_days=90,
            min_retention_days=7,
            max_retention_days=3650,
            guard_note_zh="仅清理历史操作审计日志，不会删除文件服务器中的实际文件。",
            guard_note_en="Only deletes historical audit records; remote files remain untouched.",
        ),
    ]
