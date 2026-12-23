from __future__ import annotations

from urllib.parse import quote

from django.http import StreamingHttpResponse
from rest_framework import status
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from config.permissions import check_platform_permission

from .drivers import FileCenterError, build_driver_for_source
from .drivers.base import join_relative_path, normalize_relative_path
from .models import FileAuditLog, FileSource
from .serializers import FileAuditLogSerializer, FileSourceSerializer
from .services import (
    DEFAULT_ENTRIES_PAGE_SIZE,
    paginate_entries,
    parse_positive_int,
    record_audit_log,
    seed_default_dl_gem_source,
    serialize_file_entry,
)


def _get_source(source_id: int) -> FileSource:
    source = FileSource.objects.filter(id=source_id).first()
    if source is None:
        raise FileCenterError("文件源不存在。", 404)
    return source


def _error_response(error: FileCenterError) -> Response:
    return Response({"detail": error.message}, status=error.status_code)


class FileSourceListCreateView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        check_platform_permission(request.user, "file_center.view")
        sources = FileSource.objects.all()
        return Response(FileSourceSerializer(sources, many=True).data)

    def post(self, request):
        check_platform_permission(request.user, "file_center.manage")
        serializer = FileSourceSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        source = serializer.save()
        return Response(FileSourceSerializer(source).data, status=status.HTTP_201_CREATED)


class FileSourceSeedDefaultView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        check_platform_permission(request.user, "file_center.manage")
        source, created = seed_default_dl_gem_source()
        return Response(
            {"created": created, "source": FileSourceSerializer(source).data},
            status=status.HTTP_201_CREATED if created else status.HTTP_200_OK,
        )


class FileSourceDetailView(APIView):
    permission_classes = [IsAuthenticated]

    def patch(self, request, source_id: int):
        check_platform_permission(request.user, "file_center.manage")
        try:
            source = _get_source(source_id)
        except FileCenterError as error:
            return _error_response(error)
        serializer = FileSourceSerializer(source, data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response(serializer.data)

    def delete(self, request, source_id: int):
        check_platform_permission(request.user, "file_center.manage")
        FileSource.objects.filter(id=source_id).delete()
        return Response(status=status.HTTP_204_NO_CONTENT)


class FileSourceTestView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request, source_id: int):
        check_platform_permission(request.user, "file_center.view")
        try:
            source = _get_source(source_id)
            driver = build_driver_for_source(source)
            result = driver.test_connection()
        except FileCenterError as error:
            return _error_response(error)
        return Response(result)


class FileEntriesView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request, source_id: int):
        check_platform_permission(request.user, "file_center.view")
        raw_path = request.query_params.get("path", "")
        search = request.query_params.get("search", "")
        try:
            page = parse_positive_int(request.query_params.get("page"), 1, "页码")
            page_size = parse_positive_int(
                request.query_params.get("page_size"),
                DEFAULT_ENTRIES_PAGE_SIZE,
                "每页条数",
            )
            source = _get_source(source_id)
            if not source.enabled:
                raise FileCenterError("该文件源已停用。", 403)
            driver = build_driver_for_source(source)
            listing = driver.list_dir(raw_path, search=search)
        except FileCenterError as error:
            return _error_response(error)
        page_entries, pagination = paginate_entries(listing["entries"], page, page_size)
        return Response(
            {
                "source": FileSourceSerializer(source).data,
                "path": listing["path"],
                "capabilities": listing["capabilities"],
                "entries": [serialize_file_entry(item) for item in page_entries],
                "pagination": pagination,
            }
        )

    def delete(self, request, source_id: int):
        check_platform_permission(request.user, "file_center.delete")
        raw_path = request.query_params.get("path") or request.data.get("path") or ""
        source: FileSource | None = None
        clean_path = str(raw_path)
        try:
            source = _get_source(source_id)
            if not source.enabled or not source.allow_delete:
                raise FileCenterError("当前文件源未开启删除权限。", 403)
            clean_path = normalize_relative_path(str(raw_path), allow_root=False)
            driver = build_driver_for_source(source)
            driver.delete(clean_path)
            record_audit_log(
                source=source,
                operator=request.user,
                action=FileAuditLog.Actions.DELETE,
                path=clean_path,
                succeeded=True,
            )
        except FileCenterError as error:
            record_audit_log(
                source=source,
                operator=request.user,
                action=FileAuditLog.Actions.DELETE,
                path=clean_path,
                succeeded=False,
                error_message=error.message,
            )
            return _error_response(error)
        return Response({"ok": True, "path": clean_path})


class FileMkdirView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request, source_id: int):
        check_platform_permission(request.user, "file_center.write")
        raw_path = str(request.data.get("path") or "")
        source: FileSource | None = None
        clean_path = raw_path
        try:
            source = _get_source(source_id)
            if not source.enabled or not source.allow_write:
                raise FileCenterError("当前文件源未开启写入权限。", 403)
            clean_path = normalize_relative_path(raw_path, allow_root=False)
            driver = build_driver_for_source(source)
            driver.mkdir(clean_path)
            record_audit_log(
                source=source,
                operator=request.user,
                action=FileAuditLog.Actions.MKDIR,
                path=clean_path,
                succeeded=True,
            )
        except FileCenterError as error:
            record_audit_log(
                source=source,
                operator=request.user,
                action=FileAuditLog.Actions.MKDIR,
                path=clean_path,
                succeeded=False,
                error_message=error.message,
            )
            return _error_response(error)
        return Response({"ok": True, "path": clean_path}, status=status.HTTP_201_CREATED)


class FileUploadView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request, source_id: int):
        check_platform_permission(request.user, "file_center.write")
        target_dir = str(request.data.get("path") or "")
        files = request.FILES.getlist("files") or request.FILES.getlist("file")
        if not files:
            return Response({"detail": "请选择至少一个待上传文件。"}, status=status.HTTP_400_BAD_REQUEST)
        try:
            source = _get_source(source_id)
            if not source.enabled or not source.allow_write:
                raise FileCenterError("当前文件源未开启写入权限。", 403)
            clean_dir = normalize_relative_path(target_dir, allow_root=True)
            driver = build_driver_for_source(source)
        except FileCenterError as error:
            return _error_response(error)

        uploaded: list[dict] = []
        for uploaded_file in files:
            file_name = str(uploaded_file.name or "file.bin").replace("\\", "/").split("/")[-1].strip()
            target_path = join_relative_path(clean_dir, file_name)
            try:
                written = driver.upload_stream(
                    target_path,
                    uploaded_file.file,
                    size_bytes=uploaded_file.size,
                    content_type=uploaded_file.content_type or "",
                )
                record_audit_log(
                    source=source,
                    operator=request.user,
                    action=FileAuditLog.Actions.UPLOAD,
                    path=target_path,
                    size_bytes=written,
                    succeeded=True,
                )
                uploaded.append(
                    {
                        "name": file_name,
                        "path": target_path,
                        "size_bytes": written,
                        "public_url": driver.public_url_for(target_path, is_dir=False),
                    }
                )
            except FileCenterError as error:
                record_audit_log(
                    source=source,
                    operator=request.user,
                    action=FileAuditLog.Actions.UPLOAD,
                    path=target_path,
                    succeeded=False,
                    error_message=error.message,
                )
                return _error_response(error)
        return Response({"items": uploaded}, status=status.HTTP_201_CREATED)


class FileDownloadView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request, source_id: int):
        check_platform_permission(request.user, "file_center.view")
        raw_path = request.query_params.get("path", "")
        archive = request.query_params.get("archive", "").lower() in {"1", "true", "yes"}
        inline = request.query_params.get("inline", "").lower() in {"1", "true", "yes"}
        try:
            source = _get_source(source_id)
            if not source.enabled:
                raise FileCenterError("该文件源已停用。", 403)
            driver = build_driver_for_source(source)
            stream_resp = driver.download_stream(raw_path, archive=archive)
        except FileCenterError as error:
            return _error_response(error)

        response = StreamingHttpResponse(
            stream_resp.chunks,
            content_type=stream_resp.content_type or "application/octet-stream",
        )
        disposition = "inline" if inline and not archive else "attachment"
        encoded_name = quote(stream_resp.file_name)
        response["Content-Disposition"] = (
            f"{disposition}; filename=\"{encoded_name}\"; filename*=UTF-8''{encoded_name}"
        )
        if stream_resp.content_length is not None:
            response["Content-Length"] = str(stream_resp.content_length)
        if stream_resp.file_name.lower().endswith((".html", ".htm")):
            response["Content-Security-Policy"] = "sandbox allow-scripts"
        return response


class FileContentView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request, source_id: int):
        check_platform_permission(request.user, "file_center.view")
        raw_path = request.query_params.get("path", "")
        try:
            source = _get_source(source_id)
            if not source.enabled:
                raise FileCenterError("该文件源已停用。", 403)
            clean_path = normalize_relative_path(raw_path, allow_root=False)
            driver = build_driver_for_source(source)
            content = driver.read_text(clean_path)
        except FileCenterError as error:
            return _error_response(error)
        return Response(
            {
                "path": clean_path,
                "content": content,
                "public_url": driver.public_url_for(clean_path, is_dir=False),
            }
        )

    def put(self, request, source_id: int):
        check_platform_permission(request.user, "file_center.write")
        raw_path = str(request.data.get("path") or request.query_params.get("path") or "")
        content = request.data.get("content")
        if not isinstance(content, str):
            return Response({"detail": "文件内容必须是字符串。"}, status=status.HTTP_400_BAD_REQUEST)
        source: FileSource | None = None
        clean_path = raw_path
        try:
            source = _get_source(source_id)
            if not source.enabled or not source.allow_write:
                raise FileCenterError("当前文件源未开启写入权限。", 403)
            clean_path = normalize_relative_path(raw_path, allow_root=False)
            driver = build_driver_for_source(source)
            written = driver.write_text(clean_path, content)
            record_audit_log(
                source=source,
                operator=request.user,
                action=FileAuditLog.Actions.EDIT,
                path=clean_path,
                size_bytes=written,
                succeeded=True,
            )
        except FileCenterError as error:
            record_audit_log(
                source=source,
                operator=request.user,
                action=FileAuditLog.Actions.EDIT,
                path=clean_path,
                succeeded=False,
                error_message=error.message,
            )
            return _error_response(error)
        return Response({"ok": True, "path": clean_path, "size_bytes": written})


class FileMoveView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request, source_id: int):
        check_platform_permission(request.user, "file_center.write")
        raw_src = str(request.data.get("source_path") or "")
        raw_dst = str(request.data.get("target_path") or "")
        source: FileSource | None = None
        clean_src = raw_src
        clean_dst = raw_dst
        try:
            source = _get_source(source_id)
            if not source.enabled or not source.allow_write:
                raise FileCenterError("当前文件源未开启写入权限。", 403)
            clean_src = normalize_relative_path(raw_src, allow_root=False)
            clean_dst = normalize_relative_path(raw_dst, allow_root=False)
            driver = build_driver_for_source(source)
            driver.move(clean_src, clean_dst)
            record_audit_log(
                source=source,
                operator=request.user,
                action=FileAuditLog.Actions.MOVE,
                path=clean_src,
                target_path=clean_dst,
                succeeded=True,
            )
        except FileCenterError as error:
            record_audit_log(
                source=source,
                operator=request.user,
                action=FileAuditLog.Actions.MOVE,
                path=clean_src,
                target_path=clean_dst,
                succeeded=False,
                error_message=error.message,
            )
            return _error_response(error)
        return Response({"ok": True, "source_path": clean_src, "target_path": clean_dst})


class FileAuditLogListView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        check_platform_permission(request.user, "file_center.view")
        queryset = FileAuditLog.objects.select_related("source", "operator").all()
        source_id = request.query_params.get("source_id", "").strip()
        if source_id.isdigit():
            queryset = queryset.filter(source_id=int(source_id))
        return Response(FileAuditLogSerializer(queryset[:100], many=True).data)
