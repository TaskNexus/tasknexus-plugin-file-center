from __future__ import annotations

import io
from pathlib import Path
import socket
import tempfile
import threading
from unittest.mock import MagicMock, patch
import zipfile

from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from rest_framework.test import APIClient

from .drivers.base import FileCenterError, normalize_relative_path
from .drivers.dufs import DufsDriver
from .drivers.local import LocalDriver
from .mcp_tools import build_file_center_mcp_tools
from .models import FileAuditLog, FileSource
from .services import file_center_storage_service, seed_default_dl_gem_source

User = get_user_model()


class FileCenterDriverTests(TestCase):
    def test_normalize_relative_path_rejects_traversal(self) -> None:
        self.assertEqual(normalize_relative_path("/a/b/c.txt"), "a/b/c.txt")
        self.assertEqual(normalize_relative_path(""), "")
        with self.assertRaises(FileCenterError):
            normalize_relative_path("../etc/passwd")
        with self.assertRaises(FileCenterError):
            normalize_relative_path("foo/../../bar")
        with self.assertRaises(FileCenterError):
            normalize_relative_path("", allow_root=False)

    def test_local_driver_full_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as root_dir:
            driver = LocalDriver(root_dir, public_url_prefix="http://dl.gem.io")
            connection = driver.test_connection()
            self.assertTrue(connection["ok"])

            driver.mkdir("autotest/runs/1")
            written = driver.upload_bytes("autotest/runs/1/hello.txt", b"hello world")
            self.assertEqual(written, 11)

            listing = driver.list_dir("autotest/runs/1")
            self.assertEqual(len(listing["entries"]), 1)
            self.assertEqual(listing["entries"][0].name, "hello.txt")
            self.assertEqual(listing["entries"][0].public_url, "http://dl.gem.io/autotest/runs/1/hello.txt")

            self.assertEqual(driver.read_text("autotest/runs/1/hello.txt"), "hello world")
            driver.write_text("autotest/runs/1/hello.txt", "updated text")
            self.assertEqual(driver.read_text("autotest/runs/1/hello.txt"), "updated text")

            driver.move("autotest/runs/1/hello.txt", "autotest/runs/1/renamed.txt")
            search_listing = driver.list_dir("", search="renamed")
            self.assertEqual(len(search_listing["entries"]), 1)

            archive_stream = driver.download_stream("autotest/runs/1", archive=True)
            archive_bytes = b"".join(archive_stream.chunks)
            with zipfile.ZipFile(io.BytesIO(archive_bytes), "r") as zf:
                self.assertIn("renamed.txt", zf.namelist())

            driver.delete("autotest/runs/1/renamed.txt")
            self.assertEqual(len(driver.list_dir("autotest/runs/1")["entries"]), 0)

    def test_dufs_driver_operations_and_direct_upload_target(self) -> None:
        driver = DufsDriver("http://dl.gem.io/", public_url_prefix="http://dl.gem.io")
        target = driver.get_direct_upload_target("autotest/runs/42/trace.perfetto-trace")
        self.assertIsNotNone(target)
        self.assertEqual(target["method"], "PUT")
        self.assertEqual(target["upload_url"], "http://dl.gem.io/autotest/runs/42/trace.perfetto-trace")
        self.assertEqual(target["public_url"], "http://dl.gem.io/autotest/runs/42/trace.perfetto-trace")

        mock_list_resp = MagicMock(status_code=200, ok=True)
        mock_list_resp.json.return_value = {
            "allow_upload": True,
            "allow_delete": True,
            "allow_search": True,
            "allow_archive": True,
            "paths": [
                {"path_type": "Dir", "name": "android", "mtime": 1700000000000, "size": 0},
                {"path_type": "File", "name": "report.html", "mtime": 1700000001000, "size": 2048},
            ],
        }
        with patch("tasknexus_file_center.drivers.dufs.requests.get", return_value=mock_list_resp) as mock_get:
            listing = driver.list_dir("autotest")
            self.assertEqual(len(listing["entries"]), 2)
            self.assertTrue(listing["entries"][0].is_dir)
            self.assertEqual(listing["entries"][1].public_url, "http://dl.gem.io/autotest/report.html")
            mock_get.assert_called_once()

        mock_put_resp = MagicMock(status_code=201, ok=True)
        uploaded_chunks: list[bytes] = []

        def fake_put(url, data=None, **kwargs):
            if hasattr(data, "read"):
                while True:
                    chunk = data.read(1024)
                    if not chunk:
                        break
                    uploaded_chunks.append(chunk)
            elif isinstance(data, (bytes, bytearray)):
                uploaded_chunks.append(bytes(data))
            elif data is not None:
                uploaded_chunks.extend(list(data))
            return mock_put_resp

        with patch("tasknexus_file_center.drivers.dufs.requests.put", side_effect=fake_put) as mock_put:
            size = driver.upload_bytes("autotest/sample.txt", b"abc")
            self.assertEqual(size, 3)
            self.assertEqual(b"".join(uploaded_chunks), b"abc")
            mock_put.assert_called_once()

        mock_move_resp = MagicMock(status_code=204, ok=True)
        with patch("tasknexus_file_center.drivers.dufs.requests.request", return_value=mock_move_resp) as mock_req:
            driver.move("autotest/a.txt", "autotest/b.txt")
            args, kwargs = mock_req.call_args
            self.assertEqual(args[0], "MOVE")
            self.assertEqual(kwargs["headers"]["Destination"], "http://dl.gem.io/autotest/b.txt")

        mock_del_resp = MagicMock(status_code=204, ok=True)
        with patch("tasknexus_file_center.drivers.dufs.requests.delete", return_value=mock_del_resp) as mock_del:
            driver.delete("autotest/b.txt")
            mock_del.assert_called_once()

    def test_dufs_upload_wire_headers_avoid_conflicting_framing(self) -> None:
        def capture_put_request(invoke_upload) -> str:
            server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            server.bind(("127.0.0.1", 0))
            port = server.getsockname()[1]
            server.listen(1)
            captured: list[bytes] = []

            def accept_once() -> None:
                conn, _ = server.accept()
                conn.settimeout(2.0)
                buffer = bytearray()
                try:
                    while b"\r\n\r\n" not in buffer:
                        piece = conn.recv(4096)
                        if not piece:
                            break
                        buffer.extend(piece)
                    header_end = buffer.index(b"\r\n\r\n") + 4
                    headers_text = bytes(buffer[:header_end]).decode("latin1")
                    headers_lower = headers_text.lower()
                    if "transfer-encoding: chunked" in headers_lower:
                        while b"\r\n0\r\n\r\n" not in buffer[header_end:] and not bytes(buffer[header_end:]).startswith(b"0\r\n\r\n"):
                            piece = conn.recv(4096)
                            if not piece:
                                break
                            buffer.extend(piece)
                    else:
                        content_length = 0
                        for line in headers_text.split("\r\n"):
                            if line.lower().startswith("content-length:"):
                                content_length = int(line.split(":", 1)[1].strip())
                        while len(buffer) - header_end < content_length:
                            piece = conn.recv(4096)
                            if not piece:
                                break
                            buffer.extend(piece)
                    captured.append(bytes(buffer))
                    conn.sendall(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                finally:
                    conn.close()
                    server.close()

            worker = threading.Thread(target=accept_once, daemon=True)
            worker.start()
            driver = DufsDriver(f"http://127.0.0.1:{port}/")
            invoke_upload(driver)
            worker.join(timeout=5.0)
            return captured[0].decode("latin1")

        sized_raw = capture_put_request(
            lambda drv: self.assertEqual(
                drv.upload_bytes("autotest/runs/1/launch.png", b"pngdata", content_type="image/png"),
                7,
            )
        )
        sized_head, sized_body = sized_raw.split("\r\n\r\n", 1)
        self.assertIn("content-length: 7", sized_head.lower())
        self.assertNotIn("transfer-encoding:", sized_head.lower())
        self.assertEqual(sized_body, "pngdata")

        empty_raw = capture_put_request(
            lambda drv: self.assertEqual(
                drv.upload_bytes("autotest/runs/1/empty.bin", b"", content_type="application/octet-stream"),
                0,
            )
        )
        empty_head, empty_body = empty_raw.split("\r\n\r\n", 1)
        self.assertIn("content-length: 0", empty_head.lower())
        self.assertNotIn("transfer-encoding:", empty_head.lower())
        self.assertEqual(empty_body, "")

        chunked_raw = capture_put_request(
            lambda drv: self.assertEqual(
                drv.upload_stream("autotest/runs/1/stream.bin", io.BytesIO(b"hello"), size_bytes=None),
                5,
            )
        )
        chunked_head, chunked_body = chunked_raw.split("\r\n\r\n", 1)
        self.assertIn("transfer-encoding: chunked", chunked_head.lower())
        self.assertNotIn("content-length:", chunked_head.lower())
        self.assertEqual(chunked_body, "5\r\nhello\r\n0\r\n\r\n")


class FileCenterApiAndServiceTests(TestCase):
    def setUp(self) -> None:
        self.admin = User.objects.create_superuser(
            username="fc_admin",
            email="fc_admin@example.com",
            password="test-password-123",
        )
        self.client = APIClient()
        self.client.force_authenticate(user=self.admin)

    def test_seed_default_source_and_storage_service(self) -> None:
        response = self.client.post("/api/file-center/sources/seed-default/")
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.data["source"]["slug"], "dl-gem-io")
        self.assertEqual(response.data["source"]["base_url"], "http://dl.gem.io/")

        sources = file_center_storage_service.list_sources()
        self.assertEqual(len(sources), 1)
        direct = file_center_storage_service.get_direct_upload_target("dl-gem-io", "autotest/runs/7/a.html")
        self.assertEqual(direct["upload_url"], "http://dl.gem.io/autotest/runs/7/a.html")
        link = file_center_storage_service.get_browser_link("dl-gem-io", "autotest/runs/7/a.html")
        self.assertEqual(link["url"], "/file-center?source=dl-gem-io&path=autotest/runs/7")

    def test_local_source_api_crud_and_audit_logs(self) -> None:
        with tempfile.TemporaryDirectory() as root_dir:
            source = FileSource.objects.create(
                name="测试本地目录",
                slug="local-test",
                driver=FileSource.Drivers.LOCAL,
                root_path=root_dir,
                public_url_prefix="http://dl.gem.io",
                is_default=True,
                enabled=True,
            )
            test_resp = self.client.post(f"/api/file-center/sources/{source.id}/test/")
            self.assertEqual(test_resp.status_code, 200)
            self.assertTrue(test_resp.data["ok"])

            mkdir_resp = self.client.post(
                f"/api/file-center/sources/{source.id}/mkdir/",
                {"path": "perf/run1"},
                format="json",
            )
            self.assertEqual(mkdir_resp.status_code, 201)

            uploaded = SimpleUploadedFile("metrics.json", b'{"fps": 60}', content_type="application/json")
            upload_resp = self.client.post(
                f"/api/file-center/sources/{source.id}/upload/",
                {"path": "perf/run1", "files": uploaded},
            )
            self.assertEqual(upload_resp.status_code, 201)
            self.assertEqual(upload_resp.data["items"][0]["path"], "perf/run1/metrics.json")

            content_resp = self.client.get(
                f"/api/file-center/sources/{source.id}/content/",
                {"path": "perf/run1/metrics.json"},
            )
            self.assertEqual(content_resp.status_code, 200)
            self.assertEqual(content_resp.data["content"], '{"fps": 60}')

            edit_resp = self.client.put(
                f"/api/file-center/sources/{source.id}/content/",
                {"path": "perf/run1/metrics.json", "content": '{"fps": 120}'},
                format="json",
            )
            self.assertEqual(edit_resp.status_code, 200)
            self.assertEqual((Path(root_dir) / "perf/run1/metrics.json").read_text(encoding="utf-8"), '{"fps": 120}')

            move_resp = self.client.post(
                f"/api/file-center/sources/{source.id}/move/",
                {"source_path": "perf/run1/metrics.json", "target_path": "perf/run1/summary.json"},
                format="json",
            )
            self.assertEqual(move_resp.status_code, 200)

            download_resp = self.client.get(
                f"/api/file-center/sources/{source.id}/download/",
                {"path": "perf/run1/summary.json"},
            )
            self.assertEqual(download_resp.status_code, 200)
            self.assertEqual(b"".join(download_resp.streaming_content), b'{"fps": 120}')

            delete_resp = self.client.delete(
                f"/api/file-center/sources/{source.id}/entries/?path=perf/run1/summary.json"
            )
            self.assertEqual(delete_resp.status_code, 200)

            logs_resp = self.client.get("/api/file-center/audit-logs/")
            self.assertEqual(logs_resp.status_code, 200)
            self.assertEqual(FileAuditLog.objects.count(), 5)

            saved = file_center_storage_service.save_bytes("local-test", "autotest/runs/9/a.txt", b"ok")
            self.assertEqual(saved["size_bytes"], 2)
            self.assertEqual(file_center_storage_service.read_bytes("local-test", "autotest/runs/9/a.txt"), b"ok")
            file_center_storage_service.delete("local-test", "autotest/runs/9/a.txt")
            self.assertFalse((Path(root_dir) / "autotest/runs/9/a.txt").exists())

    def test_seed_default_idempotent(self) -> None:
        first, created_first = seed_default_dl_gem_source()
        second, created_second = seed_default_dl_gem_source()
        self.assertTrue(created_first)
        self.assertFalse(created_second)
        self.assertEqual(first.id, second.id)

    def test_entries_pagination_and_mcp_list_pagination(self) -> None:
        with tempfile.TemporaryDirectory() as root_dir:
            root_path = Path(root_dir)
            (root_path / "dir_a").mkdir()
            (root_path / "dir_b").mkdir()
            for index in range(1, 56):
                (root_path / f"file_{index:03d}.txt").write_text(f"payload-{index}", encoding="utf-8")

            source = FileSource.objects.create(
                name="分页本地测试源",
                slug="local-pagination-test",
                driver=FileSource.Drivers.LOCAL,
                root_path=root_dir,
                is_default=True,
                enabled=True,
            )

            default_resp = self.client.get(f"/api/file-center/sources/{source.id}/entries/")
            self.assertEqual(default_resp.status_code, 200)
            self.assertEqual(len(default_resp.data["entries"]), 50)
            self.assertEqual(
                default_resp.data["pagination"],
                {
                    "page": 1,
                    "page_size": 50,
                    "total": 57,
                    "total_pages": 2,
                    "has_next": True,
                    "has_previous": False,
                },
            )
            self.assertTrue(default_resp.data["entries"][0]["is_dir"])
            self.assertEqual(default_resp.data["entries"][0]["name"], "dir_a")

            page_two_resp = self.client.get(
                f"/api/file-center/sources/{source.id}/entries/",
                {"page": 2, "page_size": 20},
            )
            self.assertEqual(page_two_resp.status_code, 200)
            self.assertEqual(len(page_two_resp.data["entries"]), 20)
            self.assertEqual(page_two_resp.data["entries"][0]["name"], "file_019.txt")
            self.assertEqual(page_two_resp.data["pagination"]["page"], 2)
            self.assertEqual(page_two_resp.data["pagination"]["total_pages"], 3)
            self.assertTrue(page_two_resp.data["pagination"]["has_next"])
            self.assertTrue(page_two_resp.data["pagination"]["has_previous"])

            clamped_resp = self.client.get(
                f"/api/file-center/sources/{source.id}/entries/",
                {"page": 99, "page_size": 20},
            )
            self.assertEqual(clamped_resp.status_code, 200)
            self.assertEqual(clamped_resp.data["pagination"]["page"], 3)
            self.assertEqual(len(clamped_resp.data["entries"]), 17)
            self.assertFalse(clamped_resp.data["pagination"]["has_next"])

            search_resp = self.client.get(
                f"/api/file-center/sources/{source.id}/entries/",
                {"search": "file_01", "page": 2, "page_size": 5},
            )
            self.assertEqual(search_resp.status_code, 200)
            self.assertEqual(search_resp.data["pagination"]["total"], 10)
            self.assertEqual(len(search_resp.data["entries"]), 5)

            invalid_page_resp = self.client.get(
                f"/api/file-center/sources/{source.id}/entries/",
                {"page": 0},
            )
            self.assertEqual(invalid_page_resp.status_code, 400)
            self.assertIn("正整数", invalid_page_resp.data["detail"])

            invalid_size_resp = self.client.get(
                f"/api/file-center/sources/{source.id}/entries/",
                {"page_size": "abc"},
            )
            self.assertEqual(invalid_size_resp.status_code, 400)
            self.assertIn("正整数", invalid_size_resp.data["detail"])

            list_tool = next(tool for tool in build_file_center_mcp_tools() if tool.name == "file_center_list")
            mcp_result = list_tool.handler(
                self.admin,
                {"source_slug": source.slug, "page": 2, "page_size": 25},
            )
            self.assertEqual(len(mcp_result["entries"]), 25)
            self.assertEqual(mcp_result["pagination"]["page"], 2)
            self.assertEqual(mcp_result["pagination"]["total"], 57)
            self.assertEqual(mcp_result["pagination"]["total_pages"], 3)
