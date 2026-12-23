from config.permissions import check_platform_permission
from plugin_system.base import PluginMcpTool

from .drivers import build_driver_for_source
from .services import (
    MAX_ENTRIES_PAGE_SIZE,
    paginate_entries,
    parse_positive_int,
    resolve_enabled_source,
    serialize_file_entry,
)


def build_file_center_mcp_tools() -> list[PluginMcpTool]:
    def list_files(user, arguments):
        check_platform_permission(user, "file_center.view")
        page = parse_positive_int(arguments.get("page"), 1, "页码")
        page_size = parse_positive_int(arguments.get("page_size"), MAX_ENTRIES_PAGE_SIZE, "每页条数")
        source = resolve_enabled_source(str(arguments.get("source_slug") or ""))
        driver = build_driver_for_source(source)
        listing = driver.list_dir(
            str(arguments.get("path") or ""),
            search=str(arguments.get("search") or ""),
        )
        page_entries, pagination = paginate_entries(listing["entries"], page, page_size)
        return {
            "source_slug": source.slug,
            "path": listing["path"],
            "entries": [serialize_file_entry(item) for item in page_entries],
            "pagination": pagination,
        }

    def read_text_file(user, arguments):
        check_platform_permission(user, "file_center.view")
        source = resolve_enabled_source(str(arguments.get("source_slug") or ""))
        path = str(arguments.get("path") or "")
        driver = build_driver_for_source(source)
        content = driver.read_text(path)
        return {
            "source_slug": source.slug,
            "path": path,
            "public_url": driver.public_url_for(path, is_dir=False),
            "content": content,
        }

    def get_file_url(user, arguments):
        check_platform_permission(user, "file_center.view")
        source = resolve_enabled_source(str(arguments.get("source_slug") or ""))
        path = str(arguments.get("path") or "")
        driver = build_driver_for_source(source)
        return {
            "source_slug": source.slug,
            "path": path,
            "public_url": driver.public_url_for(path, is_dir=False),
        }

    return [
        PluginMcpTool(
            name="file_center_list",
            description="列出文件中心指定文件源和目录下的文件与子目录（支持关键词搜索与分页）。",
            input_schema={
                "type": "object",
                "properties": {
                    "source_slug": {"type": "string", "description": "文件源标识，留空使用默认源"},
                    "path": {"type": "string", "description": "相对目录路径"},
                    "search": {"type": "string", "description": "可选搜索关键词"},
                    "page": {"type": "integer", "description": "页码，从 1 开始，默认 1"},
                    "page_size": {"type": "integer", "description": "每页条数，默认 200，最大 200"},
                },
            },
            handler=list_files,
        ),
        PluginMcpTool(
            name="file_center_read_text",
            description="读取文件中心指定文本文件内容（UTF-8，最大 5MB）。",
            input_schema={
                "type": "object",
                "properties": {
                    "source_slug": {"type": "string", "description": "文件源标识，留空使用默认源"},
                    "path": {"type": "string", "description": "文件相对路径"},
                },
                "required": ["path"],
            },
            handler=read_text_file,
        ),
        PluginMcpTool(
            name="file_center_get_url",
            description="获取文件中心指定文件的局域网直链地址（如 http://dl.gem.io/...）。",
            input_schema={
                "type": "object",
                "properties": {
                    "source_slug": {"type": "string", "description": "文件源标识，留空使用默认源"},
                    "path": {"type": "string", "description": "文件相对路径"},
                },
                "required": ["path"],
            },
            handler=get_file_url,
        ),
    ]
