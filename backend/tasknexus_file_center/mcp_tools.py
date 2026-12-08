from config.permissions import check_platform_permission
from plugin_system.base import PluginMcpTool

from .drivers import build_driver_for_source
from .services import resolve_enabled_source, serialize_file_entry


def build_file_center_mcp_tools() -> list[PluginMcpTool]:
    def list_files(user, arguments):
        check_platform_permission(user, "file_center.view")
        source = resolve_enabled_source(str(arguments.get("source_slug") or ""))
        driver = build_driver_for_source(source)
        listing = driver.list_dir(
            str(arguments.get("path") or ""),
            search=str(arguments.get("search") or ""),
        )
        return {
            "source_slug": source.slug,
            "path": listing["path"],
            "entries": [serialize_file_entry(item) for item in listing["entries"][:200]],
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
            description="列出文件中心指定文件源和目录下的文件与子目录（支持关键词搜索）。",
            input_schema={
                "type": "object",
                "properties": {
                    "source_slug": {"type": "string", "description": "文件源标识，留空使用默认源"},
                    "path": {"type": "string", "description": "相对目录路径"},
                    "search": {"type": "string", "description": "可选搜索关键词"},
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
