from plugin_system.base import (
    PluginCleanupProvider,
    PluginMcpTool,
    PluginPermissionGroup,
    PluginUrlMount,
    TaskNexusPlugin,
)

PLUGIN_ID = "file_center"

FILE_CENTER_PERMISSIONS = {
    "file_center.view": "REPORTER",
    "file_center.write": "DEVELOPER",
    "file_center.delete": "MAINTAINER",
    "file_center.manage": "OWNER",
}


class FileCenterPlugin(TaskNexusPlugin):
    plugin_id = PLUGIN_ID
    name = "文件中心"
    version = "1.0.0"
    description = "局域网文件服务器管理与统一产物存储底座（支持 dufs/WebDAV、SFTP 与本地目录）。"

    def get_django_apps(self) -> list[str]:
        return ["tasknexus_file_center.apps.FileCenterConfig"]

    def get_url_mounts(self) -> list[PluginUrlMount]:
        return [
            PluginUrlMount(prefix="api/file-center/", urlconf="tasknexus_file_center.urls"),
        ]

    def get_permissions(self) -> dict[str, str]:
        return dict(FILE_CENTER_PERMISSIONS)

    def get_permission_groups(self) -> list[PluginPermissionGroup]:
        return [
            PluginPermissionGroup(
                key="file_center",
                label_zh="文件中心",
                label_en="File Center",
                permissions=(
                    {
                        "key": "file_center.view",
                        "default_role": "REPORTER",
                        "label_zh": "浏览、搜索与下载局域网文件",
                        "label_en": "Browse, search, and download LAN files",
                    },
                    {
                        "key": "file_center.write",
                        "default_role": "DEVELOPER",
                        "label_zh": "上传、新建目录、重命名与在线修改文件",
                        "label_en": "Upload, create folders, move, and edit files",
                    },
                    {
                        "key": "file_center.delete",
                        "default_role": "MAINTAINER",
                        "label_zh": "删除文件与目录",
                        "label_en": "Delete files and directories",
                    },
                    {
                        "key": "file_center.manage",
                        "default_role": "OWNER",
                        "label_zh": "管理文件中心服务器源配置",
                        "label_en": "Manage file center server sources",
                    },
                ),
            )
        ]

    def get_services(self) -> dict:
        from .services import file_center_storage_service

        return {"file_center.storage": file_center_storage_service}

    def get_mcp_tools(self) -> list[PluginMcpTool]:
        from .mcp_tools import build_file_center_mcp_tools

        return build_file_center_mcp_tools()

    def get_cleanup_providers(self) -> list[PluginCleanupProvider]:
        from .cleanup import build_file_center_cleanup_providers

        return build_file_center_cleanup_providers()
