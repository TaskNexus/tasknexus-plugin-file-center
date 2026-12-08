import { Outlet } from 'react-router'
import { PageBody, PageHeader } from '@tasknexus/plugin-sdk'

export function FileCenterConsoleLayout() {
  return (
    <div className="flex min-h-full flex-col">
      <PageHeader
        title="文件中心"
        description="统一浏览、上传、下载、在线编辑与管理内网文件服务器（支持 dl.gem.io dufs、SFTP 与本地目录）"
      />
      <PageBody>
        <Outlet />
      </PageBody>
    </div>
  )
}
