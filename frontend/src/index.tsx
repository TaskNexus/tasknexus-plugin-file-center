import { definePlugin } from '@tasknexus/plugin-sdk'
import { FileCenterConsoleLayout } from '@/features/file-center/console-layout'
import FileBrowserPage from '@/features/file-center/pages/file-browser-page'
import { FileSourcesSettingsPanel } from '@/features/settings/file-sources-settings'
import { fileCenterLocale, fileCenterSettingsLocale } from '@/locales'
import './style.css'

const fileCenterPlugin = definePlugin({
  id: 'file_center',
  version: __TASKNEXUS_PLUGIN_VERSION__,
  routes: [
    {
      path: 'file-center',
      element: <FileCenterConsoleLayout />,
      children: [
        {
          index: true,
          handle: { name: 'file-center-browser' },
          element: <FileBrowserPage />,
        },
      ],
    },
  ],
  navigation: [
    {
      id: 'file_center',
      labelKey: 'pluginNav.group',
      namespace: 'fileCenter',
      order: 49,
      items: [
        {
          id: 'file_center',
          to: '/file-center',
          labelKey: 'pluginNav.fileCenter',
          namespace: 'fileCenter',
          icon: 'icon-[ri--folder-cloud-line]',
          activeIcon: 'icon-[ri--folder-cloud-fill]',
          routeNames: ['file-center-browser'],
          keywords: 'file center dufs lan storage dl.gem.io wenjian',
          permission: 'file_center.view',
        },
      ],
    },
  ],
  settings: {
    general: [
      {
        key: 'general',
        labelKey: 'nav.general',
        titleKey: 'generalTitle',
        descriptionKey: 'generalDescription',
        namespace: 'fileCenterSettings',
        icon: 'icon-[ri--folder-cloud-line]',
        wide: true,
        component: FileSourcesSettingsPanel,
      },
    ],
  },
  permissionGroups: [
    {
      key: 'file_center',
      labelZh: '文件中心',
      labelEn: 'File Center',
      permissions: [
        {
          key: 'file_center.view',
          defaultRole: 'REPORTER',
          labelZh: '浏览、搜索与下载局域网文件',
          labelEn: 'Browse, search, and download LAN files',
        },
        {
          key: 'file_center.write',
          defaultRole: 'DEVELOPER',
          labelZh: '上传、新建目录、重命名与在线修改文件',
          labelEn: 'Upload, create folders, move, and edit files',
        },
        {
          key: 'file_center.delete',
          defaultRole: 'MAINTAINER',
          labelZh: '删除文件与目录',
          labelEn: 'Delete files and directories',
        },
        {
          key: 'file_center.manage',
          defaultRole: 'OWNER',
          labelZh: '管理文件中心服务器源配置',
          labelEn: 'Manage file center server sources',
        },
      ],
    },
  ],
  locales: {
    zh: {
      fileCenter: fileCenterLocale.zh,
      fileCenterSettings: fileCenterSettingsLocale.zh,
    },
    en: {
      fileCenter: fileCenterLocale.en,
      fileCenterSettings: fileCenterSettingsLocale.en,
    },
  },
})

export default fileCenterPlugin
