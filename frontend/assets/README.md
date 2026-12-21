# SmartVPN 终端界面素材

以下说明覆盖 dev.57 新增的界面资源。美术方向参考《明日方舟》中工业标识、黑白反色、窄体编号和高密度信息排版。产品名称、导航含义和连接反馈均以 SmartVPN 为准。

## 设计参考

| 项目 | 参考内容 | 使用范围 |
| --- | --- | --- |
| [YunYouJun / ak-ui](https://github.com/YunYouJun/ak-ui) | 工业几何、重点色分工、状态变化与动效层级 | 参考设计规范，未引入 CSS、Vue 或脚本 |
| [MooncellWiki / PRTS Design](https://github.com/MooncellWiki/prts-design) | 深色终端、中英双语标头、色条和斜纹标记 | 参考组件层级，未引入其游戏资源 |

## 实际打包的新增素材

| 素材 | 来源与许可 | 用途 |
| --- | --- | --- |
| [TerminalIcons.ttf](fonts/TerminalIcons.ttf) | [Tabler Icons 3.34.1](https://github.com/tabler/tabler-icons/tree/v3.34.1)，[MIT](licenses/Tabler-MIT.txt) | 从轮廓字库提取 17 个字形，覆盖导航、线路、测速和诊断操作 |
| [BarlowCondensed-Bold.ttf](fonts/BarlowCondensed-Bold.ttf) | [Barlow 项目](https://github.com/jpt/barlow)，由 [Google Fonts](https://github.com/google/fonts/tree/main/ofl/barlowcondensed) 提供，[SIL OFL 1.1](licenses/Barlow-OFL.txt) | 英文辅助标题及编号，字库未改动，中文沿用系统字体 |
| [relay_station.jpg](relay_station.jpg) | 本次使用图像生成工具创作的雪山通信站插画 | 仅作总览背景，状态、按钮和文字均为 Flutter 控件 |

山峰信标由 [Flutter 画笔](../lib/ui/terminal_shell.dart) 绘制。已有桌宠素材未在本次更新中变更。本次未从游戏客户端提取插画、角色、标志、音效或字体。新增资源全部离线加载，字体和图标的许可原文可在「总览 → 高级与系统设置 → 开源许可」中查看。

## 维护

图标源文件来自 [@tabler/icons-webfont 3.34.1](https://www.npmjs.com/package/@tabler/icons-webfont/v/3.34.1) 中的 `dist/fonts/tabler-icons-outline.ttf`。按 `dist/tabler-icons.css` 中的码位使用 Flutter SDK 自带的 `font-subset` 提取，字形名称和码位保存在 [terminal_icons.dart](../lib/ui/terminal_icons.dart)。增加图标时要同步更新子集与常量，并核对对应版本许可。

选中导航使用明亮底色，主操作使用黄色，线路交互使用青蓝色。绿色表示实际接管，阻断与中断使用浅红。两种状态都配有明确文字。状态环、线路点亮与导航过渡遵从系统减少动画设置。
