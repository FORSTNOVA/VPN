# SmartVPN 终端界面与操作说明

总览先回答三个问题。连接是否生效、流量走哪条线路、遇到异常能做什么。保留明日方舟风格的信号站背景、斜切边角和双语编号。标题、路径和错误原因都用中文文字表达，颜色与图标只作辅助。

## 导航

按窗口的逻辑宽度分配导航空间。内容区域还会根据剩余宽度、字号和键盘占用空间调整排版。分界参考 Google 的[窗口尺寸类别](https://developer.android.com/develop/ui/compose/layouts/adaptive/use-window-size-classes)和[自适应导航](https://developer.android.com/develop/ui/compose/layouts/adaptive/build-adaptive-navigation)。

| 窗口宽度 | 入口 | 适用操作 |
| --- | --- | --- |
| 小于 600 | 底部固定总览、线路、订阅、流量和更多 | 在更多中打开保护策略、工具或日志 |
| 600 至 839 | 88 宽的紧凑侧栏 | 直接切换七个页面 |
| 840 及以上 | 216 宽的完整侧栏 | 展示文字标签和数量，空间足够时总览采用双栏 |

切换页面和调整窗口后保留搜索词。页面右上角的连接状态可以直接返回总览。窄屏下保持常用入口稳定，参考 Apple 的[标签栏设计](https://developer.apple.com/design/human-interface-guidelines/tab-bars)。

| 按键 | 行为 |
| --- | --- |
| Ctrl+1 至 Ctrl+7 | 依次打开总览、线路、订阅、流量、保护策略、工具、日志 |
| Ctrl+F | 打开线路，聚焦搜索并选中已有文字 |
| Esc 或系统返回 | 搜索有焦点时先清空搜索词，再移开焦点。其他子页面回到总览 |
| Ctrl+S | 在代理链编辑器中保存。提交进行中无法重复保存 |
| 编辑器中的 Esc 或返回 | 无修改时直接返回，有修改时选择继续编辑或放弃改动 |

快捷键配有可点击入口，参考 [Microsoft 键盘快捷键](https://learn.microsoft.com/en-us/windows/uwp/design/input/keyboard-accelerators)。节点搜索显示匹配数量，零结果时可直接清除条件，参考 [IBM Carbon 搜索模式](https://www.carbondesignsystem.com/building-blocks/core/patterns/search)。

## 连接与排障

- 首次配置且没有线路时，主操作引导导入订阅，也可手动添加节点。加载订阅失败时显示失败原因。
- 总览区分未连接、正在连接、已连接、代理未生效、已阻断、代理链异常、恢复中、已中断和正在断开。只有内核运行、接管已生效且没有已知异常时，才显示正常接管状态。它不能证明所有站点都可达。
- 连接期间分流选项以只读的开关状态呈现。点线路、出口地区或实时流量卡可打开对应页面。
- 代理链异常时，VPN 或 TUN 的“检查当前路径”直接进入工具页并发起一次检查。检查期间可以返回总览断开连接。连接或线路标识变化后，过期结果不会替代新线路的状态。
- Android 主要触控目标按 48 dp 核验。减少动态效果时，切页位移和自定义状态动效直接到达终态。

主操作层级参考 [Apple 按钮](https://developer.apple.com/design/human-interface-guidelines/buttons)。触控与运动反馈分别参考 [Android 无障碍设计](https://developer.android.com/guide/topics/ui/accessibility/apps)和 [Apple 动效](https://developer.apple.com/design/human-interface-guidelines/motion)。需要持续处理的故障使用就地说明和操作按钮，参考 [Microsoft Fluent 消息栏](https://fluent2.microsoft.design/components/web/react/core/messagebar/usage)。

## 代理链

每条链包含 2 至 8 跳。拖动右侧手柄或用上下箭头排序，候选节点与连接设置跟随所属节点。保活开关只出现在支持该选项的传输协议上。背后的转发协议和保活参数沿用现有实现。

| 操作 | Windows 当前运行时 | Android 当前 smartvpn-engine |
| --- | --- | --- |
| 新建或编辑未选用的链 | 保存后可单独选用 | “保存并选用”会把它设为主线路 |
| 修改正在使用的主链 | 保存前确认即时应用 | 保存前确认即时应用 |
| 从代理链改为单节点 | 先确认，保留已保存的链 | 先确认，保留已保存的链 |
| 与已有名称冲突 | 提示更换名称 | 编辑器与服务端均拒绝覆盖 |

保存失败时保留草稿。恢复原值后再次返回不会要求放弃改动。删除已保存的链会列出名称并要求确认，参考 [Apple 提醒框](https://developer.apple.com/design/human-interface-guidelines/alerts)。

## 实现入口

导航由 [terminal_navigation.dart](lib/ui/terminal_navigation.dart) 管理，视觉样式集中在 [tokens.dart](lib/tokens.dart) 和 [terminal_shell.dart](lib/ui/terminal_shell.dart)。[connect_page.dart](lib/ui/connect_page.dart) 组织连接状态和快捷操作。[chain_profiles.dart](lib/ui/chain_profiles.dart) 处理各端保存与选用的差异，[chain_editor.dart](lib/ui/chain_editor.dart) 管理编辑草稿。

UI 回归见 [ui_shortcuts_test.dart](test/ui_shortcuts_test.dart)、[ui_layout_test.dart](test/ui_layout_test.dart) 和 [chain_editor_test.dart](test/chain_editor_test.dart)。Android 配置冲突与改名验证位于 [control_plane/mod.rs](../backend-rust/host/src/control_plane/mod.rs)。
