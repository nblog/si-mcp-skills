# ADR 0004：插件内置 System Informer MCP 声明与可移植清单

日期：2026-12-05。状态：已接受；补充 [ADR 0001](0001-python-mcp-skill-and-read-only-boundary.md)，不改变其对 Hook Detect Skill 管线的约束。

## 背景

此前 `systeminformer` MCP 只存在于用户级 `~/.codex/config.toml`，`command` 是本机 `simcp.exe` 的绝对路径。用户要求把 MCP 随插件分发：安装插件即得到该 server，不再手改配置。调研确认以下事实：

- `simcp.exe`（FileDescription `System Informer MCP broker`，4.0.26255.346）只导入 `ntdll.dll` 和 `KERNEL32.dll`，通过命名管道连接正在运行的 `SystemInformer.exe`；System Informer 未运行或未启用 Agent tools 时直接报 `System Informer is not running in this session or the agent tools server is not enabled` 退出。插件能内置的是 MCP 声明，不是一个可独立运行的服务。
- System Informer 的 AgentTools 共 118 个工具：65 个 `Confirm=0`，53 个 `Confirm=1`，后者包含 `terminate_process`、`suspend_process`、`create_process_minidump`、`close_handle` 以及服务、窗口、设备控制。
- [Agent Plugins 1.0.0](https://agent-plugins.org/plugin-authors/mcp-servers) 规定 `mcp.json` 的 stdio `command` 只能是裸可执行名（按平台规则解析）或以 `./` 开头的插件相对路径；占位符展开不适用于 `command`。
- [Codex](https://developers.openai.com/codex/plugins/build) 以根 `plugin.json`（声明 Agent Plugins schema）加根 `mcp.json` 为可移植布局，OpenAI 展示信息放在 `extensions.com.openai`；`.codex-plugin/plugin.json` 只是兼容回退。插件提供的 MCP 可以在 `config.toml` 用 `plugins.<plugin>.mcp_servers.<server>.*` 覆盖启用状态和工具面。

## 决策

1. 插件采用 Agent Plugins 1.0.0 可移植布局：根 `plugin.json` 承载 `$schema` 与便携身份字段，OpenAI 展示信息放在 `extensions.com.openai.interface`；根 `mcp.json` 声明 MCP；`skills/` 按固定位置被发现。删除 `.codex-plugin/plugin.json`，不再维护兼容清单。
2. 插件通过 `mcp.json` 声明 `systeminformer` stdio server：`command` 为裸名字 `simcp.exe`，`cwd` 为插件根 `./`。不打包 `simcp.exe`，不写绝对路径，不使用占位符。
3. 工具面保持全量：清单不声明 `enabled_tools` 或 `disabled_tools`，写/敏感操作由 System Informer 的逐工具 `Confirm` 把关。需要收紧时在用户 `config.toml` 中用 `plugins."si-mcp-skills@<marketplace>".mcp_servers.systeminformer` 的 `enabled_tools`、`disabled_tools` 或 `enabled` 覆盖。
4. 运行前提由调用者满足：System Informer 已安装且正在运行、`AgentTools.Enabled=1`、`simcp.exe` 所在目录在 `PATH` 中。System Informer 未运行时该 server 不可用，Skill 等其他组件照常加载。
5. ADR 0001 的 `ph_utils` 单一 MCP 边界、`simcp.exe` 绝对路径与 SHA-256 pin、只读与预算约束继续只约束 Hook Detect Skill 管线。插件级 MCP 是 agent 与 System Informer 之间的独立面，由 Codex 按平台规则启动 broker，不做哈希 pin。

## 取舍

- 裸名字加 PATH 换来可移植性，System Informer 在同目录升级时无需改插件；代价是一次性 PATH 设置、无法 pin 哈希，以及同名可执行文件遮蔽风险。`cwd` 固定为插件根，把当前目录遮蔽限制在插件包内。
- 全量工具面与此前全局配置一致，交互式分析可用；代价是 agent 可见终止、挂起等工具，唯一闸门是 System Informer 的确认弹窗，插件描述不再能暗示 MCP 面只读。
- 可移植布局符合标准与 Codex 对新包的建议，也为其他兼容客户端留出可能；代价是 Codex 专有字段只能放在 `extensions.com.openai`，而标准 `mcp.json` 没有可移植的工具允许清单，收紧工具面只能走用户配置覆盖。

## 后果

- 清单、MCP 声明和市场条目的结构由 `test/plugin-contract/01_manifest_contract.py` 锁定；当前封装说明见 [Codex 插件封装](../notes/codex-plugin-packaging.md)。
- Codex CLI 0.174.0 上的安装与发现结果见 [2026-12-05 插件内置 MCP 验收](../checklist/plugin-mcp-portable-2026-12-05.md)；PATH 前提与实际握手需在 System Informer 运行环境下复验。
- 后续若 Codex 文档确认 `mcp.json` server 级 `extensions.com.openai` 支持 `enabled_tools`，或 System Informer 的默认确认策略变化，再评估是否在清单内收紧工具面。
