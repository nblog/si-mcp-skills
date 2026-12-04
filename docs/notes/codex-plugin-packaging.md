# Codex 插件封装

日期：2026-12-05（可移植布局与 MCP 声明）；初始封装于 2026-11-20。适用范围为 Hook Detect 研究预览版加插件内置 MCP 声明。

仓库市场清单位于 [`.agents/plugins/marketplace.json`](../../.agents/plugins/marketplace.json)，市场和插件的 ID 均为 `si-mcp-skills`。市场中的本地来源指向仓库内的 [`plugins/si-mcp-skills/`](../../plugins/si-mcp-skills/)。

插件采用 Agent Plugins 1.0.0 可移植布局（[ADR 0004](../adr/0004-plugin-bundled-mcp-and-portable-manifest.md)）。根目录的 [`plugin.json`](../../plugins/si-mcp-skills/plugin.json) 声明 `$schema`、身份字段以及 `extensions.com.openai` 下的展示信息；根目录的 [`mcp.json`](../../plugins/si-mcp-skills/mcp.json) 声明 `systeminformer` stdio server，`command` 为裸名字 `simcp.exe`，`cwd` 为插件根；[`skills/`](../../plugins/si-mcp-skills/skills/) 按固定位置被发现。插件不再包含 `.codex-plugin/plugin.json`。Hook Detect 的入口、脚本和输出参考放在同一个 Skill 目录中，供 Codex 安装和 Skills CLI 分发。

`simcp.exe` 是 System Informer 的 MCP broker，通过命名管道连接正在运行的 `SystemInformer.exe`，不是独立服务。插件不打包它，由 Codex 按 PATH 解析并启动。使用插件内置 MCP 的前提：

1. 本机已安装 System Informer，`SystemInformer.exe` 正在运行且启用了 Agent tools（设置项 `AgentTools.Enabled`）。
2. `simcp.exe` 所在目录（System Informer 的 `amd64` 目录）在 `PATH` 中。

MCP 工具面为 System Informer 的全量 AgentTools，写/敏感操作由 System Informer 的逐工具确认把关。需要收紧时在 `config.toml` 覆盖，不改插件，例如：

```toml
[plugins."si-mcp-skills@si-mcp-skills".mcp_servers.systeminformer]
enabled_tools = ["list_processes", "get_process", "get_process_modules", "get_system_info"]
```

安装命令见[仓库 README](../../README.zh-CN.md#安装插件)。此前通过符号链接独立安装的用户可将链接更新到 [Skill 目录](../../plugins/si-mcp-skills/skills/hook-detect/)。

Windows 上由 `uv` 按脚本的 PEP 723 元数据运行 Python 3.13 入口。按 [ADR 0001](../adr/0001-python-mcp-skill-and-read-only-boundary.md)，Typer CLI 的 `ph_utils` 层使用调用者提供的绝对路径和 SHA-256 校验并启动本机 `simcp.exe`；这条 Skill 管线与插件内置的 MCP 声明互不替代。

安装与发现的实测结果见 [2026-11-20 Codex 插件验收](../checklist/codex-plugin-2026-11-20.md)（0.1.0 兼容布局）和 [2026-12-05 插件内置 MCP 验收](../checklist/plugin-mcp-portable-2026-12-05.md)（0.2.0 可移植布局）。
