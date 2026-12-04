# 插件内置 MCP 与可移植布局验收

日期：2026-12-05（Asia/Shanghai）。范围为 `si-mcp-skills` 0.2.0 的 Agent Plugins 1.0.0 可移植布局与 `mcp.json` 声明（[ADR 0004](../adr/0004-plugin-bundled-mcp-and-portable-manifest.md)）。环境为 Windows、Codex CLI 0.174.0、uv 0.13.12 和 Python 3.13。Codex 使用临时 `CODEX_HOME`，不触碰用户级配置。

| 验收项 | 操作与实际结果 |
| --- | --- |
| Schema 校验 | 用 `jsonschema` Draft 2020-12 按官方 `plugin.schema.json` 与 `mcp.schema.json` 校验根 `plugin.json` 与 `mcp.json`，均通过。一次性在线检查，未纳入测试。 |
| 清单契约 | `uv run --no-project --offline test/plugin-contract/01_manifest_contract.py -v` 通过 5 项：可移植清单且无 `.codex-plugin`、OpenAI 展示字段、`simcp.exe` 裸名字且无打包二进制、市场条目指向插件、Skill 固定位置发现。 |
| 既有 Skill 契约 | 相同方式运行 `test/skill-contract/01_cli_contract.py -v` 通过 5 项。 |
| 本地市场与安装 | 在仓库根目录设置临时 `CODEX_HOME` 后运行 `codex plugin marketplace add .`、`codex plugin list --marketplace si-mcp-skills --available --json` 和 `codex plugin add si-mcp-skills@si-mcp-skills --json`。市场列出 0.2.0；安装到 `<CODEX_HOME>\plugins\cache\si-mcp-skills\si-mcp-skills\0.2.0`；`codex plugin list --json` 显示 installed、enabled。 |
| 安装缓存内容 | 缓存含 `plugin.json`、`mcp.json` 与 `skills/hook-detect/`；仓库插件的 19 个文件在缓存中文件集一致且逐一哈希一致。 |
| MCP 发现 | `codex mcp list` 列出 `systeminformer`：Command `simcp.exe`，Cwd 为安装缓存插件根（`"./"` 的解析结果），Env 含 `PLUGIN_ROOT`、`PLUGIN_DATA`，Status enabled。 |
| 安装态 CLI | 在仓库外对缓存中的 `hook_detect.py` 执行 `uv run --no-project --offline <脚本路径> --help`，列出 `module`、`process` 等命令。 |
| PATH 前提 | `where.exe simcp.exe` 未找到：System Informer 的 `amd64` 目录尚未加入 PATH。未通过，用户添加后复验。 |
| 实际握手 | 未执行：System Informer 未运行。需在 System Informer 运行且 Agent tools 启用后，在新会话中调用 `get_system_info` 复验。 |
| 远程市场安装 | 未执行。 |

0.1.0 兼容布局的历史结果保留在 [2026-11-20 Codex 插件验收](codex-plugin-2026-11-20.md)。
