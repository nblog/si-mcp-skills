---
title: si-mcp-skills
description: Plugins and agent skills built around the System Informer MCP server.
ms.date: 2026-11-20
---

[English](README.md) | [简体中文](README.zh-CN.md)

[![skills.sh](https://skills.sh/b/nblog/si-mcp-skills)](https://skills.sh/nblog/si-mcp-skills)

## Introduction

Plugins built around the [System Informer](https://github.com/systeminformer/systeminformer) MCP server.

| Skill | Description |
|---|---|
| [hook-detect](plugins/si-mcp-skills/skills/hook-detect/) | Read-only scanning of Windows processes and modules for inline patches, EAT changes, and IAT redirection. |

## Install the plugin

```powershell
codex plugin marketplace add nblog/si-mcp-skills
codex plugin add si-mcp-skills@si-mcp-skills
```

> [!CAUTION]
> Add System Informer's `amd64` folder (the one containing `simcp.exe`) to `PATH`.

## Install the standalone skill

Codex、Claude Code, GitHub Copilot, and other compatible agents can install it through the Skills CLI.

```powershell
npx skills add nblog/si-mcp-skills
```
