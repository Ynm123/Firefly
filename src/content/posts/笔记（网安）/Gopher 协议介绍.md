---
title: Gopher 协议介绍
published: 2026-12-28T09:00:00+08:00
description: Gopher 协议介绍
tags:
  - 笔记
category: 笔记（网安）
draft: false
pinned: false
lang: zh-CN
author: Ynm
comment: true
---

Gopher 协议在 SSRF 利用里的核心价值，是它能把 SSRF 从“让服务器帮我发一个 HTTP 请求”，升级为“**能让服务器往任意端口发送任意 TCP 原始数据**”。这是它被称为 SSRF “万能协议”或“终极武器”的原因。

### 🎯 它到底有什么用？

**1. 突破 HTTP 协议的“外壳”限制**

普通的 HTTP 请求有固定的请求行、请求头、空行、正文等结构，这些额外数据对于 Redis、MySQL 这类二进制/文本协议的服务来说是“乱码”，会导致解析失败。
Gopher 协议**不添加任何额外数据**，你在 URL 里放什么，它就在 TCP 连接里原样发送什么。

**2.为什么普通 HTTP 不够？**

SSRF 如果只允许 `http://`：
- 通常只能构造 GET；
- 很难自由控制请求行、Header、Body、换行符；
- 只能打 HTTP 服务，打不了 Redis、FastCGI、Memcached、MySQL 等非 HTTP 协议；
- POST 型漏洞、需要自定义 Header/Cookie 的接口很难利用。

**3. 攻击内网非 HTTP 服务，实现 RCE**

这是 Gopher 最核心的用途。它能精确模拟各种内网服务的通信格式：
*   **Redis**：发送 RESP 协议命令，进行未授权访问，写 Webshell、写 SSH 公钥、写计划任务，最终 RCE。
*   **FastCGI (PHP-FPM)**：构造 FastCGI 协议数据包，让 PHP-FPM 执行任意 PHP 代码，直接 Getshell。
*   **MySQL / Memcached**：发送查询语句或缓存命令，进行未授权操作。
*   **HTTP 走私 / 内网任意请求**：直接发送原始的 GET/POST 请求，绕过某些只检查 URL 的防护。

### 🛠️ 工作原理与格式

Gopher 的 URL 格式是：`gopher://IP:端口/_<URL编码后的TCP原始字节数据流>`。
*   `/_` 后面的部分就是你要发送的原始数据。
*   数据中的回车换行必须写成 `%0d%0a`，其他特殊字符也需要进行 URL 编码。

**例子**：你想让内网服务收到一个 `GET /get.php?name=admin HTTP/1.1` 的请求。直接用 HTTP 协议去访问一个非 HTTP 端口，对方可能无法识别。但用 Gopher，就可以把整个 HTTP 请求体作为“数据”塞进去，原样发给目标端口，从而让不支持 HTTP 的服务（或支持 HTTP 但路径受限的服务）收到一个完全可控的原始请求。

### 💡 实战提醒

*   **工具辅助**：手动构造 Gopher Payload 非常繁琐，实战中通常使用 **Gopherus** 这类工具，可以一键生成针对 Redis、FastCGI、MySQL 等服务的 Payload。
*   **利用前提**：目标服务器使用的 HTTP 客户端必须支持 `gopher://` 协议。例如，**PHP 的 curl 扩展通常支持**，但 **Python 的 `requests` 库不支持**，需要先判断目标环境。
*   **合规边界**：Gopher 的利用通常是“写操作”（如写 Webshell、改配置），破坏性较强。在授权测试中，建议先证明能读取到服务信息或执行无害命令，避免直接对生产环境进行写入。