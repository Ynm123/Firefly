---
title: API 只能返回 JSON 吗
published: 2026-12-29T09:00:00+08:00
description: API 只能返回 JSON 吗
tags:
  - 笔记
category: 笔记（网安）
draft: false
pinned: false
lang: zh-CN
author: Ynm
comment: true
---

**API 和 JSON 不是绑定的关系。**

一句话：**API 是“接口/服务契约”，JSON 只是它常用的一种“数据格式”。API 可以返回 JSON，也可以返回 HTML、文件、XML、二进制流、纯文本等。**

---

## 🎯 类比

- **API**：餐厅的点餐窗口/服务员，规定你按什么方式点、它给你端什么。
- **JSON**：最常用的一种“打包盒格式”。
- 但打包盒不一定非得是 JSON，也可以是 HTML、PDF、Excel、图片、XML。

---

## 📊 API 常见返回格式

| 返回格式 | Content-Type 示例 | 常见场景 |
| :--- | :--- | :--- |
| **JSON** | `application/json` | 前后端分离、小程序、RESTful API |
| **HTML** | `text/html` | 服务端渲染、AJAX 局部刷新、老系统接口、错误页 |
| **JSONP / JS** | `application/javascript` | 老式跨域接口、第三方脚本、回调包裹 |
| **XML / SOAP** | `application/xml`、`text/xml` | 老接口、WebService、部分企业系统 |
| **文件/二进制** | `application/pdf`、`application/zip`、`application/octet-stream` | 导出、下载、预览 |
| **图片/媒体** | `image/png`、`image/svg+xml`、`video/mp4` | 头像、附件、流媒体 |
| **CSV/Excel** | `text/csv`、`application/vnd.ms-excel` | 报表导出、数据下载 |
| **纯文本/Markdown** | `text/plain`、`text/markdown` | 日志、配置、AI 流式响应 |
| **Protobuf/gRPC** | `application/grpc`、`application/x-protobuf` | 高性能微服务、小程序 gRPC 接口 |
| **无响应体/重定向** | `204`、`302` | 删除成功、跳转登录 |

---

## 🧩 为什么大家总觉得“API = JSON”？

因为现代前后端分离、微信小程序、RESTful 架构里，JSON 最常用：

```http
POST /api/v1/user/login
Content-Type: application/json

{"username":"a","password":"b"}
```

响应：

```json
{"code":0,"data":{"token":"..."}}
```

JSON 轻量、易读、JS 原生支持，所以成了主流，但**不是强制标准**。

---

## 🖼️ API 返回 HTML 的例子

1. **AJAX 局部刷新**  
   接口返回 HTML 片段，前端塞进页面：
   ```http
   GET /api/comment/list?page=1
   → text/html：<div class="comment">...</div>
   ```
   如果用户输入未转义，前端又用 `innerHTML` / `v-html` 渲染，就可能是 **DOM XSS / 存储型 XSS**。

2. **服务端渲染（SSR）**  
   接口直接返回完整 HTML 页面。

3. **错误页**  
   你之前看到的 Spring Boot Whitelabel Error Page 就是 HTML：
   ```json
   {
     "timestamp": "...",
     "status": 404,
     "error": "Not Found",
     "path": "/"
   }
   ```
   也有 HTML 版本；还有 Tomcat、Nginx 默认错误页。

4. **老 PHP/ASP/JSP 接口**  
   `/api/getUser.php?id=1` 可能直接输出 HTML 片段。

---

## 📁 API 返回文件的例子

导出/下载/预览接口非常常见：

```text
GET /api/export/order?month=2026-12
→ application/vnd.openxmlformats-officedocument.spreadsheetml.sheet

GET /api/file/download?id=123
→ application/octet-stream

GET /api/report/preview?id=1
→ application/pdf
```

这类接口在安全测试里很重要：

- **越权/IDOR**：改 `id` 下载别人文件。
- **任意文件读取**：`file=../../etc/passwd`。
- **存储型 XSS**：上传/导出 SVG、HTML 后直接访问。
- **CSV 注入**：导出 CSV 含公式。
- **SSRF**：导入远程 URL、HTML 转 PDF 时触发。
- **未授权导出**：不登录直接拉全量数据。

---

## ⚠️ 测试时容易踩的坑

1. **不要只看 `/api/` 就以为是 JSON**  
   `/api/export` 可能是 Excel，`/api/preview` 可能是 PDF，`/api/page` 可能是 HTML。

2. **同一接口可能按 `Accept` 返回不同格式**
   ```http
   Accept: application/json
   Accept: text/html
   ```
   可能分别返回 JSON 或 HTML。

3. **JSONP 是 JS，不是 JSON**  
   ```text
   ?callback=abc
   → abc({"code":0})
   ```
   `Content-Type` 常是 `application/javascript`，有 JSONP 劫持/XSS 风险。

4. **下载接口不一定是 GET**  
   但 GET 更容易因 URL 泄露导致未授权下载，你之前也看到了。

5. **文件下载/预览接口可能藏 SSRF/XSS**
   - SVG 预览 → XSS
   - HTML 转 PDF → SSRF/本地文件读取
   - 远程图片抓取 → SSRF
   - 导出文件 → 越权/信息泄露

---

## 💡 一句话总结

**API 是“接口”，JSON 是“最常用的返回格式”；API 完全可以返回 HTML、文件、XML、二进制或流。挖洞时要以实际 `Content-Type`、响应体和业务为准：返回 HTML 重点看 XSS/解析差异，返回文件重点看越权下载/任意文件读取/SSRF/存储型 XSS，返回 JSON 重点看 IDOR/未授权/参数注入。**