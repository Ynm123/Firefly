---
title: JSONP 劫持
published: 2026-12-26T11:00:00+08:00
description: JSONP 劫持
tags:
  - 笔记
category: 笔记（网安）
draft: false
pinned: false
lang: zh-CN
author: Ynm
comment: true
---

**JSONP** 全称 **JSON with Padding**，是早期为了解决浏览器**跨域读取数据**而流行的一种“土办法”。它利用 `<script>` 标签不受同源策略限制的特性，让服务端把 JSON 数据包在一个回调函数里返回，浏览器加载脚本时自动执行这个函数，从而把数据交给页面。


## 🎯 一、JSONP 的基本原理

正常 `fetch/XHR` 跨域请求会受同源策略限制，但 `<script src="...">` 可以跨域加载任意 JS 并执行。

比如你请求：

```html wrap
<script src="https://api.example.com/user?callback=handleUser"></script>
```

服务端如果支持 JSONP，会返回：

```javascript wrap
handleUser({"id":1001,"name":"test","phone":"138****0000"})
```

浏览器把它当 JS 执行，调用你页面里预先定义的 `handleUser` 函数：

```javascript wrap
function handleUser(data) {
  console.log(data);
}
```

这样你的页面就拿到了跨域数据。

### 关键点
- 只能 **GET**，因为 `<script>` 标签发的是 GET 请求。
- 服务端必须支持回调参数，并把 JSON 用 `callback(...)` 包起来。
- 回调参数名由服务端约定，常见的有：

```text wrap
cb
callback
jsoncb
jsonpcb
jQuery
jsoncallback
jsonpcallback
jsoncall
jsonpcall
```



## ⚔️ 二、JSONP 劫持是什么？

**JSONP 劫持**（JSONP Hijacking）是指：攻击者在自己的恶意页面里，用 `<script>` 标签去请求目标站点的 JSONP 接口，并自定义回调函数，从而**跨域读取目标接口返回的数据**。

概念示例：

```html wrap
<script>
function steal(data) {
  // 这里能拿到目标接口返回的数据
  console.log(data);
}
</script>
<script src="https://target.com/api/user?callback=steal"></script>
```

如果目标接口：
1. 支持 JSONP；
2. 返回敏感数据；
3. 不校验 Referer/Origin；
4. 登录态 Cookie 会随跨站请求携带（或接口本身未授权也能返回数据）；

那么攻击者页面就能读到数据，形成**跨域敏感信息泄露**。



## 🆚 三、和 CORS 的区别

| 维度 | JSONP | CORS |
| :--- | :--- | :--- |
| 原理 | `<script>` 跨域加载并执行回调 | 浏览器 XHR/fetch 跨域，服务端返回 CORS 头 |
| 请求方法 | 只能 GET | 支持 GET/POST/PUT/DELETE 等 |
| 数据读取方式 | 通过全局回调函数接收 | 直接读响应体 |
| 服务端要求 | 必须支持 `callback` 参数并包裹 JSON | 返回 `Access-Control-Allow-Origin` 等头 |
| 现代地位 | 老方案，逐渐被 CORS 替代 | 主流 |



## 🧩 四、JSONP 劫持常见测试点

### 1. 找 JSONP 接口
抓包/看 JS 里搜：
```text wrap
callback=
cb=
jsoncallback=
jsonp=
jQuery=
```

截图列出的就是常见回调参数名。

### 2. 改回调参数看响应
把：
```http wrap
GET /api/user?callback=abc
```
改成：
```http wrap
GET /api/user?callback=test123
```
看返回是否变成：
```javascript wrap
test123({...})
```
如果原样包裹，说明支持 JSONP。

### 3. 看返回数据是否敏感
重点看接口返回：
- 手机号、身份证、邮箱、地址
- 订单、支付信息
- token、session、内部 ID
- 用户资料、企业数据

如果只是公开数据，危害低。

### 4. 看是否需要登录态
- 不带 Cookie 请求，如果仍返回敏感数据 → 未授权 + JSONP 泄露，危害更高。
- 带 Cookie 才返回 → 看跨站时 Cookie 是否携带：
  - `SameSite=None; Secure` 才可能跨站带；
  - 默认 `Lax` 时，`<script>` 跨站 GET 通常不带 Cookie，劫持容易失败；
  - 同站子域场景可能仍可利用。

### 5. 看 Referer/Origin 校验
尝试从不同来源/空 Referer 请求，看是否被拦。

### 6. 回调参数本身可注入？
如果服务端对 `callback` 值不做校验，可能出现 **JSONP XSS**：

```http wrap
?callback=alert(1)//
```

返回：
```javascript wrap
alert(1)//({"code":0})
```

如果响应 `Content-Type` 是 `application/javascript` 且浏览器直接加载，可能执行 JS。  
不过现代浏览器和站点常有校验，实际要验证。



## ⚠️ 五、为什么截图说“频率低”？

JSONP 劫持现在确实不如以前常见，原因有：

1. **CORS 替代**：新项目大多用 CORS，不再支持 JSONP。
2. **接口只返回公开数据**：很多 JSONP 是老接口，数据不敏感，SRC 判低危/忽略。
3. **SameSite Cookie 限制**：现代浏览器默认 `SameSite=Lax`，跨站 `<script>` GET 不一定带登录 Cookie，劫持读不到登录数据。
4. **Referer/Origin/Token 校验**：部分接口会校验来源或要求 token。
5. **回调参数白名单**：只允许字母数字/固定函数名，不能自定义或注入。
6. **SRC 审核严格**：单纯“能改 callback”但读不到敏感数据，通常不算有效漏洞。

所以它常被归为低频率、低危信息泄露类；但一旦能稳定跨域读取**登录用户的敏感数据**，就是实打实的中高危。



## 🛡️ 六、防御建议

- 敏感接口不要使用 JSONP，改用 CORS + 严格来源白名单 + 鉴权。
- 校验 `Referer`/`Origin`，限制可调用来源。
- `callback` 参数严格白名单/正则校验，只允许合法函数名。
- Cookie 设置 `SameSite=Lax/Strict`、`HttpOnly`、`Secure`。
- 接口返回数据最小化、脱敏。
- 对 JSONP 响应设置 `Content-Type: application/javascript` 并避免用户可控回调注入。


**一句话：JSONP 是利用 `<script>` 跨域执行回调的老式跨域方案；JSONP 劫持就是攻击者自定义回调函数，通过 `<script src="目标接口?callback=steal">` 跨域读取接口数据。频率低是因为 CORS 替代、SameSite 限制、公开数据多、审核严格；但读到登录用户敏感数据时仍是有效的高危信息泄露。**