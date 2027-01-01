---
title: Host 碰撞
published: 2026-12-25T14:00:00+08:00
description: Host 碰撞
tags:
  - 笔记
category: 笔记（网安）
draft: false
pinned: false
lang: zh-CN
author: Ynm
comment: true
---

先说明：这个词在安全圈不是标准术语，而是**国内渗透测试的俗称**，指**用“IP + 各种 Host 头”去撞 Nginx/Apache 的 vhost 配置，把本不该暴露的业务撞出来**。它不像 SQL 注入那样是代码 bug，本质是**配置残留 + 过度信任请求头**。

---

## 一、原理：一个 IP 后面藏着多个站

现代 Web 服务器大多“多域名共用一台”：

```text wrap
server {
    listen 80;
    server_name admin.internal.example.com;   # 内网管理后台
    ...
}
server {
    listen 80;
    server_name api.example.com;               # 对外 API
    ...
}
```

浏览器访问时会自动带 `Host: api.example.com`，Nginx 就按这个名字分发到对应站点。**问题来了**：

- 如果有一个 `server_name` 指向的是**内网域名 / 已下线的老域名 / 测试域名**
- 并且这台服务器对公网开放了 80/443
- 而 Nginx 的 **default_server**​ 没配拒绝规则，或者干脆是 catch-all

那么攻击者直接访问 IP `http://1.2.3.4`，把 HTTP 请求的 Host 头改成 `admin.internal.example.com`，Nginx 就会把请求转发到那个“隐藏”的站点上。**这就是 Host 碰撞**。

> 💡 一个著名的真实案例：17 岁少年用这招撞出了谷歌内部员工系统 `googleplex.com`、`login.corp.google.com`，拿了 1 万美金赏金。

---

## 二、什么时候会存在这个问题

|场景|说明|
|---|---|
|**DNS 记录已删，但 Nginx 配置没清**​|域名不再解析，但 server_name 还在，撞中就能访问|
|**内网/测试站点挂在公网反代后面**​|本来只允许内网 DNS 解析，反代端口却暴露在公网|
|**default_server 是 catch-all**​|任何未知 Host 都被转发到某个后端站点|
|**多租户 SaaS 用 Host 区分租户**​|Host 决定查哪个租户的数据|

---

## 三、怎么测（授权范围内）

### 1. 现象特征（先判断值不值得撞）

- 直接 `curl http://IP/` 返回 **400 / 403 / 404**，或者返回 **200 但页面是默认页 / 空白页**
- 目录扫描基本扫不出东西

这类 IP 值得尝试撞 Host。

### 2. 手工验证

```text wrap
# 先用随机 Host 试探默认行为
curl -s -D - http://1.2.3.4/ -H "Host: random-nope-12345.test"

# 用疑似内网域名撞
curl -s -D - http://1.2.3.4/ -H "Host: admin.internal.example.com"

# 或者直接用 resolve 指定
curl --resolve admin.internal.example.com:80:1.2.3.4 http://admin.internal.example.com/
```

**撞中的信号**：

- 状态码从 400/403 变成 **200**
- 响应体长度明显变化，出现后台登录页、证书系统页等
- `Set-Cookie` 下发了新的 session
- `Location` 跳转到了内部域名

### 3. 批量撞（用字典）

业内常用 `Hosts_scan`、`hostscan` 这类工具，逻辑是：

- `ip.txt`：目标公网 IP 列表
- `hosts.txt`：候选域名（子域爆破结果 + 常见内网命名习惯，如 `admin.xxx`、`internal.xxx`、`test.xxx`、`git.xxx`、`jenkins.xxx`、`oa.xxx`）
- 工具会把每个 IP × 每个 Host 组一遍，对比响应包大小/标题，找出异常响应

---

## 四、它和“Host 头攻击”是什么关系

严格来说，**Host 碰撞只是 Host 头这一类问题的一个分支**。更广义的 **Host 头攻击（Host Header Injection）**​ 还包括：

|攻击类型|利用方式|
|---|---|
|**密码重置投毒**​|应用用 Host 拼重置链接，攻击者把 Host 改成自己域名，受害者收到的邮件里点开的是攻击者链接，token 直接送到攻击者手里|
|**Web 缓存投毒**​|缓存键不含 Host，但响应里反射了 Host，投一次所有人都受影响|
|**访问控制绕过**​|后端把 `Host: localhost` 当“本地请求”放行|
|**路由型 SSRF**​|反代按 Host 决定后端，攻击者把 Host 改成 `192.168.x.x` 就能扫内网|
|**X-Forwarded-Host 绕过**​|校验了 Host 但没校验 XFH，很多框架优先信任 XFH|

**共同点**：都是**应用或代理过度信任了客户端可控的 Host 头**。Host 碰撞主要打反代配置层；Host 头注入主要打应用层逻辑。

---

## 五、防御（这一层比利用更值得记住）

### 1. 反代层：默认服务器要“拒绝”

Nginx：

```text wrap
# 兜底 server：任何未匹配到的 Host 一律拒绝
server {
    listen 80 default_server;
    listen 443 ssl default_server;
    server_name _;
    return 444;   # 直接断开，比 403 更狠
}

# 内网业务必须显式绑定且限制来源 IP
server {
    listen 80;
    server_name admin.internal.example.com;
    allow 10.0.0.0/8;
    allow 192.168.0.0/16;
    deny all;
}
```

### 2. 应用层：绝不信任 Host 头来做决策

- 密码重置链接、邮件里的绝对 URL → **从配置的 base_url 拼，不要从 request.host 拼**
- 权限判断 → 不要看 `Host == localhost` 就算本地请求
- Django 配 `ALLOWED_HOSTS`、Spring 配白名单、Rails 配 `hosts`，把 Host 校验框架自带的能力打开

### 3. 运维层：清理残留配置

- 域名下线时，**同步**删除 `server_name` 和转发规则
- 定期扫一遍 Nginx/Apache 配置，把内网域名、测试域名的 vhost 找出来
- 反代和后端服务之间走内网，公网 IP 上**只暴露真正对外的端口**

### 4. 缓存层

- 缓存键必须包含 Host，或者保证响应内容不被 Host 影响
- 否则就是缓存投毒的温床

---

## 六、和前面聊过的几个漏洞串一下

|漏洞|一句话定性|
|---|---|
|报错注入|让 SQL 报错吐数据|
|XXE|让 XML 解析器读文件|
|CORS 配置错误|把跨域读权限发给了坏人|
|**Host 碰撞 / Host 头注入**​|**把 Host 当身份/路由依据，结果被伪造**​|

共同点大家已经很熟了：**都不是技术本身有洞，而是配置错误或信任边界放错位置**。Host 碰撞尤其典型——它不需要你写一行有 bug 的代码，只要运维留了个废弃 vhost 就能被打穿。

---

需要我继续展开：

- **Host 头注入的密码重置投毒完整利用链**（怎么拿 token、撞到的内网后台怎么继续深入）
- **Nginx / Apache 反代的加固配置模板**（default_server + server_name 白名单写法）
- **批量撞 Host 的实战思路**（字典怎么构造、怎样减少误报）

> 提醒：Host 碰撞只适用于**自有资产自查、授权渗透、CTF 靶场**。对未授权目标做撞 Host 属于未授权访问，违法。