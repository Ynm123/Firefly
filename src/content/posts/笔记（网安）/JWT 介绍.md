---
title: JWT 介绍
published: 2026-12-26T10:00:00+08:00
description: JWT 介绍
tags:
  - 笔记
category: 笔记（网安）
draft: false
pinned: false
lang: zh-CN
author: Ynm
comment: true
---


**JWT（JSON Web Token）** 是一种用于在客户端和服务器之间传递身份/权限信息的开放标准（RFC 7519）。在前后端分离、小程序、API 接口里非常常见，通常放在请求头：

```http wrap
Authorization: Bearer eyJhbGciOiJIUzI1NiIs...
```

它的特点是：**自包含、无状态、可签名防篡改，但默认只是编码不是加密。**


### 一、JWT 的结构

由**三段**组成，用 `.` 分隔：

```text wrap
Header.Payload.Signature
```

#### 1. Header（头部）
声明类型和签名算法，例如：

```json wrap
{"alg":"HS256","typ":"JWT"}
```

常见算法：
- `HS256`：HMAC + SHA256，对称密钥
- `RS256`：RSA 非对称签名
- `ES256`：ECDSA
- `none`：无签名（危险，正常绝不能用）

#### 2. Payload（载荷/数据）
存放声明，例如：

```json wrap
{
  "sub": "1001",
  "userId": 1001,
  "role": "user",
  "exp": 1735689600,
  "iat": 1735603200
}
```

常见字段：
- `iss`：签发者
- `sub`：主体，常是用户ID
- `aud`：接收方
- `exp`：过期时间
- `nbf`：生效时间
- `iat`：签发时间
- `jti`：唯一ID
- 自定义：`userId`、`openid`、`role`、`tenantId`、`isAdmin`

⚠️ **Payload 只是 Base64URL 编码，不是加密**。任何人拿到 JWT 都能解码看到内容。

#### 3. Signature（签名）
服务端用密钥对 `Header + Payload` 计算签名：

```text wrap
HMACSHA256(
  base64UrlEncode(header) + "." + base64UrlEncode(payload),
  secret
)
```

作用：防止客户端篡改 Header/Payload。改任何一位，签名就对不上，服务端验签失败。



### 二、JWT 怎么工作？

```text wrap
1. 用户登录 → 服务器验证账号密码
2. 服务器签发 JWT 返回给客户端
3. 客户端保存（localStorage / Cookie / 小程序 storage）
4. 之后请求带 Authorization: Bearer <JWT>
5. 服务器验签、检查 exp，解析出 userId/role
6. 根据身份处理业务，无需查 session 表
```

和传统 Session 区别：

| 对比 | Session | JWT |
| :--- | :--- | :--- |
| 状态存哪 | 服务端 | 客户端携带，服务端无状态 |
| 扩展性 | 多节点需共享 session | 天然适合分布式 |
| 注销/失效 | 删 session 即可 | 无状态，签发后难立即失效 |
| 安全性 | Cookie 可加 HttpOnly | 存 localStorage 易被 XSS 读；放 Cookie 有 CSRF/跨域问题 |


### 三、安全测试重点（结合你挖 SRC）

#### 1. 先解码看内容
用 jwt.io、Burp JWT Editor、或脚本：

```bash wrap
echo 'eyJ...' | cut -d. -f2 | base64 -d
```

看 Payload 里有没有：
- `userId`、`role`、`isAdmin`、`tenantId`
- `exp` 是否检查
- 敏感信息泄露（手机号、openid、邮箱、内部字段）

#### 2. 篡改 Payload 测试越权/IDOR
把 `userId` 改大/改小、`role` 改 `admin`，重新发请求：
- 若后端验签严格 → 应该 401
- 若后端根本没验签，或只解码取字段 → 直接越权成功

#### 3. 弱密钥爆破（HS256）
如果算法是 HS256，签名密钥弱，可以用 hashcat / jwt_tool 爆破：

```bash wrap
jwt_tool <JWT> -C -d /path/wordlist.txt
```

常见弱密钥：`secret`、`123456`、`jwt_secret`、`changeme`、项目名等。  
爆破成功后即可用该密钥自己签发任意用户/管理员 token。

#### 4. `alg: none` 攻击
把 Header 改成：

```json wrap
{"alg":"none","typ":"JWT"}
```

去掉签名，部分老旧/错误实现会直接接受。测试：

```text wrap
Header.Payload.
```

#### 5. 算法混淆（RS256 → HS256）
如果服务端用 RS256，但验证逻辑没固定算法，可能把 `alg` 改 `HS256`，用**公钥**作为 HMAC 密钥签名，服务端错误地用公钥验 HMAC，导致伪造。

#### 6. `kid` 注入
Header 里 `kid` 用来指定密钥文件/ID：

```json wrap
{"kid":"../../../../dev/null","alg":"HS256"}
```

可能造成：
- 路径穿越
- SQL 注入
- 命令注入
- 让服务端用空密钥/可控文件验签

#### 7. `jku` / `x5u` / `jwk` 注入
Header 里指定远程公钥地址，若服务端信任，可指向攻击者控制的 JWKS，从而用自己私钥签发的 token 验签通过。

#### 8. 过期与撤销问题
- `exp` 不校验或校验不严
- 注销/改密码后旧 token 仍有效
- 重放攻击
- refresh token 逻辑缺陷

#### 9. 密钥泄露
在小程序反编译、`chunk.js`、GitHub、配置接口里搜：

```text wrap
jwt
secret
jwt_secret
signingKey
privateKey
Authorization
Bearer
```

你之前看的 `chunk.js` 里如果硬编码 HS256 secret，就是高危。

#### 10. 存储位置问题
- 放 `localStorage` → XSS 可直接偷
- 放 Cookie → 看 HttpOnly、SameSite、CSRF
- 放 URL 参数 → Referer/日志泄露


### 常用工具

- **jwt.io**：在线解码/编辑（注意别贴真实生产 token）
- **Burp JWT Editor**：改 Header/Payload、重签、爆破
- **jwt_tool**：综合测试（none、弱密钥、kid、jku、篡改）
- **hashcat**：HS256 弱密钥爆破
- **Python PyJWT**：本地构造/验证测试 token


### 和微信小程序三要素的区别

你之前看过 `session_key + encryptedData + iv`：
- 那套是**微信官方 AES 加密用户敏感数据**，解密得到手机号。
- JWT 是你自己业务后端签发的**身份令牌**，Payload 默认明文可见，靠签名防篡改。
- JWT 泄露 = 别人可冒充你的登录态；`session_key` 泄露 = 可伪造加密手机号导致任意账号登录。
- 两者都可能造成越权/任意登录，但层级不同。


### 测试合规提醒

- 只在授权 SRC/靶场测试。
- 用你自己测试账号的 token 修改字段验证即可，证明能访问自己另一角色或测试数据即可，不要伪造真实用户、批量遍历。
- 报告里 token、密钥、手机号都要脱敏。
- 发现弱密钥/密钥泄露，验证后提醒厂商轮换密钥、让旧 token 失效。

**一句话：JWT = Header.Payload.Signature，Payload 只是 Base64URL 明文，安全全靠签名；测试重点看是否验签、算法是否可篡改、密钥是否弱/泄露、Payload 权限字段能否越权、过期和注销是否有效。**