---
title: MySQL UDF提权
published: 2026-12-26T09:00:00+08:00
description: MySQL UDF提权
tags:
  - 笔记
category: 笔记（网安）
draft: false
pinned: false
lang: zh-CN
author: Ynm
comment: true
---
MySQL UDF（User-Defined Function，用户自定义函数）提权，是一种将**数据库权限**提升为**操作系统权限**的技术。它在你之前了解的SQL注入写Webshell之外，提供了另一条达到RCE（远程命令执行）的路径。

### 🎯 核心原理：给数据库“植入”新功能

UDF是MySQL的一个拓展接口，允许用户通过C/C++编写的动态链接库（Windows下是`.dll`，Linux下是`.so`）来为数据库添加自定义函数。提权的核心逻辑是：**攻击者编写一个能执行系统命令的恶意UDF库文件，将其上传到MySQL服务器，并在数据库中注册这个函数。之后，通过SQL语句调用该函数，命令就会以MySQL服务进程的权限在服务器上执行**。

### ⚙️ 成功的必要条件

要完成UDF提权，以下几个条件必须同时满足：

1.  **高权限数据库账户**：当前MySQL用户需要拥有 **`FILE`** 权限（用于写入文件）和 **`CREATE FUNCTION`** 权限（用于注册函数）。
2.  **`secure_file_priv` 配置允许**：该变量控制文件导入导出的路径。要成功写入UDF库文件，它的值**必须为空字符串 `""`**。如果为`NULL`（禁止）或一个具体路径（限制目录），都无法将文件写入到MySQL的插件目录。
3.  **知晓 `plugin_dir` 路径且可写**：必须知道MySQL存放插件的绝对路径（可通过 `SHOW VARIABLES LIKE 'plugin_dir';` 获取），并且MySQL服务进程对该目录有**写入权限**。这是提权成功的关键，在现代Linux系统中，由于权限控制严格，`mysqld`账户通常无法写入该目录，因此成功率低于Windows。

### 🖥️ Windows 与 Linux 的关键差异

两者的核心区别在于UDF库文件放置的路径和面临的系统限制：

*   **Windows**：路径通常是MySQL安装目录下的 `lib\plugin`（例如 `C:\Program Files\MySQL\MySQL Server X.X\lib\plugin`）。如果该目录不存在，有时可以尝试利用NTFS的ADS（交换数据流）特性来创建目录，但这种方法可能不稳定或已被修复。
*   **Linux**：路径通常是 `/usr/lib/mysql/plugin/` 或 `/usr/lib64/mysql/plugin/`。由于文件系统权限（ACL）和AppArmor/SELinux等安全机制的限制，写入难度通常更大。

### 🛠️ 标准利用流程

以获取一个具备执行命令功能的UDF库（如 `lib_mysqludf_sys`，其包含 `sys_exec` 和 `sys_eval` 函数）为例，流程如下：

1.  **确认环境**：查询 `secure_file_priv` 和 `plugin_dir` 的值，并确认当前用户权限。
2.  **准备UDF库**：使用 sqlmap 或 Metasploit 自带的UDF库文件（可能需要先用 `cloak.py` 解码），或自行编译。
3.  **写入UDF库**：将UDF库文件的二进制内容（通常以十六进制形式）通过 `SELECT ... INTO DUMPFILE` 语句写入到 `plugin_dir` 目录中。
    ```sql wrap
    SELECT unhex('7F454C46...') INTO DUMPFILE '/usr/lib/mysql/plugin/udf.so';
    ```
4.  **创建函数**：在数据库中注册这个库里的函数。
    ```sql wrap
    CREATE FUNCTION sys_eval RETURNS STRING SONAME 'udf.so';
    ```
5.  **执行命令**：调用注册好的函数来执行系统命令。
    ```sql wrap
    SELECT sys_eval('whoami');
    ```
6.  **清理痕迹**：完成测试后，删除创建的函数和文件，恢复原状。
    ```sql wrap
    DROP FUNCTION sys_eval;
    ```

### 🤖 sqlmap 自动化

`sqlmap` 的 `--os-shell` 参数可以自动化完成上述UDF提权流程。其内置的UDF库文件默认经过异或编码，以防被杀毒软件查杀，`sqlmap` 在利用时会自动处理解码。
```bash wrap
sqlmap -u "http://target.com/vuln.php?id=1" --os-shell
```
或者，在获取数据库连接信息后，也可以直接连接进行利用：
```bash wrap
sqlmap -d "mysql://root:PASSWORD@TARGET:3306/mysql" --os-shell
```

### 🛡️ 防御与修复建议

针对UDF提权，可以从以下几个层面进行防御：

*   **最小权限原则**：**严禁**Web应用使用`root`等高权限账户连接数据库。仅为应用账户授予业务必需的最小权限，并**严格限制 `FILE` 和 `CREATE FUNCTION` 权限的授予**。
*   **配置 `secure_file_priv`**：将其设置为**一个指定的、非插件目录的路径**，或直接设置为 **`NULL`** 以彻底禁止文件导入导出操作，这是最有效的防御措施之一。
*   **限制目录写入权限**：确保MySQL的`plugin_dir`目录对`mysqld`进程账户**不可写**，从文件系统层面阻断UDF库的写入。
*   **以低权限运行MySQL**：避免以`root`或`SYSTEM`等高权限账户运行MySQL服务。这样即便UDF提权成功，攻击者获得的也只是低权限账户的Shell。
*   **网络隔离**：通过防火墙策略，限制只有受信任的应用服务器才能访问数据库的3306端口，减少攻击面。