# Sorter Windows x64 更新签名

从 v2.2.6 起，Sorter 在应用内使用 Ed25519 验证更新清单，再核对安装包。也可以在首次安装前独立验证，无需运行 Sorter。此机制不提供 Windows Authenticode 发布者身份验证，也不保证文件没有漏洞。

## 固定公钥

Ed25519 原始公钥（32 字节，十六进制）

```text
4449fea5fbe08f23a168cef5681bcc72ea83611d3a0dec3fd157738d8b4ef564
```

指纹（对上述十六进制解码后的 32 字节计算 SHA-256，结果以小写十六进制表示）

```text
8455b6ea880e60e502dad3bab6d61533a6f9a48217b2a4e0a65a3fce16b5e901
```

请用此前可信副本或独立可信渠道核对公钥与验证脚本。若从同一受损账户取得密钥、脚本和安装包，攻击者可能同时替换三者。请勿仅依据同一 Release 中的指纹建立首次信任。

## 验证步骤

1. 从[正式发布页](https://github.com/Baijiane/Sorter/releases)下载同一版本的 EXE 和 `Sorter-update.json`，保留文件名。将[验证脚本](../tools/verify_sorter.py)保存为 `verify_sorter.py`。请使用单独的干净目录，避免混入其他可执行文件或 Python 模块。
2. 准备 Python 3.11 或更高版本，在该目录打开 PowerShell。安装依赖需要联网，验签本身可离线完成。以下示例使用 v2.2.7，其他版本请明确填写预期版本。
   
```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -I -m pip install cryptography
.\.venv\Scripts\python.exe -I .\verify_sorter.py v2.2.7 .
```

3. 脚本只读取文件，不执行安装包。看到“验证通过”且退出码为 0 才表示签名、预期版本、文件名、字节数及 SHA-256 全部吻合。验证失败请停止安装。脚本不判断某版本是否最新或已撤回。

## v1 签名输入的精确定义

- 发布清单为 UTF-8 JSON 对象，不带 BOM，最大 32,768 字节。字段恰为 `file`、`notes`、`sha256`、`size`、`version`、`signature`。独立脚本拒绝重复键。发布工具输出的签名为 64 字节的十六进制表示，共 128 个字符。
- 先解析 JSON，取出并移除顶层 `signature`。剩余五个键按上面列出的顺序排列。仅 `size` 是十进制正整数，最大 536,870,912 字节。其余值为字符串。`version` 为不含 v 的三段版本号，每段 0 或不带前导零的 1 至 6 位 ASCII 数字。`file` 为 `Sorter-Setup-<version>-x64.exe`，`sha256` 为安装包完整字节的 64 位小写十六进制 SHA-256，`notes` 含 1 至 2500 个 Unicode 码点。
- 将剩余对象按下方 Python 规则序列化。键值间使用冒号，成员间使用逗号，均不加空白。保留非 ASCII 字符，不做 Unicode 归一化或换行替换。引号、反斜杠、控制字符按 Python JSON 编码规则转义，正斜杠不转义。输出为 UTF-8，无 BOM、无末尾换行。
- 在 JSON 字节前加固定前缀。前缀为 ASCII 文本 `Sorter.update.x64.v1` 后接一个 LF（0x0A），合计 21 字节，十六进制为 `536f727465722e7570646174652e7836342e76310a`。
- 使用标准 Ed25519 直接签署拼接后的字节，不做额外预哈希，不使用 Ed25519ph。清单的外层缩进和键顺序不影响验证，字符串内的空格和换行会影响签名。

```python
import json

def signing_input(raw):
    obj = json.loads(raw.decode("utf-8"))
    signature = bytes.fromhex(obj.pop("signature"))
    body = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return b"Sorter.update.x64.v1\n" + body.encode("utf-8"), signature
```

### v2.2.7 测试向量

使用 [v2.2.7 的原始清单](https://github.com/Baijiane/Sorter/releases/download/v2.2.7/Sorter-update.json) 复核以下结果。签名输入摘要只供调试。

| 检查项 | 预期值 |
| --- | --- |
| 签名输入长度（含前缀） | 393 字节 |
| 签名输入 SHA-256 | `9d478778555a9f04705e55734a1537da7929053e9b9f658728720401068acdd2` |
| 安装包长度 | 48,793,672 字节 |
| 安装包 SHA-256 | `d8da6766a25ad45aec04b166d168a6135fbcd1c356fc8f32c9ab3f40cfda190b` |

## 私钥保管、轮换与应急

**当前保护方式。** 发布助手在本机签名，使用 Windows 当前用户的 DPAPI 保护本机私钥副本。安装包和仓库不需要私钥。支持使用独立密码生成离线备份，采用 scrypt 派生密钥和 AES-256-GCM 加密。备份介质应断开连接、与密码分开保管并定期验证恢复能力。当前方式仍依赖签名账户及设备安全，不能视为完全隔离的离线签名。

**计划轮换。** 旧密钥仍可信时，在可信环境生成新密钥并备份，提前通过独立渠道公布新指纹和生效版本。先用旧密钥签发内置新公钥的过渡版，提供明确的分步升级与手动验证说明。验证过渡版能接受新密钥、拒绝旧密钥后，再切换发布密钥并停用旧密钥。当前客户端固定单个公钥，只检查最新发布；错过过渡版的用户需手动验证并安装过渡版或新版。尚无自动轮换或远程吊销机制。

**疑似泄露。** 立即暂停签发，通知用户暂停安装和应用内升级。隔离签名设备，检查发布历史、账户会话、访问令牌与自动化权限，保留证据并隔离可疑附件。通过独立可信渠道公告受影响版本、可信哈希及新公钥指纹，在干净环境重建并重新分发。不能仅凭可疑旧密钥签署的声明信任新密钥。已安装客户端不会自动撤销对旧密钥的信任，需要用户在独立核验后手动更新。

如发现异常，请按[安全政策](../SECURITY.md)私下报告。
