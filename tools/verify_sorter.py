"""Verify a Sorter x64 release offline. Python 3.11+ and cryptography."""
# SPDX-License-Identifier: 0BSD
# Permission to use, copy, modify, and/or distribute this software for any
# purpose with or without fee is hereby granted.
# THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
# OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
import argparse, hashlib, json, re
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

KEY = bytes.fromhex("4449fea5fbe08f23a168cef5681bcc72ea83611d3a0dec3fd157738d8b4ef564")

def unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("JSON 存在重复字段")
    return dict(pairs)

def verify(version, folder):
    v = version.removeprefix("v")
    if not re.fullmatch(r"(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){2}", v):
        raise ValueError("请指定准确版本，例如 v2.2.7")
    with (folder / "Sorter-update.json").open("rb") as f:
        raw = f.read(32769)
    if len(raw) > 32768:
        raise ValueError("清单过大")
    m = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    if type(m) is not dict or set(m) != {"version","file","notes","sha256","size","signature"}:
        raise ValueError("清单结构错误")
    name = f"Sorter-Setup-{v}-x64.exe"
    if m["version"] != v or m["file"] != name:
        raise ValueError("版本或文件名不一致")
    if type(m["size"]) is not int or not 0 < m["size"] <= 512 * 1024**2:
        raise ValueError("文件大小字段错误")
    if not isinstance(m["notes"], str) or not 1 <= len(m["notes"]) <= 2500:
        raise ValueError("更新说明字段错误")
    sig = m.pop("signature")
    if not re.fullmatch("[0-9a-f]{64}", m["sha256"]) or not re.fullmatch("[0-9a-fA-F]{128}", sig):
        raise ValueError("哈希或签名编码错误")
    body = json.dumps(m, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    payload = b"Sorter.update.x64.v1\n" + body.encode("utf-8")
    Ed25519PublicKey.from_public_bytes(KEY).verify(bytes.fromhex(sig), payload)
    path = folder / name
    if path.is_symlink() or not path.is_file() or path.stat().st_size != m["size"]:
        raise ValueError("安装包缺失、为符号链接或大小不符")
    with path.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    if digest != m["sha256"]:
        raise ValueError("安装包 SHA-256 不匹配")
    print("验证通过", name)
    print("SHA-256", digest)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version", help="预期版本，例如 v2.2.7")
    parser.add_argument("folder", type=Path, nargs="?", default=Path("."))
    args = parser.parse_args()
    try:
        verify(args.version, args.folder)
    except InvalidSignature:
        raise SystemExit("验证失败：Ed25519 签名不匹配")
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        raise SystemExit(f"验证失败：{exc}")
