#!/usr/bin/env python3
"""用法：在仓库根目录执行 python3 tests/versions_test.py"""
import hashlib, sys
sys.path.insert(0, ".github/scripts")
sys.dont_write_bytecode = True
from make_versions import build

old = [{"tag_name": f"1-{n}"} for n in range(109, 100, -1)]
got = build("o/r", "1-110", "26.12.22", "- x", {"25.12+_a.apk": b"abc"}, old, {e["tag_name"] for e in old} - {"1-108"}, "now")
assert [e["tag_name"] for e in got] == ["1-110", "1-109", "1-107", "1-106", "1-105", "1-104"], got
asset = got[0]["assets"][0]
assert asset["digest"] == "sha256:" + hashlib.sha256(b"abc").hexdigest()
assert asset["browser_download_url"] == "https://github.com/o/r/releases/download/1-110/25.12%2B_a.apk"
assert got[0]["min_xray"] == "26.12.22"
print("versions_test: 通过")
