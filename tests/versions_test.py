#!/usr/bin/env python3
"""用法：在仓库根目录执行 python3 tests/versions_test.py"""
import hashlib, json, os, subprocess, sys, tempfile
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

# 三种系统各有主程序、简体和繁体语言包，缺一个就不发布
names = [f"{system}_{package}_1-110.pkg" for system in ("22.03-", "23.05-24.10", "25.12+")
         for package in ("luci-app-passwall", "luci-i18n-passwall-zh-cn", "luci-i18n-passwall-zh-tw")]


def release(names):
    with tempfile.TemporaryDirectory() as folder:
        path = lambda name: os.path.join(folder, name)
        os.mkdir(path("packages"))
        for name, text in {"notes": "- x", "old": "[]", "tags": "", **{f"packages/{n}": n for n in names}}.items():
            with open(path(name), "w") as f:
                f.write(text)
        done = subprocess.run([sys.executable, ".github/scripts/make_versions.py", "o/r", "1-110", "26.12.22", *map(path, ("notes", "packages", "old", "tags", "out"))], capture_output=True)
        if done.returncode:
            return None
        with open(path("out"), encoding="utf-8") as f:
            return [asset["name"] for asset in json.load(f)[0]["assets"]]


assert release(names) == sorted(names), release(names)
assert release(names[:-1]) is None
print("versions_test: 通过")
