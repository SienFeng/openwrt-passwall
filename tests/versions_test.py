#!/usr/bin/env python3
"""用法：在仓库根目录执行 python3 tests/versions_test.py"""
import hashlib, io, json, os, re, subprocess, sys, tarfile, tempfile, zlib
sys.path.insert(0, ".github/scripts")
sys.dont_write_bytecode = True
from check_packages import check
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


# 按真实格式做的安装包
def ipk(package, version):
    def tar(name, data):
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w:gz") as t:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
        return out.getvalue()
    return tar("./control.tar.gz", tar("./control", f"Package: {package}\nVersion: {version}\nDepends: libc\n".encode()))


def apk(package, version):
    c = zlib.compressobj(wbits=-15)
    text = lambda s: bytes([len(s)]) + s.encode()
    return b"ADBd" + c.compress(b"ADB.pckg\x00" + text(package) + text(version) + b"\x00") + c.flush()


APP, I18N, I18N_TW = "luci-app-passwall", "luci-i18n-passwall-zh-cn", "luci-i18n-passwall-zh-tw"
for make, name in ((ipk, "{}_26.12.26-r101_all.ipk"), (apk, "{}-26.12.26-r101.apk")):
    def files(app="26.12.26-r101", i18n="26.12.26-r101", i18n_tw="26.12.26-r101"):
        return {name.format(package): make(package, version) for package, version in ((APP, app), (I18N, i18n), (I18N_TW, i18n_tw))}
    assert check("26.12.26-101", files()) == [], check("26.12.26-101", files())
    # 旧版 luci.mk 会丢掉修订号；多一位数字也不算一致
    for wrong in ("26.12.26", "26.12.26-r1", "26.12.26-r1011", "26.12.26-101"):
        assert len(check("26.12.26-101", files(app=wrong))) == 1, wrong
        assert len(check("26.12.26-101", files(i18n=wrong))) == 1, wrong
        assert len(check("26.12.26-101", files(i18n_tw=wrong))) == 1, wrong
    for missing in (APP, I18N, I18N_TW):
        assert len(check("26.12.26-101", {n: data for n, data in files().items() if n != name.format(missing)})) == 1, missing

# 源码里的修订号：比上游发布的 1 大，比本仓库发布的第一个（101）小，自行编译后仍能更新到正式发布
makefile = open("luci-app-passwall/Makefile", encoding="utf-8").read()
assert re.findall(r"^PKG_RELEASE:=(\d+)$", makefile, re.M) == ["100"]
# 发布脚本用同样的写法读取上游版本号，只能有一行
assert len(re.findall(r"^PKG_VERSION:=(.*)$", makefile, re.M)) == 1
print("versions_test: 通过")
