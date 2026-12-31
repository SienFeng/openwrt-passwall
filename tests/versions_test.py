#!/usr/bin/env python3
"""用法：在仓库根目录执行 python3 tests/versions_test.py"""
import hashlib, io, re, sys, tarfile, zlib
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


APP, I18N = "luci-app-passwall", "luci-i18n-passwall-zh-cn"
for make, name in ((ipk, "{}_26.12.26-r101_all.ipk"), (apk, "{}-26.12.26-r101.apk")):
    def files(app="26.12.26-r101", i18n="26.12.26-r101"):
        return {name.format(APP): make(APP, app), name.format(I18N): make(I18N, i18n)}
    assert check("26.12.26-101", files()) == [], check("26.12.26-101", files())
    # 旧版 luci.mk 会丢掉修订号；多一位数字也不算一致
    for wrong in ("26.12.26", "26.12.26-r1", "26.12.26-r1011", "26.12.26-101"):
        assert len(check("26.12.26-101", files(app=wrong))) == 1, wrong
        assert len(check("26.12.26-101", files(i18n=wrong))) == 1, wrong
    assert len(check("26.12.26-101", {name.format(APP): make(APP, "26.12.26-r101")})) == 1

# 源码里的修订号：比上游发布的 1 大，比本仓库发布的第一个（101）小，自行编译后仍能更新到正式发布
makefile = open("luci-app-passwall/Makefile", encoding="utf-8").read()
assert re.findall(r"^PKG_RELEASE:=(\d+)$", makefile, re.M) == ["100"]
# 发布脚本用同样的写法读取上游版本号，只能有一行
assert len(re.findall(r"^PKG_VERSION:=(.*)$", makefile, re.M)) == 1
print("versions_test: 通过")
