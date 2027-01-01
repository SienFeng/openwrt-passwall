#!/usr/bin/env python3
"""核对编译出的安装包：主程序、简体和繁体语言包各一个，包内记录的版本与发布版本一致。

版本不一致时，路由器装上后会误报更新失败。用法：check_packages.py 版本 安装包...
"""
import io, os, sys, tarfile, zlib

PACKAGES = ("luci-app-passwall", "luci-i18n-passwall-zh-cn", "luci-i18n-passwall-zh-tw")


def has_version(name, data, package, version):
    """安装包内记录的包名和版本是否正是 package 和 version"""
    if name.endswith(".apk"):
        if data[:4] != b"ADBd":
            raise ValueError(f"{name}：不认识的 apk 格式")
        raw = zlib.decompress(data[4:], -15)
        # 字符串以一个字节的长度开头，带上长度就不会只匹配到一部分
        return all(bytes([len(s)]) + s.encode() in raw for s in (package, version))
    with tarfile.open(fileobj=io.BytesIO(data)) as outer:
        with tarfile.open(fileobj=outer.extractfile("./control.tar.gz")) as control:
            lines = control.extractfile("./control").read().decode().splitlines()
    return f"Package: {package}" in lines and f"Version: {version}" in lines


def check(version, files):
    """返回问题列表；files 为文件名到内容的映射"""
    # 发布版本 27.01.01-001 在安装包内写作 27.01.01-r001
    version = version.replace("-", "-r")
    errors = []
    for package in PACKAGES:
        found = [name for name in files if package in name]
        if len(found) != 1:
            errors.append(f"{package} 应为 1 个，实际 {found}")
        errors += [f"{name}：包内版本不是 {version}" for name in found if not has_version(name, files[name], package, version)]
    return errors


def main():
    files = {}
    for path in sys.argv[2:]:
        with open(path, "rb") as f:
            files[os.path.basename(path)] = f.read()
    errors = check(sys.argv[1], files)
    if errors:
        sys.exit("\n".join(errors))


if __name__ == "__main__":
    main()
