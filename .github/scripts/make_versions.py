#!/usr/bin/env python3
"""生成 versions.json：新版本在前，其后是仍然存在的旧版本，最多 6 个。

用法：make_versions.py 仓库 版本 Xray最低版本 说明文件 安装包目录 旧清单 现存标签文件 输出文件
"""
import datetime, hashlib, json, os, sys

KEEP = 6


def build(repo, version, min_xray, notes, files, old, tags, now):
    base = f"https://github.com/{repo}/releases"
    assets = [{
        "name": name, "size": len(data),
        "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
        "browser_download_url": f"{base}/download/{version}/{name.replace('+', '%2B')}",
    } for name, data in sorted(files.items())]
    entry = {"tag_name": version, "html_url": f"{base}/tag/{version}", "published_at": now,
             "min_xray": min_xray, "body": notes, "assets": assets}
    return [entry] + [e for e in old if e["tag_name"] in tags and e["tag_name"] != version][:KEEP - 1]


def main():
    repo, version, min_xray, notes, folder, old, tags, out = sys.argv[1:]
    files = {}
    for name in os.listdir(folder):
        with open(os.path.join(folder, name), "rb") as f:
            files[name] = f.read()
    if len(files) != 9:
        sys.exit(f"安装包应为 9 个，实际 {len(files)} 个：{sorted(files)}")
    with open(notes, encoding="utf-8") as f:
        text = f.read()
    with open(old, encoding="utf-8") as f:
        previous = json.load(f)
    with open(tags, encoding="utf-8") as f:
        existing = set(f.read().split())
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(build(repo, version, min_xray, text, files, previous, existing, now), f, ensure_ascii=False)


if __name__ == "__main__":
    main()
