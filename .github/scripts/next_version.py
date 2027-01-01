#!/usr/bin/env python3
"""算出这次发布的版本号：年.月.日-当天第几个，例如 27.01.01-001。

用法：next_version.py 日期 < 现有标签列表。只认这种写法的标签，上游的标签（如 26.12.26-1）不算。
"""
import re, sys


def next_version(date, tags):
    if not re.fullmatch(r"\d\d\.\d\d\.\d\d", date):
        raise ValueError(f"日期应为 年.月.日：{date}")
    # 位数固定，按文字比较就是按先后比较
    latest = max((t for t in tags if re.fullmatch(r"\d\d\.\d\d\.\d\d-\d{3}", t)), default="")
    number = 1
    # 提交日期比上一个版本还早时沿用上一个版本的日期，否则路由器会把新版本当成旧版本
    if latest and latest[:8] >= date:
        date, number = latest[:8], int(latest[9:]) + 1
    if number > 999:
        raise ValueError(f"{date} 的编号已用完")
    return f"{date}-{number:03d}"


if __name__ == "__main__":
    print(next_version(sys.argv[1], sys.stdin.read().split()))
