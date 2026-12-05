# -*- coding: utf-8 -*-
"""IDA API 面清点: 通过 ida-mcp 的 execute_python 直接问 ida_domain。"""
import json, sys, io
sys.path.insert(0, r"ops")
import ida_domain_probe  # noqa  (不存在则跳过)
