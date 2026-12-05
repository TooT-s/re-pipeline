# -*- coding: utf-8 -*-
# 注入 db（ida_domain Database 对象），自己设 payload
rows = []
for fa in db.functions.get_all():
    rows.append({"name": str(fa.name), "ea": hex(fa.start_ea)})
    if len(rows) >= 3:
        break
payload = {"probe": "ok", "first3": rows,
           "has_domain_api": hasattr(db, "flowchart_placeholder") or hasattr(db.functions, "get_flowchart")}
