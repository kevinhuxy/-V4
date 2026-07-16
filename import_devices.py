import pandas as pd
import json

def safe_str(value):
    if pd.isna(value):
        return ""
    return str(value).strip()

df = pd.read_csv("devices.csv", encoding="utf-8-sig")

devices = []

for index, row in df.iterrows():
    device = {
        "id": index + 1,
        "name": safe_str(row["name"]),
        "type": safe_str(row["type"]),
        "ip": safe_str(row["ip"]),
        "level1": safe_str(row["level1"]),
        "level2": safe_str(row["level2"]),
        "level3": safe_str(row["level3"]),
        "parent_switch": safe_str(row["parent_switch"]),
        "enabled": safe_str(row["enabled"]) or "1",
        "remark": safe_str(row["remark"])
    }

    devices.append(device)

with open("devices.json", "w", encoding="utf-8") as f:
    json.dump(devices, f, ensure_ascii=False, indent=4)

print("导入成功")