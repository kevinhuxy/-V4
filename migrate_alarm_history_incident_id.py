#!/usr/bin/env python3
import csv
import hashlib
import json
import os
import re
import shutil
import sys
import time


HISTORY_FILE = "alarm_history.csv"
DEVICES_FILE = "devices.json"
ERROR_FILE = "alarm_history_migration_errors.csv"
BACKUP_DIR = "backups"
TIME_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
INTERNAL_ID_PATTERN = re.compile(r"^(inc|evt|def|alarm)_")
DEVICE_TYPE_VALUES = {"camera", "rtu", "plc", "switch", "server"}
VALID_LEVELS = {"严重", "较重", "一般"}

HISTORY_FIELDS = [
    "alarm_id",
    "incident_id",
    "device",
    "area",
    "device_type",
    "type",
    "level",
    "message",
    "start_time",
    "recover_time",
    "duration_seconds",
    "status",
    "acknowledged",
    "ack_time",
    "ack_user",
    "assigned_time",
    "assigned_user",
    "handling_status",
    "handled_time",
    "handled_user",
    "fault_reason",
    "action_taken",
    "review_time",
    "review_user",
    "review_result",
    "remark",
]

LEGACY_HISTORY_FIELDS = [
    field for field in HISTORY_FIELDS
    if field != "incident_id"
]


def stable_incident_id(alarm_id, first_start_time):
    digest = hashlib.sha1(
        f"{alarm_id or ''}|{first_start_time or ''}".encode("utf-8")
    ).hexdigest()[:16]
    return f"inc_{digest}"


def load_device_names(path=DEVICES_FILE):
    try:
        with open(path, "r", encoding="utf-8") as file:
            devices = json.load(file)
    except (OSError, UnicodeError, json.JSONDecodeError, TypeError):
        return set()

    return {
        str(item.get("name") or "").strip()
        for item in devices
        if isinstance(item, dict) and item.get("name")
    }


def row_is_misaligned(row, device_names):
    device = str(row.get("device") or "").strip()
    start_time = str(row.get("start_time") or "").strip()
    level = str(row.get("level") or "").strip()
    fault_type = str(row.get("type") or "").strip()
    reasons = []

    if INTERNAL_ID_PATTERN.match(device):
        reasons.append("device_is_internal_id")

    if device in DEVICE_TYPE_VALUES:
        reasons.append("device_is_type_value")

    if start_time and not TIME_PATTERN.match(start_time):
        reasons.append("invalid_start_time")

    if level and level not in VALID_LEVELS:
        reasons.append("invalid_level")

    if fault_type in DEVICE_TYPE_VALUES:
        reasons.append("type_is_device_type")

    if device_names and device and device not in device_names:
        reasons.append("unknown_device")

    return reasons


def migrate_alarm_history(
    history_path=HISTORY_FILE,
    devices_path=DEVICES_FILE,
    error_path=ERROR_FILE,
    backup_dir=BACKUP_DIR,
):
    report = {
        "original_row_count": 0,
        "legacy_25_column_count": 0,
        "new_26_column_count": 0,
        "invalid_column_count": 0,
        "generated_incident_id_count": 0,
        "unknown_device_count": 0,
        "repaired_row_count": 0,
        "backup_path": "",
        "output_path": history_path,
    }

    if not os.path.exists(history_path):
        report["error"] = "alarm_history.csv 不存在"
        return report

    os.makedirs(backup_dir, exist_ok=True)
    timestamp = time.strftime("%Y%m%d_%H%M%S")
    backup_path = os.path.join(
        backup_dir,
        f"alarm_history_incident_id_{timestamp}.csv.bak"
    )
    shutil.copy2(history_path, backup_path)
    report["backup_path"] = backup_path
    device_names = load_device_names(devices_path)

    with open(history_path, "r", encoding="utf-8-sig", newline="") as file:
        raw_rows = list(csv.reader(file))

    if not raw_rows:
        report["error"] = "alarm_history.csv 为空"
        return report

    migrated_rows = []
    error_rows = []

    for line_number, raw in enumerate(raw_rows[1:], start=2):
        report["original_row_count"] += 1

        if len(raw) == len(LEGACY_HISTORY_FIELDS):
            report["legacy_25_column_count"] += 1
            row = dict(zip(LEGACY_HISTORY_FIELDS, raw))
            row["incident_id"] = stable_incident_id(
                row.get("alarm_id", ""),
                row.get("start_time", "")
            )
            report["generated_incident_id_count"] += 1
            report["repaired_row_count"] += 1
        elif len(raw) == len(HISTORY_FIELDS):
            report["new_26_column_count"] += 1
            row = dict(zip(HISTORY_FIELDS, raw))

            if not row.get("incident_id"):
                row["incident_id"] = stable_incident_id(
                    row.get("alarm_id", ""),
                    row.get("start_time", "")
                )
                report["generated_incident_id_count"] += 1
                report["repaired_row_count"] += 1
        else:
            report["invalid_column_count"] += 1
            error_rows.append({
                "line_number": line_number,
                "column_count": len(raw),
                "reason": "invalid_column_count",
                "raw": json.dumps(raw, ensure_ascii=False),
            })
            continue

        reasons = row_is_misaligned(row, device_names)

        if "unknown_device" in reasons:
            report["unknown_device_count"] += 1

        if reasons:
            error_rows.append({
                "line_number": line_number,
                "column_count": len(raw),
                "reason": ";".join(reasons),
                "raw": json.dumps(raw, ensure_ascii=False),
            })
            continue

        migrated_rows.append({
            field: row.get(field, "")
            for field in HISTORY_FIELDS
        })

    tmp_path = f"{history_path}.tmp"

    try:
        with open(tmp_path, "w", encoding="utf-8-sig", newline="") as file:
            writer = csv.DictWriter(file, fieldnames=HISTORY_FIELDS)
            writer.writeheader()
            writer.writerows(migrated_rows)

        with open(tmp_path, "r", encoding="utf-8-sig", newline="") as file:
            check_rows = list(csv.reader(file))

        if (
            not check_rows
            or check_rows[0] != HISTORY_FIELDS
            or any(len(row) != len(HISTORY_FIELDS) for row in check_rows[1:])
        ):
            raise RuntimeError("迁移后CSV列数校验失败")

        os.replace(tmp_path, history_path)
    except Exception:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise

    if error_rows:
        with open(error_path, "w", encoding="utf-8-sig", newline="") as file:
            writer = csv.DictWriter(
                file,
                fieldnames=["line_number", "column_count", "reason", "raw"]
            )
            writer.writeheader()
            writer.writerows(error_rows)
    elif os.path.exists(error_path):
        os.remove(error_path)

    report["migrated_row_count"] = len(migrated_rows)
    report["error_row_count"] = len(error_rows)
    report["error_path"] = error_path if error_rows else ""
    return report


def main():
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
    report = migrate_alarm_history()
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 1 if report.get("error_row_count") or report.get("error") else 0


if __name__ == "__main__":
    sys.exit(main())
