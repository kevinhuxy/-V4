import csv
import hashlib
import json
import os
import shutil
import time
from datetime import datetime, timedelta


TIME_FORMAT = "%Y-%m-%d %H:%M:%S"

DEFAULT_CONFIG = {
    "event_window_minutes": 10,
    "defect_7d_count_threshold": 3,
    "defect_30d_count_threshold": 10,
    "defect_30d_duration_threshold_seconds": 7200,
    "area_7d_count_threshold": 20,
    "short_recover_seconds": 600,
    "governance": {
        "minimum_observation_days": 7,
        "comparison_window_days": 7,
    },
    "health": {
        "base_score": 100,
        "fault_30d_deduction": 1.5,
        "duration_hour_deduction": 2,
        "repeat_fault_deduction": 8,
        "serious_event_deduction": 8,
        "medium_event_deduction": 4,
        "stable_7d_bonus": 5,
    },
    "priority": {
        "level_weight": {"严重": 40, "较重": 25, "一般": 10},
        "affected_weight": 2,
        "duration_hour_weight": 4,
        "repeat_30d_weight": 1.5,
        "root_cause_bonus": 20,
        "regovernance_bonus": 15,
    },
}

DEFAULT_VALUE_CONFIG = {
    "unit_costs": {
        "人工工时": 0,
        "出车次数": 0,
        "车辆里程": 0,
        "重复告警": 0,
    },
    "default_conservative_factor": 0.5,
    "formal_value_requires_confirmation": True,
}

DEFAULT_LEDGER = {"records": []}
ACTIVE_EVENT_STATUSES = {"活动中", "进行中", "active"}
RECOVERED_EVENT_STATUSES = {"已恢复", "recovered"}


def now_text():
    return time.strftime(TIME_FORMAT)


def parse_time(value):
    if not value:
        return None

    try:
        return datetime.strptime(str(value), TIME_FORMAT)
    except (TypeError, ValueError):
        return None


def format_time(value):
    return value.strftime(TIME_FORMAT)


def to_int(value, default=0):
    try:
        return int(float(value or default))
    except (TypeError, ValueError):
        return default


def seconds_between(start_time, end_time=None):
    start = parse_time(start_time)

    if start is None:
        return 0

    end = parse_time(end_time) or datetime.now()
    return max(0, int((end - start).total_seconds()))


def duration_text(seconds):
    seconds = to_int(seconds, 0)
    minutes = seconds // 60
    hours = minutes // 60
    remaining = minutes % 60

    if hours:
        return f"{hours}小时{remaining}分钟"

    return f"{minutes}分钟"


def read_json(path, default):
    if not os.path.exists(path):
        return default

    try:
        with open(path, "r", encoding="utf-8-sig") as file:
            value = json.load(file)
    except (OSError, UnicodeError, json.JSONDecodeError):
        return default

    return value


def backup_file(path):
    if not os.path.exists(path):
        return ""

    backup_dir = os.path.join(os.path.dirname(path), "backups")
    os.makedirs(backup_dir, exist_ok=True)
    name = os.path.basename(path)
    timestamp = time.strftime("%Y%m%d_%H%M%S")
    target = os.path.join(backup_dir, f"{name}.{timestamp}.bak")
    shutil.copy2(path, target)
    backups = sorted(
        [
            os.path.join(backup_dir, item)
            for item in os.listdir(backup_dir)
            if item.startswith(f"{name}.") and item.endswith(".bak")
        ]
    )

    for old_path in backups[:-30]:
        try:
            os.remove(old_path)
        except OSError:
            pass

    return target


def write_json(path, value, make_backup=True):
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)

    if make_backup:
        backup_file(path)

    tmp_path = f"{path}.tmp"

    with open(tmp_path, "w", encoding="utf-8") as file:
        json.dump(value, file, ensure_ascii=False, indent=2)
        file.write("\n")

    os.replace(tmp_path, path)


def ensure_json_file(path, default):
    if not os.path.exists(path):
        write_json(path, default, make_backup=False)


def stable_id(prefix, *parts):
    digest = hashlib.sha1(
        "|".join(str(part or "") for part in parts).encode("utf-8")
    ).hexdigest()[:16]
    return f"{prefix}_{digest}"


def stable_incident_id(alarm_id, first_start_time):
    digest = hashlib.sha1(
        f"{alarm_id or ''}|{first_start_time or ''}".encode("utf-8")
    ).hexdigest()[:16]
    return f"inc_{digest}"


def device_maps(devices):
    by_name = {}

    for device in devices:
        name = device.get("name", "")

        if not name:
            continue

        by_name.setdefault(name, []).append(device)

    return by_name


def device_info(device_name, devices_by_name, area=""):
    empty = {
        "device": device_name,
        "ip": "",
        "area": area or device_name or "未分类",
        "device_type": "",
        "parent_switch": "",
        "level1": "",
        "level2": "",
        "level3": "",
        "enabled": "1",
        "disabled": False,
    }
    matches = devices_by_name.get(device_name, [])

    if not matches:
        return empty

    selected = matches[0]
    area = str(area or "").strip()

    if len(matches) > 1 and area:
        for item in matches:
            levels = {
                str(item.get("level1") or "").strip(),
                str(item.get("level2") or "").strip(),
                str(item.get("level3") or "").strip(),
            }

            if area in levels:
                selected = item
                break

    return {
        "device": device_name,
        "ip": selected.get("ip", ""),
        "area": (
            selected.get("level2")
            or selected.get("level1")
            or area
            or "未分类"
        ),
        "device_type": selected.get("type", ""),
        "parent_switch": selected.get("parent_switch", ""),
        "level1": selected.get("level1", ""),
        "level2": selected.get("level2", ""),
        "level3": selected.get("level3", ""),
        "enabled": selected.get("enabled", "1"),
        "disabled": str(selected.get("enabled", "1")).strip() == "0",
    }


def is_active_status(value):
    return str(value or "") in ACTIVE_EVENT_STATUSES


def is_active_event(event):
    event = event or {}
    return (
        is_active_status(event.get("status"))
        and not event.get("recover_time")
        and event.get("handling_status") not in {"误报", "已归档", "已忽略"}
    )


def is_recovered_event(event):
    return str((event or {}).get("status") or "") in RECOVERED_EVENT_STATUSES


def incident_identity(row):
    incident_id = str(row.get("incident_id", "") or "").strip()

    if incident_id:
        return incident_id

    return "|".join([
        str(row.get("alarm_id", "") or "").strip(),
        str(row.get("start_time", "") or "").strip(),
        str(row.get("device", "") or "").strip(),
        str(row.get("type", "") or row.get("event_type", "") or "").strip(),
    ])


def incident_key(row):
    return incident_identity(row)


def latest_by_incident(history):
    result = {}

    for row in history:
        key = incident_key(row)
        result[key] = row

    return result


def occurred_rows(history):
    seen = set()
    result = []

    for index, row in enumerate(history):
        if row.get("status") != "发生":
            continue

        key = incident_key(row)

        if not key or key == "|||":
            key = f"row_{index}"

        if key in seen:
            continue

        seen.add(key)
        result.append(row)

    return result


def rows_since(rows, days, time_field="start_time"):
    cutoff = datetime.now() - timedelta(days=days)
    result = []

    for row in rows:
        event_time = parse_time(row.get(time_field))

        if event_time and event_time >= cutoff:
            result.append(row)

    return result


def enrich_row(row, devices_by_name):
    info = device_info(
        row.get("device", ""),
        devices_by_name,
        row.get("area", "")
    )
    enriched = row.copy()
    enriched.update({
        "ip": info.get("ip", ""),
        "area": row.get("area") or info.get("area", ""),
        "device_type": (
            row.get("device_type")
            or info.get("device_type", "")
        ),
        "parent_switch": info.get("parent_switch", ""),
        "level1": info.get("level1", ""),
        "level2": info.get("level2", ""),
        "level3": info.get("level3", ""),
    })
    return enriched


def event_level(rows):
    levels = {row.get("level", "") for row in rows}

    if "严重" in levels:
        return "严重"

    if "较重" in levels:
        return "较重"

    return "一般"


def event_priority(event):
    order = {
        "根因事件": 4,
        "区域事件": 3,
        "上级支路事件": 2,
        "单点事件": 1,
    }
    return order.get(event.get("event_type", ""), 0)


def event_type_for_group(rows, group_kind):
    if group_kind == "root":
        return "根因事件"

    if group_kind == "area":
        return "区域事件"

    if len(rows) > 1:
        return "上级支路事件"

    return "单点事件"


def event_cause(rows, group_kind):
    if group_kind == "root":
        return "疑似上级交换机或主链路故障"

    if group_kind == "area":
        return "同一区域同类设备集中异常"

    if len(rows) > 1:
        return "同一父交换机下多设备集中异常"

    return "单设备持续异常"


def event_action(rows, group_kind):
    first_type = rows[0].get("type", "")

    if group_kind == "root" or "交换机" in first_type:
        return "优先检查交换机电源、上联光纤及端口"

    if group_kind in {"area", "parent"}:
        return "检查支路交换机、供电及通信链路"

    if "视频" in first_type or "摄像机" in first_type:
        return "先 Ping IP，再检查摄像机供电及交换机端口"

    return "先 Ping IP，再核查设备供电和网络链路"


def build_event(rows, devices_by_name, latest, group_kind):
    rows = sorted(rows, key=lambda row: row.get("start_time", ""))
    first = rows[0]
    device_names = sorted({
        row.get("device", "")
        for row in rows
        if row.get("device")
    })
    latest_rows = [
        latest.get(incident_key(row), row)
        for row in rows
    ]
    recover_times = [
        row.get("recover_time", "")
        for row in latest_rows
        if row.get("recover_time")
    ]
    recovered = len(recover_times) == len(latest_rows) and bool(latest_rows)
    recover_time = max(recover_times) if recovered else ""
    root_device = (
        first.get("parent_switch")
        if group_kind == "parent"
        else first.get("device", "")
    )
    root_info = device_info(root_device, devices_by_name)
    disabled_devices = [
        name for name in device_names
        if device_info(name, devices_by_name).get("disabled")
    ]
    all_devices_disabled = bool(device_names) and len(disabled_devices) == len(device_names)
    start_time = first.get("start_time", "")
    duration = seconds_between(start_time, recover_time)
    event_type = event_type_for_group(rows, group_kind)
    level = event_level(rows)
    source_alarm_ids = sorted({
        row.get("alarm_id", "")
        for row in rows
        if row.get("alarm_id")
    })
    source_alarm_keys = sorted({
        incident_identity(row)
        for row in rows
    })
    incident_ids = source_alarm_keys[:]
    offline_count = sum(
        to_int(row.get("offline_count"), 0)
        for row in rows
    )

    return {
        "event_id": stable_id(
            "evt",
            event_type,
            root_device,
            start_time,
            ",".join(device_names)
        ),
        "event_type": event_type,
        "event_level": level,
        "level": level,
        "root_device": root_device,
        "root_device_ip": root_info.get("ip", ""),
        "root_device_type": root_info.get("device_type", ""),
        "area": first.get("area", ""),
        "level1": first.get("level1", ""),
        "level2": first.get("level2", ""),
        "parent_switch": first.get("parent_switch", ""),
        "start_time": start_time,
        "recover_time": recover_time,
        "duration_seconds": duration,
        "duration_text": duration_text(duration),
        "status": (
            "已恢复"
            if recovered
            else ("已归档" if all_devices_disabled else "活动中")
        ),
        "affected_devices": device_names,
        "affected_count": len(device_names),
        "offline_count": offline_count or len(device_names),
        "raw_alarm_count": len(rows),
        "probable_cause": event_cause(rows, group_kind),
        "recommended_action": event_action(rows, group_kind),
        "acknowledged": False,
        "ack_user": "",
        "ack_time": "",
        "handling_status": "已忽略" if all_devices_disabled and not recovered else "未确认",
        "assigned_user": "",
        "remark": "",
        "source_alarm_ids": source_alarm_ids,
        "source_alarm_keys": source_alarm_keys,
        "incident_ids": incident_ids,
        "disabled_devices": disabled_devices,
    }


def is_valid_group_event(rows):
    devices = {
        row.get("device", "")
        for row in rows
        if row.get("device")
    }
    alarm_ids = {
        row.get("alarm_id", "")
        for row in rows
        if row.get("alarm_id")
    }
    return len(devices) >= 2 or (len(alarm_ids) >= 2 and len(devices) >= 2)


def suppress_duplicate_alarm_events(events):
    selected = []
    used_keys = set()
    ranked_events = sorted(
        events,
        key=lambda item: (
            -event_priority(item),
            -to_int(item.get("affected_count"), 0),
            -to_int(item.get("raw_alarm_count"), 0),
            item.get("start_time", ""),
        )
    )

    for event in ranked_events:
        keys = [
            key for key in event.get("source_alarm_keys", [])
            if key
        ]

        if keys and any(key in used_keys for key in keys):
            continue

        selected.append(event)
        used_keys.update(keys)

    selected.sort(
        key=lambda item: (
            item.get("start_time", ""),
            item.get("event_id", "")
        ),
        reverse=True
    )
    return selected


def build_events(history, devices, config=None):
    config = config or DEFAULT_CONFIG
    devices_by_name = device_maps(devices)
    latest = latest_by_incident(history)
    rows = [
        enrich_row(row, devices_by_name)
        for row in occurred_rows(history)
    ]
    rows.sort(key=lambda row: row.get("start_time", ""))
    window = config.get("event_window_minutes", 10)
    grouped = {}
    single = []

    for row in rows:
        fault_type = row.get("type", "")
        start = parse_time(row.get("start_time"))
        bucket = (
            int(start.timestamp() // (window * 60))
            if start else 0
        )

        if "根因交换机" in fault_type:
            key = ("root", row.get("device", ""), bucket)
            grouped.setdefault(key, []).append(row)
            continue

        parent = row.get("parent_switch", "")

        if parent and "离线" in fault_type:
            key = ("parent", parent, bucket)
            grouped.setdefault(key, []).append(row)
            continue

        area = row.get("area", "")
        device_type = row.get("device_type", "")

        if area and device_type and "离线" in fault_type:
            key = ("area", area, device_type, bucket)
            grouped.setdefault(key, []).append(row)
            continue

        single.append(row)

    events = []

    for key, group_rows in grouped.items():
        group_kind = key[0]

        if group_kind in {"parent", "area"} and not is_valid_group_event(group_rows):
            single.extend(group_rows)
            continue

        events.append(
            build_event(group_rows, devices_by_name, latest, group_kind)
        )

    for row in single:
        events.append(build_event([row], devices_by_name, latest, "single"))

    return suppress_duplicate_alarm_events(events)


def event_stats(events, raw_alarm_count):
    event_count = len(events)
    suppressed = max(0, raw_alarm_count - event_count)
    compression_rate = (
        round(suppressed / raw_alarm_count * 100, 1)
        if raw_alarm_count else 0
    )

    active_events = [
        item for item in events
        if is_active_event(item)
    ]
    recovered_events = [
        item for item in events
        if item.get("status") == "已恢复" or item.get("recover_time")
    ]

    return {
        "generate_time": now_text(),
        "raw_alarm_count": raw_alarm_count,
        "event_count": event_count,
        "suppressed_alarm_count": suppressed,
        "compression_rate": compression_rate,
        "root_event_count": len([
            item for item in events
            if item.get("event_type") == "根因事件"
        ]),
        "single_event_count": len([
            item for item in events
            if item.get("event_type") == "单点事件"
        ]),
        "area_event_count": len([
            item for item in events
            if item.get("event_type") == "区域事件"
        ]),
        "active_event_count": len([
            item for item in active_events
        ]),
        "recovered_event_count": len(recovered_events),
        "active_severe_event_count": len([
            item for item in active_events
            if item.get("event_level") == "严重" or item.get("level") == "严重"
        ]),
        "active_medium_event_count": len([
            item for item in active_events
            if item.get("event_level") == "较重" or item.get("level") == "较重"
        ]),
        "active_normal_event_count": len([
            item for item in active_events
            if item.get("event_level") == "一般" or item.get("level") == "一般"
        ]),
        "historical_severe_event_count": len([
            item for item in events
            if item.get("event_level") == "严重" or item.get("level") == "严重"
        ]),
        "serious_event_count": len([
            item for item in events
            if item.get("event_level") == "严重" or item.get("level") == "严重"
        ]),
        "medium_event_count": len([
            item for item in events
            if item.get("event_level") == "较重" or item.get("level") == "较重"
        ]),
        "normal_event_count": len([
            item for item in events
            if item.get("event_level") == "一般" or item.get("level") == "一般"
        ]),
    }


def merge_event_state(events, existing_events):
    existing_by_id = {
        item.get("event_id"): item
        for item in existing_events or []
        if isinstance(item, dict) and item.get("event_id")
    }
    existing_by_source = {}

    for item in existing_events or []:
        if not isinstance(item, dict):
            continue

        for key in item.get("incident_ids", []) or item.get("source_alarm_keys", []) or []:
            if key:
                existing_by_source.setdefault(str(key), item)

    state_fields = [
        "acknowledged", "ack_user", "ack_time",
        "handling_status", "assigned_user", "remark",
    ]

    for event in events:
        previous = existing_by_id.get(event.get("event_id"), {})

        if not previous:
            for key in event.get("incident_ids", []) or event.get("source_alarm_keys", []) or []:
                previous = existing_by_source.get(str(key), {})
                if previous:
                    break

        if not previous:
            continue

        for field in state_fields:
            value = previous.get(field)

            if value not in (None, ""):
                event[field] = value

        previous_status = str(previous.get("status") or "")

        if previous_status in {"已忽略", "已归档"} and event.get("status") != "已恢复":
            event["status"] = previous_status

    return events


def validate_event_snapshot(events):
    counters = {
        "duplicate_active_incident_count": 0,
        "duplicate_source_alarm_key_count": 0,
        "recovered_but_active_count": 0,
        "legacy_status_count": 0,
        "invalid_branch_event_count": 0,
        "missing_event_id_count": 0,
        "missing_event_start_count": 0,
    }
    active_incident_owners = {}
    active_source_owners = {}
    duplicate_incidents = set()
    duplicate_sources = set()

    for event in events or []:
        event_id = str(event.get("event_id") or "").strip()

        if not event_id:
            counters["missing_event_id_count"] += 1

        if not event.get("start_time"):
            counters["missing_event_start_count"] += 1

        if str(event.get("status") or "") == "进行中":
            counters["legacy_status_count"] += 1

        if event.get("recover_time") and is_active_event(event):
            counters["recovered_but_active_count"] += 1

        if (
            event.get("event_type") in {"上级支路事件", "区域事件"}
            and to_int(event.get("affected_count"), 0) <= 1
        ):
            counters["invalid_branch_event_count"] += 1

        if not is_active_event(event):
            continue

        for key in event.get("incident_ids", []) or event.get("source_alarm_keys", []) or []:
            text = str(key or "").strip()

            if not text:
                continue

            owner = active_incident_owners.get(text)

            if owner and owner != event_id:
                duplicate_incidents.add(text)
            else:
                active_incident_owners[text] = event_id

        for key in event.get("source_alarm_keys", []) or []:
            text = str(key or "").strip()

            if not text:
                continue

            owner = active_source_owners.get(text)

            if owner and owner != event_id:
                duplicate_sources.add(text)
            else:
                active_source_owners[text] = event_id

    counters["duplicate_active_incident_count"] = len(duplicate_incidents)
    counters["duplicate_source_alarm_key_count"] = len(duplicate_sources)
    counters["needs_attention"] = any(value > 0 for value in counters.values())
    counters["duplicate_active_incidents"] = sorted(duplicate_incidents)[:20]
    counters["duplicate_source_alarm_keys"] = sorted(duplicate_sources)[:20]
    return counters


def defect_priority(count_7d, count_30d, duration_30d):
    if count_7d >= 10 or count_30d >= 30 or duration_30d >= 8 * 3600:
        return "高"

    if count_7d >= 3 or count_30d >= 10 or duration_30d >= 2 * 3600:
        return "中"

    return "低"


def priority_level(score):
    if score >= 80:
        return "紧急"

    if score >= 60:
        return "高"

    if score >= 40:
        return "中"

    return "一般"


def defect_priority_score(count_7d, count_30d, duration_30d, health_score, max_level, short_repeat):
    score = 0
    explanations = []
    count_score = min(25, round(count_30d / 10 * 25, 1))
    score += count_score
    explanations.append(f"30天报警{count_30d}次，计{count_score}分")
    duration_score = min(20, round(duration_30d / 7200 * 20, 1))
    score += duration_score
    explanations.append(f"累计离线{duration_text(duration_30d)}，计{duration_score}分")
    health_score_part = min(15, round(max(0, 100 - health_score) / 40 * 15, 1))
    score += health_score_part
    explanations.append(f"健康评分{health_score}分，计{health_score_part}分")
    level_score = 15 if max_level == "严重" else 10 if max_level == "较重" else 4
    score += level_score
    explanations.append(f"最高等级{max_level or '一般'}，计{level_score}分")
    repeat_score = 10 if count_7d >= 3 or short_repeat else 0
    score += repeat_score

    if repeat_score:
        explanations.append(f"近期持续复发，计{repeat_score}分")

    important_score = 5 if max_level in {"严重", "较重"} else 0
    score += important_score

    if important_score:
        explanations.append(f"设备重要性按告警等级折算，计{important_score}分")

    return min(100, round(score, 1)), explanations


def suspected_pattern(count_7d, count_30d, duration_30d, short_repeat):
    patterns = []

    if count_7d >= DEFAULT_CONFIG["defect_7d_count_threshold"]:
        patterns.append("7天内高频重复")

    if count_30d >= DEFAULT_CONFIG["defect_30d_count_threshold"]:
        patterns.append("30天内重复故障")

    if duration_30d >= DEFAULT_CONFIG["defect_30d_duration_threshold_seconds"]:
        patterns.append("累计离线超过2小时")

    if short_repeat:
        patterns.append("短时恢复后反复离线")

    return "、".join(patterns) or "重复趋势待观察"


def defect_improvement_state(previous, rows, config):
    governance = config.get("governance", {}) if isinstance(config, dict) else {}
    minimum_days = to_int(governance.get("minimum_observation_days"), 7)
    window_days = to_int(governance.get("comparison_window_days"), 7)
    status = previous.get("governance_status", "待分析")
    completed_time = previous.get("completed_time", "")

    result = {
        "before_alarm_count": to_int(previous.get("before_alarm_count"), 0),
        "after_alarm_count": to_int(previous.get("after_alarm_count"), 0),
        "improvement_rate": None,
        "improvement_status": "尚未评估",
        "observation_window_days": window_days,
        "minimum_observation_days": minimum_days,
    }

    if status not in {"观察中", "已治理"} or not completed_time:
        return result

    completed = parse_time(completed_time)

    if not completed:
        return result

    now = datetime.now()

    if now < completed + timedelta(days=minimum_days):
        result["improvement_status"] = "观察中"
        return result

    before_start = completed - timedelta(days=window_days)
    after_end = completed + timedelta(days=window_days)

    if now < after_end:
        result["improvement_status"] = "观察中"
        return result

    before = 0
    after = 0

    for row in rows:
        start = parse_time(row.get("start_time"))

        if not start:
            continue

        if before_start <= start < completed:
            before += 1
        elif completed <= start < after_end:
            after += 1

    result["before_alarm_count"] = before
    result["after_alarm_count"] = after

    if before <= 0:
        return result

    rate = round((before - after) / before * 100, 1)
    result["improvement_rate"] = rate

    if rate > 0:
        result["improvement_status"] = f"改善 {rate}%"
    elif rate == 0:
        result["improvement_status"] = "无改善"
    else:
        result["improvement_status"] = f"恶化 {abs(rate)}%"

    return result


def build_recurring_defects(history, devices, existing=None, config=None):
    existing = existing or {}
    config = config or DEFAULT_CONFIG
    devices_by_name = device_maps(devices)
    occurred = occurred_rows(history)
    latest = latest_by_incident(history)
    rows_7d = rows_since(occurred, 7)
    rows_30d = rows_since(occurred, 30)
    groups = {}

    for row in rows_30d:
        key = (row.get("device", ""), row.get("type", ""))
        groups.setdefault(key, []).append(row)

    defects = []

    for key, rows in groups.items():
        device, fault_type = key
        rows7 = [
            row for row in rows_7d
            if row.get("device") == device and row.get("type") == fault_type
        ]
        duration_30d = 0
        duration_7d = 0
        max_duration = 0
        short_repeat = False
        max_level = "一般"

        for row in rows:
            latest_row = latest.get(incident_key(row), row)
            duration = to_int(latest_row.get("duration_seconds"), 0)
            duration_30d += duration
            max_duration = max(max_duration, duration)

            if row in rows7:
                duration_7d += duration

            if row.get("level") == "严重":
                max_level = "严重"
            elif row.get("level") == "较重" and max_level != "严重":
                max_level = "较重"

            if 0 < duration <= DEFAULT_CONFIG["short_recover_seconds"]:
                short_repeat = True

        count_7d = len(rows7)
        count_30d = len(rows)

        if (
            count_7d < DEFAULT_CONFIG["defect_7d_count_threshold"]
            and count_30d < DEFAULT_CONFIG["defect_30d_count_threshold"]
            and duration_30d < DEFAULT_CONFIG["defect_30d_duration_threshold_seconds"]
            and not (short_repeat and count_30d >= 3)
        ):
            continue

        first_seen = min(row.get("start_time", "") for row in rows)
        last_seen = max(row.get("start_time", "") for row in rows)
        info = device_info(device, devices_by_name, rows[0].get("area", ""))
        defect_id = stable_id("def", device, fault_type)
        previous = existing.get(defect_id, {})
        rough_health = max(
            0,
            min(100, 100 - count_30d * 1.5 - duration_30d / 3600 * 2)
        )
        priority_score, score_explanation = defect_priority_score(
            count_7d,
            count_30d,
            duration_30d,
            round(rough_health, 1),
            max_level,
            short_repeat
        )
        improvement = defect_improvement_state(previous, rows, config)

        defects.append({
            "defect_id": defect_id,
            "device_id": info.get("device", ""),
            "device": device,
            "ip": info.get("ip", ""),
            "device_type": info.get("device_type", ""),
            "area": info.get("area", ""),
            "level1": info.get("level1", ""),
            "level2": info.get("level2", ""),
            "level3": info.get("level3", ""),
            "parent_switch": info.get("parent_switch", ""),
            "fault_type": fault_type,
            "occurrence_count_7d": count_7d,
            "occurrence_count_30d": count_30d,
            "total_duration_7d": duration_7d,
            "total_duration_30d": duration_30d,
            "total_duration_30d_text": duration_text(duration_30d),
            "average_duration_30d": (
                duration_30d // count_30d if count_30d else 0
            ),
            "max_duration_30d": max_duration,
            "first_seen": first_seen,
            "last_seen": last_seen,
            "health_score": round(rough_health, 1),
            "risk_level": health_level(rough_health),
            "priority_score": priority_score,
            "priority_level": priority_level(priority_score),
            "score_explanation": score_explanation,
            "suspected_pattern": suspected_pattern(
                count_7d,
                count_30d,
                duration_30d,
                short_repeat
            ),
            "suspected_cause": previous.get("suspected_cause", ""),
            "recommended_action": previous.get("recommended_action", "安排现场复核并制定治理计划"),
            "priority": defect_priority(count_7d, count_30d, duration_30d),
            "governance_status": previous.get("governance_status", "待分析"),
            "owner": previous.get("owner", ""),
            "planned_action": previous.get("planned_action", ""),
            "planned_finish_time": previous.get("planned_finish_time", ""),
            "analysis_note": previous.get("analysis_note", ""),
            "last_update_time": previous.get("last_update_time", now_text()),
            "completed_time": previous.get("completed_time", ""),
            "before_alarm_count": improvement.get("before_alarm_count"),
            "after_alarm_count": improvement.get("after_alarm_count"),
            "improvement_rate": improvement.get("improvement_rate"),
            "improvement_status": improvement.get("improvement_status"),
            "observation_window_days": improvement.get("observation_window_days"),
            "minimum_observation_days": improvement.get("minimum_observation_days"),
            "remark": previous.get("remark", ""),
        })

    defects.sort(
        key=lambda item: (
            -item.get("priority_score", 0),
            -item.get("occurrence_count_30d", 0),
            -item.get("total_duration_30d", 0),
        )
    )
    return defects


def defect_stats(defects, history):
    occurred = occurred_rows(history)
    rows_7d = rows_since(occurred, 7)
    area_counts = {}
    device_counts = {}

    for row in occurred:
        device = row.get("device") or "未填写"
        area = row.get("area") or "未分类"
        device_counts[device] = device_counts.get(device, 0) + 1
        area_counts[area] = area_counts.get(area, 0) + 1

    def top_items(counts, limit=10):
        return [
            {"name": key, "count": value}
            for key, value in sorted(
                counts.items(),
                key=lambda item: item[1],
                reverse=True
            )[:limit]
        ]

    return {
        "generate_time": now_text(),
        "defect_count": len(defects),
        "high_priority_count": len([
            item for item in defects
            if item.get("priority_level") in {"紧急", "高"}
        ]),
        "urgent_count": len([
            item for item in defects
            if item.get("priority_level") == "紧急"
        ]),
        "governing_count": len([
            item for item in defects
            if item.get("governance_status") == "治理中"
        ]),
        "watching_count": len([
            item for item in defects
            if item.get("governance_status") == "观察中"
        ]),
        "resolved_count": len([
            item for item in defects
            if item.get("governance_status") == "已治理"
        ]),
        "failed_count": len([
            item for item in defects
            if item.get("governance_status") == "治理无效"
        ]),
        "top_devices": top_items(device_counts),
        "top_areas": top_items(area_counts),
        "suggested_targets": defects[:10],
        "reduced_alarm_count": sum(
            max(
                0,
                to_int(item.get("before_alarm_count"))
                - to_int(item.get("after_alarm_count"))
            )
            for item in defects
        ),
        "reduced_duration_seconds": 0,
        "area_7d_over_threshold": len({
            row.get("area") or "未分类"
            for row in rows_7d
        }),
    }


def health_level(score):
    if score >= 90:
        return "健康"

    if score >= 75:
        return "关注"

    if score >= 60:
        return "风险"

    return "高风险"


def build_health_scores(history, devices, defects, config=None):
    config = config or DEFAULT_CONFIG
    health_config = config.get("health", DEFAULT_CONFIG["health"])
    occurred = occurred_rows(history)
    latest = latest_by_incident(history)
    rows7 = rows_since(occurred, 7)
    rows30 = rows_since(occurred, 30)
    defect_by_device = {}

    for defect in defects:
        defect_by_device.setdefault(defect.get("device"), []).append(defect)

    scores = []

    for device in devices:
        if str(device.get("enabled", "1")).strip() == "0":
            continue

        name = device.get("name", "")
        dev_rows7 = [
            row for row in rows7
            if row.get("device") == name
        ]
        dev_rows30 = [
            row for row in rows30
            if row.get("device") == name
        ]
        dev_latest_rows30 = [
            latest.get(incident_key(row), row)
            for row in dev_rows30
        ]
        dev_latest_rows7 = [
            latest.get(incident_key(row), row)
            for row in dev_rows7
        ]
        duration_7d = sum(
            to_int(row.get("duration_seconds"), 0)
            for row in dev_latest_rows7
        )
        duration_30d = 0
        serious_count = 0
        medium_count = 0
        durations_30d = []

        for row, latest_row in zip(dev_rows30, dev_latest_rows30):
            duration_30d += to_int(latest_row.get("duration_seconds"), 0)
            durations_30d.append(to_int(latest_row.get("duration_seconds"), 0))

            if row.get("level") == "严重":
                serious_count += 1
            elif row.get("level") == "较重":
                medium_count += 1

        explanations = []
        score = health_config.get("base_score", 100)

        fault_deduction = round(
            len(dev_rows30) * health_config.get("fault_30d_deduction", 1.5),
            1
        )

        if fault_deduction:
            score -= fault_deduction
            explanations.append(f"近30天故障 {len(dev_rows30)} 次，扣 {fault_deduction} 分")

        duration_deduction = round(
            duration_30d / 3600 * health_config.get("duration_hour_deduction", 2),
            1
        )

        if duration_deduction:
            score -= duration_deduction
            explanations.append(
                f"近30天累计故障时长 {duration_text(duration_30d)}，扣 {duration_deduction} 分"
            )

        repeat_deduction = len(defect_by_device.get(name, [])) * health_config.get(
            "repeat_fault_deduction",
            8
        )

        if repeat_deduction:
            score -= repeat_deduction
            explanations.append(f"存在重复缺陷，扣 {repeat_deduction} 分")

        level_deduction = (
            serious_count * health_config.get("serious_event_deduction", 8)
            + medium_count * health_config.get("medium_event_deduction", 4)
        )

        if level_deduction:
            score -= level_deduction
            explanations.append(f"严重/较重故障扣 {level_deduction} 分")

        if not dev_rows7:
            bonus = health_config.get("stable_7d_bonus", 5)
            score += bonus
            explanations.append(f"近7天稳定运行，加 {bonus} 分")

        score = max(0, min(100, round(score, 1)))
        info = device_info(name, device_maps(devices))
        main_risk = (
            defect_by_device.get(name, [{}])[0].get("suspected_pattern")
            if defect_by_device.get(name)
            else "暂无明显风险"
        )

        scores.append({
            "device_id": device.get("id", ""),
            "device": name,
            "ip": device.get("ip", ""),
            "area": info.get("area", ""),
            "level1": info.get("level1", ""),
            "level2": info.get("level2", ""),
            "parent_switch": info.get("parent_switch", ""),
            "device_type": device.get("type", ""),
            "health_score": score,
            "health_level": health_level(score),
            "score_change_7d": 0,
            "score_change_30d": 0,
            "fault_count_7d": len(dev_rows7),
            "fault_count_30d": len(dev_rows30),
            "offline_duration_7d": duration_7d,
            "offline_duration_30d": duration_30d,
            "offline_duration_30d_text": duration_text(duration_30d),
            "average_duration_30d": (
                duration_30d // len(durations_30d)
                if durations_30d else 0
            ),
            "max_duration_30d": max(durations_30d) if durations_30d else 0,
            "main_risk": main_risk,
            "score_explanation": explanations or ["暂无扣分项"],
            "recommended_action": (
                "纳入重复缺陷治理"
                if defect_by_device.get(name)
                else "保持现有巡检频次"
            ),
            "area_rank": 0,
            "type_rank": 0,
            "last_calculated_time": now_text(),
        })

    scores.sort(key=lambda item: item.get("health_score", 100))
    assign_health_ranks(scores)
    return scores


def assign_health_ranks(scores):
    area_groups = {}
    type_groups = {}

    for item in scores:
        area_groups.setdefault(item.get("area", ""), []).append(item)
        type_groups.setdefault(item.get("device_type", ""), []).append(item)

    for group in area_groups.values():
        group.sort(key=lambda item: item.get("health_score", 100))

        for index, item in enumerate(group, start=1):
            item["area_rank"] = index

    for group in type_groups.values():
        group.sort(key=lambda item: item.get("health_score", 100))

        for index, item in enumerate(group, start=1):
            item["type_rank"] = index


def health_ranking(scores):
    return {
        "lowest_score_top10": sorted(
            scores,
            key=lambda item: item.get("health_score", 100)
        )[:10],
        "fastest_drop_top10": sorted(
            scores,
            key=lambda item: item.get("score_change_7d", 0)
        )[:10],
        "fault_count_top10": sorted(
            scores,
            key=lambda item: item.get("fault_count_30d", 0),
            reverse=True
        )[:10],
        "duration_top10": sorted(
            scores,
            key=lambda item: item.get("offline_duration_30d", 0),
            reverse=True
        )[:10],
    }


def health_summary(scores):
    levels = {"健康": 0, "关注": 0, "风险": 0, "高风险": 0}

    for item in scores:
        levels[item.get("health_level", "健康")] = (
            levels.get(item.get("health_level", "健康"), 0) + 1
        )

    return {
        "generate_time": now_text(),
        "total": len(scores),
        "distribution": levels,
        "high_risk_devices": [
            item for item in scores
            if item.get("health_level") == "高风险"
        ][:10],
        "average_score": (
            round(sum(item.get("health_score", 0) for item in scores) / len(scores), 1)
            if scores else 0
        ),
    }


def build_priority(events, defects):
    defect_by_device = {
        defect.get("device"): defect
        for defect in defects
    }
    items = []
    weights = DEFAULT_CONFIG["priority"]

    for event in events:
        root = event.get("root_device", "")
        defect = defect_by_device.get(root, {})
        repeat_count = to_int(defect.get("occurrence_count_30d"), 0)
        score = weights["level_weight"].get(event.get("level"), 5)
        score += event.get("affected_count", 0) * weights["affected_weight"]
        score += min(event.get("duration_seconds", 0) / 3600, 24) * weights["duration_hour_weight"]
        score += repeat_count * weights["repeat_30d_weight"]

        if event.get("event_type") == "根因事件":
            score += weights["root_cause_bonus"]

        if defect.get("governance_status") in {"治理无效", "观察中"}:
            score += weights["regovernance_bonus"]

        reasons = [
            f"等级 {event.get('level')}",
            f"影响 {event.get('affected_count', 0)} 台设备",
            f"持续 {duration_text(event.get('duration_seconds', 0))}",
        ]

        if repeat_count:
            reasons.append(f"30天重复 {repeat_count} 次")

        if event.get("event_type") == "根因事件":
            reasons.append("存在上级根因")

        items.append({
            "priority_score": round(score, 1),
            "source_type": "event",
            "source_id": event.get("event_id", ""),
            "device": root,
            "area": event.get("area", ""),
            "level": event.get("level", ""),
            "reason": "；".join(reasons),
            "estimated_alarm_reduction": max(1, repeat_count or event.get("raw_alarm_count", 1)),
            "estimated_duration_reduction_seconds": event.get("duration_seconds", 0),
            "recommended_action": event.get("recommended_action", ""),
        })

    for defect in defects[:20]:
        score = 20 + defect.get("occurrence_count_30d", 0) * 2 + defect.get("total_duration_30d", 0) / 3600
        items.append({
            "priority_score": round(score, 1),
            "source_type": "defect",
            "source_id": defect.get("defect_id", ""),
            "device": defect.get("device", ""),
            "area": defect.get("area", ""),
            "level": defect.get("priority", ""),
            "reason": (
                f"{defect.get('suspected_pattern')}；30天"
                f"{defect.get('occurrence_count_30d', 0)}次"
            ),
            "estimated_alarm_reduction": defect.get("occurrence_count_30d", 0),
            "estimated_duration_reduction_seconds": defect.get("total_duration_30d", 0),
            "recommended_action": defect.get("planned_action") or "安排专项治理并观察复发情况",
        })

    items.sort(key=lambda item: item.get("priority_score", 0), reverse=True)

    return {
        "generate_time": now_text(),
        "items": items[:5],
    }


def normalize_ledger_record(record, value_config=None):
    value_config = value_config or DEFAULT_VALUE_CONFIG
    value = record.copy() if isinstance(record, dict) else {}
    value_id = value.get("value_id") or stable_id(
        "val",
        value.get("date", now_text()[:10]),
        value.get("value_type", ""),
        value.get("device", ""),
        time.time()
    )
    baseline = float(value.get("baseline_value") or 0)
    actual = float(value.get("actual_value") or 0)
    saved = value.get("saved_quantity")

    if saved in (None, ""):
        saved = max(0, baseline - actual)

    saved = float(saved or 0)
    unit_cost = float(value.get("unit_cost") or 0)
    factor = float(
        value.get("conservative_factor")
        if value.get("conservative_factor") not in (None, "")
        else value_config.get("default_conservative_factor", 0.5)
    )
    estimated = saved * unit_cost * factor if unit_cost else 0
    confirmed_by = value.get("confirmed_by", "")
    confirmed_time = value.get("confirmed_time", "")
    status = value.get("status") or value.get("value_status") or "待确认"

    if confirmed_by and confirmed_time and status not in {"已驳回", "已作废"}:
        status = "已确认"

    if status == "人工确认":
        status = "已确认"
    elif status == "暂估":
        status = "待确认"

    confirmed_value = (
        round(estimated, 2)
        if status == "已确认"
        else 0
    )

    value.update({
        "value_id": value_id,
        "date": value.get("date") or now_text()[:10],
        "value_type": value.get("value_type", ""),
        "source_type": value.get("source_type", ""),
        "source_id": value.get("source_id", ""),
        "related_event_id": value.get("related_event_id", ""),
        "related_defect_id": value.get("related_defect_id", ""),
        "device": value.get("device", ""),
        "ip": value.get("ip", ""),
        "area": value.get("area", ""),
        "baseline_value": baseline,
        "actual_value": actual,
        "saved_quantity": saved,
        "unit": value.get("unit", ""),
        "unit_cost": unit_cost,
        "conservative_factor": factor,
        "estimated_value": round(estimated, 2),
        "confirmed_value": confirmed_value,
        "calculation_formula": (
            value.get("calculation_formula")
            or "saved_quantity * unit_cost * conservative_factor"
        ),
        "data_source": value.get("data_source", "人工录入"),
        "evidence": value.get("evidence", ""),
        "status": status,
        "confirmed_by": confirmed_by,
        "confirmed_time": confirmed_time,
        "rejected_reason": value.get("rejected_reason", ""),
        "create_time": value.get("create_time") or now_text(),
        "remark": value.get("remark", ""),
        "value_status": "人工确认" if status == "已确认" else "暂估",
    })
    return value


def value_summary(records):
    confirmed = [
        row for row in records
        if row.get("status") == "已确认"
    ]
    estimated = [
        row for row in records
        if row.get("status") in {"自动生成", "待确认"}
    ]
    rejected = [
        row for row in records
        if row.get("status") == "已驳回"
    ]
    has_zero_unit_cost = any(
        float(row.get("unit_cost") or 0) <= 0
        for row in records
    ) if records else False

    def sum_field(rows, value_type):
        return sum(
            float(row.get("saved_quantity") or 0)
            for row in rows
            if row.get("value_type") == value_type
        )

    return {
        "generate_time": now_text(),
        "record_count": len(records),
        "candidate_count": len(estimated),
        "pending_count": len([
            row for row in records
            if row.get("status") == "待确认"
        ]),
        "confirmed_count": len(confirmed),
        "rejected_count": len(rejected),
        "estimated_count": len(estimated),
        "confirmed_value": round(sum(float(row.get("confirmed_value") or 0) for row in confirmed), 2),
        "estimated_value": round(sum(float(row.get("estimated_value") or 0) for row in estimated), 2),
        "confirmed_saved_hours": sum_field(confirmed, "节省人工巡检时间") + sum_field(confirmed, "节省人工统计时间"),
        "confirmed_trip_reduction": sum_field(confirmed, "减少车辆出行次数"),
        "confirmed_site_check_reduction": sum_field(confirmed, "减少现场排查次数"),
        "confirmed_mileage_reduction": sum_field(confirmed, "减少车辆行驶里程"),
        "auto_stat_note": "未确认数据仅作为自动统计或暂估，不计入正式创效。",
        "ledger_empty": len(records) == 0,
        "unit_cost_configured": not has_zero_unit_cost,
        "empty_message": "暂无价值台账记录，已确认创效为0。" if not records else "",
        "unit_cost_message": "存在单价为0的价值记录，仅展示数量，不计入金额。" if has_zero_unit_cost else "",
    }


def ledger_csv(records):
    import io

    output = io.StringIO()
    fieldnames = [
        "value_id", "date", "value_type", "source_type", "source_id",
        "related_event_id", "related_defect_id", "device", "ip",
        "area", "baseline_value", "actual_value", "saved_quantity",
        "unit", "unit_cost", "conservative_factor", "estimated_value",
        "confirmed_value", "calculation_formula", "data_source", "evidence",
        "status", "confirmed_by", "confirmed_time", "rejected_reason",
        "create_time", "remark",
    ]
    writer = csv.DictWriter(output, fieldnames=fieldnames)
    writer.writeheader()

    for row in records:
        writer.writerow({field: row.get(field, "") for field in fieldnames})

    return "\ufeff" + output.getvalue()


def ledger_markdown(records):
    lines = [
        "# 运维价值台账审计明细",
        "",
        "| 日期 | 类型 | 设备 | 区域 | 节省数量 | 单位 | 单价 | 保守系数 | 估算值 | 状态 | 证据 |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]

    for row in records:
        lines.append(
            "| "
            + " | ".join([
                str(row.get("date", "")),
                str(row.get("value_type", "")),
                str(row.get("device", "")),
                str(row.get("area", "")),
                str(row.get("saved_quantity", "")),
                str(row.get("unit", "")),
                str(row.get("unit_cost", "")),
                str(row.get("conservative_factor", "")),
                str(row.get("estimated_value", "")),
                str(row.get("value_status", "")),
                str(row.get("evidence", "")),
            ])
            + " |"
        )

    lines.extend([
        "",
        "> 未经人工确认的数据仅作为暂估，不计入正式创效。",
        "",
    ])
    return "\n".join(lines)
