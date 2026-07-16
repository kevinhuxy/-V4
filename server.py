from fastapi import Body, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response

import json
import os
import time
import threading
import csv
import shutil
import io
import zipfile
from datetime import date, datetime, timedelta
from concurrent.futures import ThreadPoolExecutor, as_completed

from ping3 import ping
import asset_engine
import result_metrics_service
import migrate_alarm_history_incident_id
import rc4_observability


app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

STATUS_UNKNOWN = "unknown"
STATUS_ONLINE = "online"
STATUS_SUSPECTED_OFFLINE = "suspected_offline"
STATUS_OFFLINE = "offline"


DEVICES_FILE = "devices.json"
HISTORY_FILE = "alarm_history.csv"
RULES_CONFIG_FILE = "rules_config.json"
BACKUP_DIR = "backups"
ASSET_CONFIG_FILE = "asset_config.json"
EVENT_HISTORY_FILE = "event_history.json"
RECURRING_DEFECTS_FILE = "recurring_defects.json"
VALUE_CONFIG_FILE = "value_config.json"
VALUE_LEDGER_FILE = "value_ledger.json"
FEISHU_PUSH_STATS_FILE = "feishu_push_stats.json"
FEISHU_GATEWAY_CONFIG_FILE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "feishu",
    "feishu_gateway_config.json"
)
EXPORTS_DIR = "exports"

DEFAULT_RULES_CONFIG = {
    "device_check": {
        "check_interval_seconds": 30,
        "ping_timeout_seconds": 1.5,
        "offline_fail_limit": 3,
        "max_workers": 50,
    },
    "alarm_rules": {
        "direct_offline_threshold": 3,
        "area_min_devices": 5,
        "area_offline_rate": 0.8,
    },
}

device_status_cache = {}
device_fail_count = {}
checker_started = False
service_start_time = time.strftime("%Y-%m-%d %H:%M:%S")
check_round_count = 0
max_check_duration_seconds = 0
last_check_start_time = ""
last_check_time = ""
last_check_duration_seconds = 0
last_checked_count = 0

active_alarms = {}
current_analysis = []

status_lock = threading.Lock()
alarm_lock = threading.Lock()
analysis_lock = threading.Lock()
history_lock = threading.Lock()
rules_config_lock = threading.Lock()
v4_data_lock = threading.Lock()
v4_cache_lock = threading.Lock()
v4_cache = {}
result_package_lock = threading.Lock()
result_package_status = {
    "status": "idle",
    "message": "",
    "package_name": "",
    "zip_path": "",
    "generate_time": "",
    "manifest": {},
    "data_quality": {},
    "error": "",
}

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


@app.get("/")
def home():
    return FileResponse(
        "index.html",
        headers={
            "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
            "Pragma": "no-cache",
            "Expires": "0",
        }
    )


@app.get("/health")
def health():
    return {
        "status": "ok",
        "device_file_exists": os.path.exists(DEVICES_FILE),
        "rules_file_exists": os.path.exists(RULES_CONFIG_FILE),
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
    }


def deep_merge_config(defaults, overrides):
    result = {}

    for key, value in defaults.items():
        if isinstance(value, dict):
            result[key] = deep_merge_config(
                value,
                overrides.get(key, {})
                if isinstance(overrides.get(key), dict)
                else {}
            )
        else:
            result[key] = overrides.get(key, value)

    return result


def coerce_rules_config(config):
    device_check = config["device_check"]
    alarm_rules = config["alarm_rules"]

    device_check["check_interval_seconds"] = max(
        1,
        int(device_check.get("check_interval_seconds", 30))
    )
    device_check["ping_timeout_seconds"] = max(
        0.1,
        float(device_check.get("ping_timeout_seconds", 1.5))
    )
    device_check["offline_fail_limit"] = max(
        1,
        int(device_check.get("offline_fail_limit", 3))
    )
    device_check["max_workers"] = max(
        1,
        int(device_check.get("max_workers", 50))
    )
    alarm_rules["direct_offline_threshold"] = max(
        1,
        int(alarm_rules.get("direct_offline_threshold", 3))
    )
    alarm_rules["area_min_devices"] = max(
        1,
        int(alarm_rules.get("area_min_devices", 5))
    )
    alarm_rules["area_offline_rate"] = min(
        1.0,
        max(
            0.01,
            float(alarm_rules.get("area_offline_rate", 0.8))
        )
    )

    return config


def load_rules_config():
    with rules_config_lock:
        if not os.path.exists(RULES_CONFIG_FILE):
            with open(
                RULES_CONFIG_FILE,
                "w",
                encoding="utf-8"
            ) as f:
                json.dump(
                    DEFAULT_RULES_CONFIG,
                    f,
                    ensure_ascii=False,
                    indent=4
                )

            return json.loads(json.dumps(DEFAULT_RULES_CONFIG))

        try:
            with open(RULES_CONFIG_FILE, "r", encoding="utf-8") as f:
                user_config = json.load(f)
        except (json.JSONDecodeError, OSError, TypeError):
            user_config = {}

        config = deep_merge_config(
            DEFAULT_RULES_CONFIG,
            user_config
            if isinstance(user_config, dict)
            else {}
        )

        return coerce_rules_config(config)


def save_rules_config(payload):
    payload = payload if isinstance(payload, dict) else {}
    # Reserved for future permission control. The current version accepts the
    # field but does not enforce or persist it.
    payload = payload.copy()
    payload.pop("admin_password", None)
    config = deep_merge_config(DEFAULT_RULES_CONFIG, payload)
    config = coerce_rules_config(config)

    with rules_config_lock:
        with open(RULES_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(
                config,
                f,
                ensure_ascii=False,
                indent=4
            )

    return config


def get_device_check_config():
    return load_rules_config()["device_check"]


def get_alarm_rules_config():
    return load_rules_config()["alarm_rules"]


def load_devices():
    if not os.path.exists(DEVICES_FILE):
        return []

    with open(DEVICES_FILE, "r", encoding="utf-8") as f:
        devices = json.load(f)

    return [
        d for d in devices
        if str(d.get("enabled", "1")).strip() != "0"
    ]


def load_all_devices():
    if not os.path.exists(DEVICES_FILE):
        return []

    with open(DEVICES_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def backup_devices_file():
    if not os.path.exists(DEVICES_FILE):
        return ""

    os.makedirs(BACKUP_DIR, exist_ok=True)
    timestamp = time.strftime("%Y%m%d_%H%M%S")
    backup_path = os.path.join(
        BACKUP_DIR,
        f"devices_{timestamp}.json"
    )
    shutil.copy2(DEVICES_FILE, backup_path)

    return backup_path


def save_all_devices(devices):
    backup_path = backup_devices_file()

    with open(DEVICES_FILE, "w", encoding="utf-8") as f:
        json.dump(
            devices,
            f,
            ensure_ascii=False,
            indent=4
        )

    return backup_path


def apply_device_status(devices):
    for device in devices:
        ip = device.get("ip")

        if str(device.get("enabled", "1")).strip() == "0":
            device["online"] = None
            device["status"] = "disabled"
            device["statusText"] = "已停用"
            device["failCount"] = 0
            device["lastCheckTime"] = "已停用"
            continue

        if ip:
            with status_lock:
                status = device_status_cache.get(ip)

            if status:
                device["online"] = status["online"]
                device["status"] = status["status"]
                device["statusText"] = status["statusText"]
                device["failCount"] = status["failCount"]
                device["lastCheckTime"] = status["lastCheckTime"]
            else:
                device["online"] = None
                device["status"] = STATUS_UNKNOWN
                device["statusText"] = "等待检测"
                device["failCount"] = 0
                device["lastCheckTime"] = "等待检测"
        else:
            device["online"] = False
            device["status"] = STATUS_OFFLINE
            device["statusText"] = "无IP地址"
            device["failCount"] = get_device_check_config()[
                "offline_fail_limit"
            ]
            device["lastCheckTime"] = "无IP地址"

    return devices


def ping_device(ip):
    try:
        check_config = get_device_check_config()
        result = ping(
            ip,
            timeout=check_config["ping_timeout_seconds"]
        )
        return result is not None
    except Exception:
        return False


def check_one_device(device):
    ip = device.get("ip")

    if not ip:
        return None, False

    is_ok = ping_device(ip)

    return ip, is_ok


def background_device_checker():
    global last_check_start_time
    global last_check_time
    global last_check_duration_seconds
    global last_checked_count
    global check_round_count
    global max_check_duration_seconds

    while True:
        check_start_timestamp = time.time()
        last_check_start_time = time.strftime("%Y-%m-%d %H:%M:%S")
        devices = load_devices()

        check_devices = [
            d for d in devices
            if d.get("ip")
        ]

        print(f"开始检测设备，共 {len(check_devices)} 台")

        check_config = get_device_check_config()

        with ThreadPoolExecutor(
            max_workers=check_config["max_workers"]
        ) as executor:
            futures = [
                executor.submit(check_one_device, device)
                for device in check_devices
            ]

            for future in as_completed(futures):
                ip, is_ok = future.result()

                if ip:
                    update_device_status(ip, is_ok)

        refresh_analysis_and_alarms()

        last_check_time = time.strftime("%Y-%m-%d %H:%M:%S")
        last_check_duration_seconds = round(
            time.time() - check_start_timestamp,
            2
        )
        last_checked_count = len(check_devices)
        check_round_count += 1
        max_check_duration_seconds = max(
            max_check_duration_seconds,
            last_check_duration_seconds
        )

        print("设备检测完成")

        time.sleep(check_config["check_interval_seconds"])


@app.on_event("startup")
def start_background_checker():
    global checker_started

    if not checker_started:
        restore_active_alarms_from_history()
        checker_started = True

        t = threading.Thread(
            target=background_device_checker,
            daemon=True
        )

        t.start()

        print("后台设备检测线程已启动")


@app.get("/devices")
def get_devices():
    devices = load_devices()
    return apply_device_status(devices)


@app.get("/devices/all")
def get_all_devices():
    devices = load_all_devices()
    return apply_device_status(devices)


@app.put("/devices/{device_id}")
def update_device(device_id: int, payload: dict = Body(default={})):
    editable_fields = {
        "name",
        "type",
        "ip",
        "level1",
        "level2",
        "level3",
        "parent_switch",
        "enabled",
        "remark",
    }
    devices = load_all_devices()
    target = None

    for device in devices:
        if int(device.get("id", -1)) == device_id:
            target = device
            break

    if target is None:
        raise HTTPException(
            status_code=404,
            detail="设备不存在"
        )

    for field in editable_fields:
        if field in payload:
            value = payload.get(field)
            target[field] = "" if value is None else str(value).strip()

    if not target.get("enabled"):
        target["enabled"] = "1"

    backup_path = save_all_devices(devices)
    refreshed = apply_device_status([target.copy()])[0]
    clear_v4_cache()

    return {
        "device": refreshed,
        "backup": backup_path,
    }


def update_device_status(ip, is_ok):
    check_config = get_device_check_config()

    with status_lock:
        if is_ok:
            fail_count = 0
            online = True
            status = STATUS_ONLINE
            status_text = "在线"
        else:
            fail_count = device_fail_count.get(ip, 0) + 1
            if fail_count < check_config["offline_fail_limit"]:
                online = None
                status = STATUS_SUSPECTED_OFFLINE
                status_text = "疑似离线"
            else:
                online = False
                status = STATUS_OFFLINE
                status_text = "离线"

        device_fail_count[ip] = fail_count
        device_status_cache[ip] = {
            "online": online,
            "status": status,
            "statusText": status_text,
            "failCount": fail_count,
            "lastCheckTime": time.strftime("%Y-%m-%d %H:%M:%S")
        }


def build_device_maps(devices):
    device_by_name = {
        d.get("name"): d
        for d in devices
        if d.get("name")
    }

    children_map = {}

    for device in devices:
        parent = device.get("parent_switch")

        if parent:
            if parent not in children_map:
                children_map[parent] = []

            children_map[parent].append(device)

    return device_by_name, children_map


def summarize_duplicates(devices, field):
    groups = {}

    for device in devices:
        value = device.get(field)

        if not value:
            continue

        groups.setdefault(value, []).append(device)

    return [
        {
            field: value,
            "count": len(items),
            "devices": [
                item.get("name", "")
                for item in items
            ]
        }
        for value, items in groups.items()
        if len(items) > 1
    ]


def validate_topology(devices):
    device_by_name, children_map = build_device_maps(devices)
    duplicate_names = summarize_duplicates(devices, "name")
    duplicate_ips = summarize_duplicates(devices, "ip")
    missing_parents = []
    parent_type_errors = []
    cycles = []

    for device in devices:
        parent_name = device.get("parent_switch")

        if not parent_name:
            continue

        parent = device_by_name.get(parent_name)

        if not parent:
            missing_parents.append({
                "device": device.get("name", ""),
                "parent_switch": parent_name
            })
            continue

        if parent.get("type") != "switch":
            parent_type_errors.append({
                "device": device.get("name", ""),
                "parent_switch": parent_name,
                "parent_type": parent.get("type", "")
            })

    for device in devices:
        path = []
        seen = set()
        current = device

        while current and current.get("parent_switch"):
            name = current.get("name", "")

            if name in seen:
                cycle_start = path.index(name) if name in path else 0
                cycles.append({
                    "devices": path[cycle_start:] + [name]
                })
                break

            seen.add(name)
            path.append(name)
            current = device_by_name.get(current.get("parent_switch"))

    unique_cycles = []
    cycle_keys = set()

    for cycle in cycles:
        key = "->".join(cycle.get("devices", []))

        if key not in cycle_keys:
            cycle_keys.add(key)
            unique_cycles.append(cycle)

    total_links = sum(
        1
        for device in devices
        if device.get("parent_switch")
    )

    return {
        "ok": not (
            duplicate_names
            or missing_parents
            or parent_type_errors
            or unique_cycles
        ),
        "summary": {
            "device_count": len(devices),
            "switch_count": len([
                d for d in devices
                if d.get("type") == "switch"
            ]),
            "link_count": total_links,
            "duplicate_name_count": len(duplicate_names),
            "duplicate_ip_count": len(duplicate_ips),
            "missing_parent_count": len(missing_parents),
            "parent_type_error_count": len(parent_type_errors),
            "cycle_count": len(unique_cycles),
        },
        "duplicate_names": duplicate_names,
        "duplicate_ips": duplicate_ips,
        "missing_parents": missing_parents,
        "parent_type_errors": parent_type_errors,
        "cycles": unique_cycles,
        "orphan_parent_names": [
            parent_name
            for parent_name in children_map
            if parent_name not in device_by_name
        ],
    }


@app.get("/runtime/status")
def get_runtime_status():
    device_file_exists = os.path.exists(DEVICES_FILE)
    rules_file_exists = os.path.exists(RULES_CONFIG_FILE)
    history_file_exists = os.path.exists(HISTORY_FILE)

    try:
        all_devices = load_all_devices()

        if not isinstance(all_devices, list):
            all_devices = []
    except (OSError, json.JSONDecodeError, TypeError):
        all_devices = []

    try:
        enabled_devices_with_status = get_devices()
        disabled_devices_with_status = apply_device_status([
            device.copy()
            for device in all_devices
            if (
                isinstance(device, dict)
                and str(device.get("enabled", "1")).strip() == "0"
            )
        ])
        devices_with_status = (
            enabled_devices_with_status
            + disabled_devices_with_status
        )
    except (OSError, json.JSONDecodeError, TypeError, KeyError, ValueError):
        devices_with_status = []

    try:
        rules_config = (
            load_rules_config()
            if rules_file_exists
            else json.loads(json.dumps(DEFAULT_RULES_CONFIG))
        )
    except (OSError, TypeError, ValueError, KeyError):
        rules_config = json.loads(json.dumps(DEFAULT_RULES_CONFIG))

    check_config = rules_config.get(
        "device_check",
        DEFAULT_RULES_CONFIG["device_check"]
    )

    try:
        validation = validate_topology([
            device
            for device in all_devices
            if isinstance(device, dict)
        ])
        quality_summary = validation.get("summary", {})
    except (TypeError, KeyError, ValueError):
        quality_summary = {}

    data_quality = {
        "device_count": int(quality_summary.get("device_count", 0) or 0),
        "switch_count": int(quality_summary.get("switch_count", 0) or 0),
        "link_count": int(quality_summary.get("link_count", 0) or 0),
        "duplicate_name_count": int(
            quality_summary.get("duplicate_name_count", 0) or 0
        ),
        "duplicate_ip_count": int(
            quality_summary.get("duplicate_ip_count", 0) or 0
        ),
        "missing_parent_count": int(
            quality_summary.get("missing_parent_count", 0) or 0
        ),
        "parent_type_error_count": int(
            quality_summary.get("parent_type_error_count", 0) or 0
        ),
        "cycle_count": int(quality_summary.get("cycle_count", 0) or 0),
    }

    governance_issue_count = sum([
        data_quality["duplicate_name_count"],
        data_quality["missing_parent_count"],
        data_quality["parent_type_error_count"],
        data_quality["cycle_count"],
    ])

    if governance_issue_count > 0:
        quality_level = "需治理"
    elif data_quality["duplicate_ip_count"] > 0:
        quality_level = "需关注"
    else:
        quality_level = "正常"

    data_quality["quality_level"] = quality_level

    status_summary = {
        "online": 0,
        "offline": 0,
        "suspected_offline": 0,
        "unknown": 0,
        "disabled": 0,
    }

    for device in devices_with_status:
        status = device.get("status", STATUS_UNKNOWN)

        if status in status_summary:
            status_summary[status] += 1
        else:
            status_summary["unknown"] += 1

    enabled_devices = [
        device
        for device in all_devices
        if (
            isinstance(device, dict)
            and str(device.get("enabled", "1")).strip() != "0"
        )
    ]
    device_with_ip_count = len([
        device
        for device in enabled_devices
        if str(device.get("ip") or "").strip()
    ])

    return {
        "generate_time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "service": {
            "status": "running",
            "device_file_exists": device_file_exists,
            "rules_file_exists": rules_file_exists,
            "history_file_exists": history_file_exists,
        },
        "check": {
            "check_interval_seconds": check_config.get(
                "check_interval_seconds",
                DEFAULT_RULES_CONFIG["device_check"][
                    "check_interval_seconds"
                ]
            ),
            "ping_timeout_seconds": check_config.get(
                "ping_timeout_seconds",
                DEFAULT_RULES_CONFIG["device_check"][
                    "ping_timeout_seconds"
                ]
            ),
            "offline_fail_limit": check_config.get(
                "offline_fail_limit",
                DEFAULT_RULES_CONFIG["device_check"][
                    "offline_fail_limit"
                ]
            ),
            "max_workers": check_config.get(
                "max_workers",
                DEFAULT_RULES_CONFIG["device_check"]["max_workers"]
            ),
            "enabled_device_count": len(enabled_devices),
            "device_with_ip_count": device_with_ip_count,
            "last_check_time": last_check_time,
            "last_check_duration_seconds": last_check_duration_seconds,
            "last_checked_count": last_checked_count,
        },
        "status_summary": status_summary,
        "data_quality": data_quality,
        "feishu_config_status": feishu_config_status(),
    }


def build_topology_node(device, children_map, path=None):
    if path is None:
        path = set()

    name = device.get("name", "")
    node = {
        "id": device.get("id"),
        "name": name,
        "type": device.get("type", ""),
        "ip": device.get("ip", ""),
        "level1": device.get("level1", ""),
        "level2": device.get("level2", ""),
        "level3": device.get("level3", ""),
        "parent_switch": device.get("parent_switch", ""),
        "online": device.get("online"),
        "status": device.get("status", STATUS_UNKNOWN),
        "statusText": device.get("statusText", ""),
        "failCount": device.get("failCount", 0),
        "lastCheckTime": device.get("lastCheckTime", ""),
        "remark": device.get("remark", ""),
        "children": [],
        "direct_count": 0,
        "direct_offline_count": 0,
        "descendant_count": 0,
        "offline_descendant_count": 0,
        "has_cycle": False,
    }

    if name in path:
        node["has_cycle"] = True
        return node

    next_path = set(path)

    if name:
        next_path.add(name)

    children = children_map.get(name, [])
    child_nodes = [
        build_topology_node(child, children_map, next_path)
        for child in children
    ]

    direct_offline_count = len([
        child
        for child in children
        if child.get("online") is False
    ])
    descendant_count = len(children)
    offline_descendant_count = direct_offline_count

    for child_node in child_nodes:
        descendant_count += child_node.get("descendant_count", 0)
        offline_descendant_count += child_node.get(
            "offline_descendant_count",
            0
        )

        if child_node.get("has_cycle"):
            node["has_cycle"] = True

    node["children"] = child_nodes
    node["direct_count"] = len(children)
    node["direct_offline_count"] = direct_offline_count
    node["descendant_count"] = descendant_count
    node["offline_descendant_count"] = offline_descendant_count

    return node


def build_topology(devices):
    device_by_name, children_map = build_device_maps(devices)
    validation = validate_topology(devices)
    roots = [
        device
        for device in devices
        if (
            not device.get("parent_switch")
            or device.get("parent_switch") not in device_by_name
        )
    ]
    switches = [
        device
        for device in devices
        if device.get("type") == "switch"
    ]

    return {
        "validation": validation,
        "roots": [
            build_topology_node(device, children_map)
            for device in roots
        ],
        "switches": [
            build_topology_node(device, children_map)
            for device in switches
        ],
    }


def flatten_topology_nodes(nodes):
    result = []
    stack = list(nodes)

    while stack:
        node = stack.pop()
        result.append(node)
        stack.extend(node.get("children", []))

    return result


def has_offline_ancestor_node(node, node_by_name):
    parent_name = node.get("parent_switch")
    visited = set()

    while parent_name:
        if parent_name in visited:
            return False, ""

        visited.add(parent_name)
        parent = node_by_name.get(parent_name)

        if not parent:
            return False, ""

        if parent.get("online") is False:
            return True, parent.get("name", "")

        parent_name = parent.get("parent_switch")

    return False, ""


def get_all_descendants(switch_name, children_map):
    result = []
    stack = children_map.get(switch_name, []).copy()
    visited = set()

    while stack:
        item = stack.pop()
        name = item.get("name")

        if name in visited:
            continue

        if name:
            visited.add(name)

        result.append(item)

        if item.get("type") == "switch":
            stack.extend(
                children_map.get(item.get("name"), [])
            )

    return result


def has_offline_ancestor(device, device_by_name):
    parent_name = device.get("parent_switch")
    visited = set()

    while parent_name:
        if parent_name in visited:
            return False, ""

        visited.add(parent_name)
        parent = device_by_name.get(parent_name)

        if not parent:
            return False, ""

        if parent.get("online") is False:
            return True, parent.get("name")

        parent_name = parent.get("parent_switch")

    return False, ""


def build_alarm_id(item):
    return f"{item.get('type')}_{item.get('device')}"


def stable_incident_id(alarm_id, first_start_time):
    return asset_engine.stable_incident_id(alarm_id, first_start_time)


def incident_identity(row):
    return asset_engine.incident_identity(row)


def alarm_occurrence_rows(rows):
    return asset_engine.occurred_rows(rows)


def parse_time(value):
    if not value:
        return None

    try:
        return time.mktime(
            time.strptime(value, "%Y-%m-%d %H:%M:%S")
        )
    except ValueError:
        return None


def duration_from(start_time):
    start_ts = parse_time(start_time)

    if start_ts is None:
        return ""

    return int(time.time() - start_ts)


def format_duration_text(duration_seconds):
    try:
        seconds = int(duration_seconds or 0)
    except (TypeError, ValueError):
        seconds = 0

    minutes = seconds // 60
    hours = minutes // 60
    remaining_minutes = minutes % 60

    if hours > 0:
        return f"{hours}小时{remaining_minutes}分钟"

    return f"{remaining_minutes}分钟"


def normalize_history_row(row):
    normalized = {}

    for field in HISTORY_FIELDS:
        normalized[field] = row.get(field, "")

    if not normalized.get("incident_id"):
        normalized["incident_id"] = incident_identity(normalized)

    return normalized


def read_history_raw_rows(path=None):
    path = path or HISTORY_FILE

    if not os.path.exists(path):
        return [], []

    with open(path, "r", encoding="utf-8-sig", newline="") as file:
        rows = list(csv.reader(file))

    if not rows:
        return [], []

    return rows[0], rows[1:]


def validate_history_header():
    header, _ = read_history_raw_rows()

    if not header:
        return {
            "header_columns": [],
            "expected_columns": HISTORY_FIELDS,
            "header_match": False,
            "message": "alarm_history.csv 不存在或为空",
        }

    return {
        "header_columns": header,
        "expected_columns": HISTORY_FIELDS,
        "header_match": header == HISTORY_FIELDS,
        "message": (
            "ok"
            if header == HISTORY_FIELDS
            else "alarm_history.csv 表头不匹配，请先运行迁移脚本"
        ),
    }


def history_row_quality(row, device_names):
    reasons = migrate_alarm_history_incident_id.row_is_misaligned(
        row,
        device_names
    )
    return {
        "incident_in_device": any(
            reason in {"device_is_internal_id", "device_is_type_value"}
            for reason in reasons
        ),
        "invalid_time": "invalid_start_time" in reasons,
        "unknown_device": "unknown_device" in reasons,
    }


def get_history_data_quality():
    header, raw_rows = read_history_raw_rows()
    device_names = {
        str(device.get("name") or "").strip()
        for device in load_all_devices()
        if isinstance(device, dict) and device.get("name")
    }
    result = {
        "header_columns": header,
        "expected_columns": HISTORY_FIELDS,
        "header_match": header == HISTORY_FIELDS,
        "row_count": len(raw_rows),
        "legacy_25_column_count": 0,
        "new_26_column_count": 0,
        "invalid_column_count": 0,
        "incident_in_device_count": 0,
        "invalid_time_count": 0,
        "unknown_device_count": 0,
    }

    for raw in raw_rows:
        if len(raw) == len(LEGACY_HISTORY_FIELDS):
            result["legacy_25_column_count"] += 1
            row = dict(zip(LEGACY_HISTORY_FIELDS, raw))
            row["incident_id"] = incident_identity(row)
        elif len(raw) == len(HISTORY_FIELDS):
            result["new_26_column_count"] += 1
            row = dict(zip(HISTORY_FIELDS, raw))
        else:
            result["invalid_column_count"] += 1
            continue

        quality = history_row_quality(row, device_names)

        if quality["incident_in_device"]:
            result["incident_in_device_count"] += 1

        if quality["invalid_time"]:
            result["invalid_time_count"] += 1

        if quality["unknown_device"]:
            result["unknown_device_count"] += 1

    return result


def read_history_rows():
    if not os.path.exists(HISTORY_FILE):
        return []

    header_quality = validate_history_header()

    if not header_quality.get("header_match"):
        print(header_quality.get("message", "alarm_history.csv 表头不匹配"))
        return []

    try:
        devices = load_all_devices()
    except (OSError, json.JSONDecodeError, TypeError):
        devices = []

    device_context = {
        device.get("name"): {
            "area": (
                device.get("level2")
                or device.get("level1")
                or "未分类"
            ),
            "device_type": device.get("type", ""),
        }
        for device in devices
        if isinstance(device, dict) and device.get("name")
    }
    result = []

    try:
        with open(
            HISTORY_FILE,
            "r",
            encoding="utf-8-sig"
        ) as f:
            reader = csv.DictReader(f)

            for row in reader:
                item = normalize_history_row(row)
                context = device_context.get(item.get("device"), {})

                if not item.get("area"):
                    item["area"] = context.get("area", "")

                if not item.get("device_type"):
                    item["device_type"] = context.get("device_type", "")

                result.append(item)
    except (OSError, UnicodeError, csv.Error, TypeError):
        return []

    return result


def is_same_date(value, target_date):
    return bool(value) and str(value)[:10] == target_date


def is_same_month(value, target_month):
    return bool(value) and str(value)[:7] == target_month


def summarize_counts(rows, field, limit=None):
    counts = {}

    for row in rows:
        key = str(row.get(field) or "未分类").strip() or "未分类"
        counts[key] = counts.get(key, 0) + 1

    result = [
        {
            "name": key,
            "count": value,
        }
        for key, value in counts.items()
    ]
    result.sort(
        key=lambda item: (
            -item["count"],
            item["name"]
        )
    )

    if limit is not None:
        return result[:limit]

    return result


def average_duration(rows):
    durations = []

    for row in rows:
        try:
            value = int(float(row.get("duration_seconds") or 0))
        except (TypeError, ValueError):
            continue

        if value >= 0:
            durations.append(value)

    if not durations:
        return {
            "seconds": 0,
            "text": "0分钟",
        }

    average_seconds = int(sum(durations) / len(durations))

    return {
        "seconds": average_seconds,
        "text": format_duration_text(average_seconds),
    }


def build_report_suggestions(
    report_type,
    summary,
    top_areas=None,
    top_devices=None
):
    suggestions = []
    top_areas = top_areas or []
    top_devices = top_devices or []

    if report_type == "daily":
        suggestions.append(
            "今日平台自动识别告警"
            f" {summary.get('alarm_total', 0)} 项，恢复"
            f" {summary.get('recovered_total', 0)} 项，当前仍有"
            f" {summary.get('active_alarm_total', 0)} 项活跃告警。"
        )

        if summary.get("serious_total", 0) > 0:
            suggestions.append(
                "今日存在严重故障，建议优先核查上级交换机、"
                "区域链路及供电状态。"
            )

        if summary.get("active_alarm_total", 0) > 0:
            suggestions.append(
                "建议持续关注长时间未恢复设备，并完成确认、"
                "派发、处理和复核闭环。"
            )

        if summary.get("alarm_total", 0) == 0:
            suggestions.append(
                "今日未记录新增告警，建议继续保持设备巡检和"
                "台账质量核查。"
            )
    else:
        area_name = (
            top_areas[0].get("name")
            if top_areas
            else "暂无"
        )
        device_name = (
            top_devices[0].get("name")
            if top_devices
            else "暂无"
        )
        suggestions.append(
            "本月平台累计识别告警"
            f" {summary.get('alarm_total', 0)} 项，高频故障区域为"
            f" {area_name}，高频故障设备为 {device_name}。"
        )

        if summary.get("alarm_total", 0) > 0:
            suggestions.append(
                "建议下月重点开展重复故障设备治理和区域链路排查，"
                "并复核高频告警设备台账及上级关系。"
            )

        if summary.get("handled_total", 0) < summary.get(
            "alarm_total",
            0
        ):
            suggestions.append(
                "本月处理闭环数量低于新增告警数量，建议清理遗留任务"
                "并完善故障原因和处置措施记录。"
            )

    return suggestions


def get_alarm_device_context(device_name):
    info = get_device_push_info(device_name)

    return {
        "area": info.get("area") or device_name or "未分类",
        "device_type": info.get("device_type", ""),
    }


def get_device_push_info(device_name, area=""):
    empty_info = {
        "ip": "",
        "device_type": "",
        "parent_switch": "",
        "level1": "",
        "level2": "",
        "level3": "",
        "area": "",
    }

    if not device_name:
        return empty_info

    devices = [
        device
        for device in load_all_devices()
        if device.get("name") == device_name
    ]

    if not devices:
        return empty_info

    selected = devices[0]
    area_text = str(area or "").strip()

    if len(devices) > 1 and area_text:
        for device in devices:
            levels = {
                str(device.get("level1") or "").strip(),
                str(device.get("level2") or "").strip(),
                str(device.get("level3") or "").strip(),
            }

            if area_text in levels:
                selected = device
                break

    return {
        "ip": selected.get("ip", ""),
        "device_type": selected.get("type", ""),
        "parent_switch": selected.get("parent_switch", ""),
        "level1": selected.get("level1", ""),
        "level2": selected.get("level2", ""),
        "level3": selected.get("level3", ""),
        "area": (
            selected.get("level2")
            or selected.get("level1")
            or "未分类"
        ),
    }


def get_alarm_workflow_bucket(alarm):
    status = alarm.get("handling_status") or "未确认"

    if status in {"已处理", "误报"}:
        return "待复核"

    return "当前告警"


def normalize_alarm_for_client(alarm):
    item = alarm.copy()
    duration_seconds = duration_from(item.get("start_time", ""))

    if duration_seconds == "":
        duration_seconds = 0

    item["duration_seconds"] = duration_seconds
    item["duration_text"] = format_duration_text(duration_seconds)
    item["workflow_bucket"] = get_alarm_workflow_bucket(item)

    return item


def save_alarm_history_event(alarm, status):
    file_exists = os.path.exists(HISTORY_FILE)
    header_quality = validate_history_header() if file_exists else {
        "header_match": True
    }

    if file_exists and not header_quality.get("header_match"):
        message = (
            "拒绝写入 alarm_history.csv：表头与当前 HISTORY_FIELDS 不一致，"
            "请先运行 migrate_alarm_history_incident_id.py"
        )
        print(message)
        raise RuntimeError(message)

    context = get_alarm_device_context(alarm.get("device", ""))
    row = {
        "alarm_id": alarm.get("alarm_id", ""),
        "incident_id": alarm.get("incident_id", "") or stable_incident_id(
            alarm.get("alarm_id", ""),
            alarm.get("start_time", "")
        ),
        "device": alarm.get("device", ""),
        "area": alarm.get("area", "") or context.get("area", ""),
        "device_type": alarm.get("device_type", "") or context.get("device_type", ""),
        "type": alarm.get("type", ""),
        "level": alarm.get("level", ""),
        "message": alarm.get("message", ""),
        "start_time": alarm.get("start_time", ""),
        "recover_time": alarm.get("recover_time", ""),
        "duration_seconds": alarm.get("duration_seconds", ""),
        "status": status,
        "acknowledged": str(alarm.get("acknowledged", False)).lower(),
        "ack_time": alarm.get("ack_time", ""),
        "ack_user": alarm.get("ack_user", ""),
        "assigned_time": alarm.get("assigned_time", ""),
        "assigned_user": alarm.get("assigned_user", ""),
        "handling_status": alarm.get("handling_status", ""),
        "handled_time": alarm.get("handled_time", ""),
        "handled_user": alarm.get("handled_user", ""),
        "fault_reason": alarm.get("fault_reason", ""),
        "action_taken": alarm.get("action_taken", ""),
        "review_time": alarm.get("review_time", ""),
        "review_user": alarm.get("review_user", ""),
        "review_result": alarm.get("review_result", ""),
        "remark": alarm.get("remark", ""),
    }
    output = [
        row.get(field, "")
        for field in HISTORY_FIELDS
    ]

    if len(output) != len(HISTORY_FIELDS):
        raise RuntimeError("拒绝写入 alarm_history.csv：输出列数不是26列")

    with history_lock:
        with open(
            HISTORY_FILE,
            "a",
            newline="",
            encoding="utf-8-sig"
        ) as f:
            writer = csv.DictWriter(f, fieldnames=HISTORY_FIELDS)

            if not file_exists:
                writer.writeheader()

            writer.writerow(row)


def build_alarm_record(item, now_str):
    context = get_alarm_device_context(item.get("device", ""))
    alarm_id = build_alarm_id(item)

    return {
        "alarm_id": alarm_id,
        "incident_id": stable_incident_id(alarm_id, now_str),
        "device": item.get("device", ""),
        "area": context.get("area", ""),
        "device_type": context.get("device_type", ""),
        "type": item.get("type", ""),
        "level": item.get("level", ""),
        "message": item.get("message", ""),
        "affected_count": item.get("affected_count", 0),
        "offline_count": item.get("offline_count", 0),
        "suggestion": item.get("suggestion", ""),
        "start_time": now_str,
        "recover_time": "",
        "duration_seconds": "",
        "status": "active",
        "acknowledged": False,
        "ack_time": "",
        "ack_user": "",
        "assigned_time": "",
        "assigned_user": "",
        "handling_status": "未确认",
        "handled_time": "",
        "handled_user": "",
        "fault_reason": "",
        "action_taken": "",
        "review_time": "",
        "review_user": "",
        "review_result": "",
        "remark": "",
    }


def restore_active_alarms_from_history():
    global active_alarms

    recovered_statuses = {"已恢复", "误报", "已归档", "已忽略"}
    latest_by_incident = {}
    occurrence_by_incident = {}

    for row in read_history_rows():
        incident_id = incident_identity(row)
        row["incident_id"] = incident_id

        if row.get("status") == "发生":
            occurrence_by_incident.setdefault(incident_id, row)

        latest_by_incident[incident_id] = row

    restored = {}

    for incident_id, latest in latest_by_incident.items():
        if latest.get("status") in recovered_statuses:
            continue

        first = occurrence_by_incident.get(incident_id)

        if not first:
            continue

        alarm_id = latest.get("alarm_id") or first.get("alarm_id")

        if not alarm_id:
            continue

        restored[alarm_id] = {
            **first,
            **latest,
            "alarm_id": alarm_id,
            "incident_id": incident_id,
            "status": "active",
            "recover_time": "",
            "acknowledged": str(
                latest.get("acknowledged", first.get("acknowledged", "false"))
            ).lower() == "true",
            "handling_status": latest.get("handling_status") or "未确认",
            "duration_seconds": duration_from(first.get("start_time", "")),
        }

    with alarm_lock:
        active_alarms = restored

    print(f"已从历史恢复活动告警 {len(restored)} 条")
    return restored


def update_alarm_history(analysis):
    global active_alarms

    now_str = time.strftime("%Y-%m-%d %H:%M:%S")
    current_alarm_ids = set()

    with alarm_lock:
        for item in analysis:
            alarm_id = build_alarm_id(item)
            current_alarm_ids.add(alarm_id)

            if alarm_id not in active_alarms:
                alarm = build_alarm_record(item, now_str)
                active_alarms[alarm_id] = alarm
                save_alarm_history_event(alarm, "发生")
            else:
                alarm = active_alarms[alarm_id]
                if not alarm.get("incident_id"):
                    alarm["incident_id"] = stable_incident_id(
                        alarm_id,
                        alarm.get("start_time", now_str)
                    )
                alarm["level"] = item.get("level", "")
                alarm["message"] = item.get("message", "")
                alarm["affected_count"] = item.get("affected_count", 0)
                alarm["offline_count"] = item.get("offline_count", 0)
                alarm["suggestion"] = item.get("suggestion", "")
                context = get_alarm_device_context(item.get("device", ""))
                alarm["area"] = context.get("area", "")
                alarm["device_type"] = context.get("device_type", "")
                alarm["duration_seconds"] = duration_from(
                    alarm.get("start_time", "")
                )

        recover_list = []

        for alarm_id, alarm in active_alarms.items():
            if alarm_id not in current_alarm_ids:
                alarm["recover_time"] = now_str
                alarm["duration_seconds"] = duration_from(
                    alarm.get("start_time", "")
                )
                alarm["status"] = "recovered"

                save_alarm_history_event(alarm, "已恢复")
                recover_list.append(alarm_id)

        for alarm_id in recover_list:
            del active_alarms[alarm_id]


def refresh_analysis_and_alarms():
    global current_analysis

    analysis = get_analysis_result()

    with analysis_lock:
        current_analysis = analysis

    update_alarm_history(analysis)


def get_active_alarm_list():
    with alarm_lock:
        alarms = []

        for alarm in active_alarms.values():
            alarms.append(normalize_alarm_for_client(alarm))

    alarms.sort(
        key=lambda item: item.get("start_time", ""),
        reverse=True
    )

    return alarms


@app.get("/topology")
def get_topology():
    devices = get_devices()

    return build_topology(devices)


@app.get("/topology/validate")
def get_topology_validation():
    devices = get_devices()

    return validate_topology(devices)


@app.get("/topology/validate/export")
def export_topology_validation():
    devices = get_devices()
    validation = validate_topology(devices)
    rows = []

    for item in validation.get("duplicate_names", []):
        rows.append({
            "category": "重复名称",
            "device": item.get("name", ""),
            "detail": f"出现 {item.get('count', 0)} 次",
            "suggestion": "请确保设备名称唯一，拓扑和报警当前依赖名称匹配。",
        })

    for item in validation.get("duplicate_ips", []):
        rows.append({
            "category": "重复IP",
            "device": item.get("ip", ""),
            "detail": f"出现 {item.get('count', 0)} 次",
            "suggestion": "请检查设备 IP 是否重复配置。",
        })

    for item in validation.get("missing_parents", []):
        rows.append({
            "category": "缺失父级",
            "device": item.get("device", ""),
            "detail": item.get("parent_switch", ""),
            "suggestion": "请修正 parent_switch 或补充对应交换机。",
        })

    for item in validation.get("parent_type_errors", []):
        rows.append({
            "category": "父级类型错误",
            "device": item.get("device", ""),
            "detail": (
                f"{item.get('parent_switch', '')}"
                f" 类型为 {item.get('parent_type', '')}"
            ),
            "suggestion": "parent_switch 应指向 type=switch 的设备。",
        })

    for item in validation.get("cycles", []):
        rows.append({
            "category": "拓扑环路",
            "device": "",
            "detail": " -> ".join(item.get("devices", [])),
            "suggestion": "请断开循环引用，保证上级链路是树状结构。",
        })

    output = []
    fieldnames = ["category", "device", "detail", "suggestion"]
    output.append(",".join(fieldnames))

    for row in rows:
        output.append(",".join(
            [
                '"' + str(row.get(field, "")).replace('"', '""') + '"'
                for field in fieldnames
            ]
        ))

    content = "\ufeff" + "\r\n".join(output)

    return Response(
        content=content,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": (
                "attachment; filename=topology_validation.csv"
            )
        }
    )


@app.get("/rules")
def get_rules():
    return load_rules_config()


@app.post("/rules/reload")
def reload_rules():
    return load_rules_config()


@app.put("/rules")
def update_rules(payload: dict = Body(default={})):
    return save_rules_config(payload)


def analyze_devices(devices):
    alarm_rules = get_alarm_rules_config()
    topology = build_topology(devices)
    topology_nodes = flatten_topology_nodes(topology.get("roots", []))
    node_by_id = {
        node.get("id"): node
        for node in topology_nodes
        if node.get("id") is not None
    }

    for switch_node in topology.get("switches", []):
        node_id = switch_node.get("id")

        if node_id is not None and node_id not in node_by_id:
            node_by_id[node_id] = switch_node

    for device in devices:
        node_id = device.get("id")

        if node_id is not None and node_id not in node_by_id:
            node_by_id[node_id] = build_topology_node(device, {})

    nodes = [
        node_by_id[device.get("id")]
        for device in devices
        if device.get("id") in node_by_id
    ]

    node_by_name = {
        node.get("name"): node
        for node in nodes
        if node.get("name")
    }
    switches = topology.get("switches", [])
    result = []

    # 1. 根因交换机故障：只报最高层离线交换机
    for sw in switches:
        if sw.get("online") is not False:
            continue

        has_parent_offline, parent_name = has_offline_ancestor_node(
            sw,
            node_by_name
        )

        if has_parent_offline:
            continue

        result.append({
            "level": "严重",
            "type": "根因交换机故障",
            "device": sw.get("name"),
            "message": f"{sw.get('name')} 离线，疑似根因故障，可能影响下级 {sw.get('descendant_count', 0)} 台设备。",
            "affected_count": sw.get("descendant_count", 0),
            "offline_count": sw.get("offline_descendant_count", 0),
            "rule": "root_switch_offline",
            "threshold": None,
            "suggestion": "优先检查该交换机电源、上联光纤、上级端口、交换机运行状态。"
        })

    # 2. 交换机在线，但直属下级集中离线
    for sw in switches:
        if sw.get("online") is False:
            continue

        has_parent_offline, parent_name = has_offline_ancestor_node(
            sw,
            node_by_name
        )

        if has_parent_offline:
            continue

        direct_count = sw.get("direct_count", 0)
        direct_offline_count = sw.get("direct_offline_count", 0)

        if not direct_count:
            continue

        if direct_offline_count >= alarm_rules[
            "direct_offline_threshold"
        ]:
            result.append({
                "level": "较重",
                "type": "下级设备集中离线",
                "device": sw.get("name"),
                "message": f"{sw.get('name')} 在线，但直属下级有 {direct_offline_count} 台设备离线，疑似支路网络、供电或现场链路故障。",
                "affected_count": direct_count,
                "offline_count": direct_offline_count,
                "rule": "direct_children_offline",
                "threshold": alarm_rules[
                    "direct_offline_threshold"
                ],
                "suggestion": "检查下级支路交换机、现场供电、无线网桥、网线或光纤链路。"
            })

    # 3. 区域级大面积离线
    areas = {}

    for node in nodes:
        area = node.get("level1") or "未分类"

        if area not in areas:
            areas[area] = []

        areas[area].append(node)

    for area, area_devices in areas.items():
        valid_devices = []

        for node in area_devices:
            has_parent_offline, _ = has_offline_ancestor_node(
                node,
                node_by_name
            )

            if not has_parent_offline:
                valid_devices.append(node)

        offline_devices = [
            d for d in valid_devices
            if d.get("online") is False
        ]

        if len(valid_devices) >= alarm_rules["area_min_devices"]:
            offline_rate = len(offline_devices) / len(valid_devices)

            if offline_rate >= alarm_rules["area_offline_rate"]:
                result.append({
                    "level": "严重",
                    "type": "区域网络异常",
                    "device": area,
                    "message": f"{area} 区域设备大面积离线，离线率达到 {round(offline_rate * 100)}%。",
                    "affected_count": len(valid_devices),
                    "offline_count": len(offline_devices),
                    "rule": "area_offline_rate",
                    "threshold": alarm_rules["area_offline_rate"],
                    "suggestion": "优先检查该区域核心交换机、光纤链路、供电系统、上级网络。"
                })

    # 4. 单点设备离线
    for node in nodes:
        if node.get("online") is not False:
            continue

        if node.get("type") == "switch":
            continue

        has_parent_offline, parent_name = has_offline_ancestor_node(
            node,
            node_by_name
        )

        if has_parent_offline:
            continue

        device_type = node.get("type", "")
        alarm_type = "单点设备离线"
        suggestion = "检查设备供电、网线、交换机端口、IP地址是否变更。"
        message = f"{node.get('name')} 当前离线，未发现上级交换机离线。"

        if device_type == "camera":
            alarm_type = "视频设备离线"
            message = f"{node.get('name')} 视频设备离线，未发现上级交换机离线，疑似摄像机供电、网线或接入端口异常。"
            suggestion = "检查摄像机电源、PoE/电源模块、网线、交换机端口、摄像机IP和现场防护箱。"
        elif device_type in {"rtu", "plc"}:
            alarm_type = "数据采集链路异常"
            message = f"{node.get('name')} 数据采集设备离线，未发现上级交换机离线，疑似采集链路、现场控制器或供电异常。"
            suggestion = "检查RTU/PLC供电、采集网关、通信模块、交换机端口、现场链路和设备运行状态。"

        result.append({
            "level": "一般",
            "type": alarm_type,
            "device": node.get("name"),
            "message": message,
            "affected_count": 1,
            "offline_count": 1,
            "rule": "single_device_offline",
            "threshold": None,
            "suggestion": suggestion
        })

    return result


@app.get("/analysis")
def get_analysis():
    with analysis_lock:
        analysis = list(current_analysis)

    if analysis:
        return analysis

    return get_analysis_result()


@app.get("/alarms")
def get_alarms():
    return get_active_alarm_list()


@app.get("/maintenance/list")
def get_maintenance_list():
    generate_time = time.strftime("%Y-%m-%d %H:%M:%S")
    devices = load_devices()
    device_by_name = {
        device.get("name"): device
        for device in devices
        if device.get("name")
    }
    level_rank = {
        "严重": 0,
        "较重": 1,
        "一般": 2,
    }

    with alarm_lock:
        alarms = [
            alarm.copy()
            for alarm in active_alarms.values()
        ]

    tasks = []

    for alarm in alarms:
        device_name = alarm.get("device", "")
        device = device_by_name.get(device_name, {})
        duration_seconds = duration_from(
            alarm.get("start_time", "")
        )

        if duration_seconds == "":
            duration_seconds = 0

        area = (
            device.get("level2")
            or device.get("level1")
            or "未分类"
        )

        tasks.append({
            "index": 0,
            "alarm_id": alarm.get("alarm_id", ""),
            "level": alarm.get("level", ""),
            "area": area,
            "device": device_name,
            "device_type": device.get("type", ""),
            "ip": device.get("ip", ""),
            "fault_type": alarm.get("type", ""),
            "message": alarm.get("message", ""),
            "affected_count": alarm.get("affected_count", 0),
            "start_time": alarm.get("start_time", ""),
            "duration_seconds": duration_seconds,
            "duration_text": format_duration_text(duration_seconds),
            "acknowledged": alarm.get("acknowledged", False),
            "handling_status": alarm.get(
                "handling_status",
                "未确认"
            ),
            "assigned_user": alarm.get("assigned_user", ""),
            "handled_user": alarm.get("handled_user", ""),
            "workflow_bucket": get_alarm_workflow_bucket(alarm),
            "suggestion": alarm.get("suggestion", ""),
        })

    tasks.sort(
        key=lambda item: (
            level_rank.get(item.get("level"), 99),
            -int(item.get("affected_count") or 0),
            -int(item.get("duration_seconds") or 0),
        )
    )

    for index, task in enumerate(tasks, start=1):
        task["index"] = index

    summary = {
        "total": len(tasks),
        "serious": len([
            task for task in tasks
            if task.get("level") == "严重"
        ]),
        "medium": len([
            task for task in tasks
            if task.get("level") == "较重"
        ]),
        "normal": len([
            task for task in tasks
            if task.get("level") == "一般"
        ]),
        "unconfirmed": len([
            task for task in tasks
            if not task.get("handling_status")
            or task.get("handling_status") == "未确认"
        ]),
        "review_pending": len([
            task for task in tasks
            if task.get("workflow_bucket") == "待复核"
        ]),
    }

    return {
        "generate_time": generate_time,
        "summary": summary,
        "tasks": tasks,
    }


@app.get("/push/pending")
def get_push_pending(level: str = "严重"):
    allowed_levels = {"严重", "较重", "一般", "all"}

    if level not in allowed_levels:
        raise HTTPException(
            status_code=400,
            detail="level 只能是：严重、较重、一般、all"
        )

    alarms = []

    for alarm in get_active_alarm_list():
        if alarm.get("handling_status") == "误报":
            continue

        if level != "all" and alarm.get("level") != level:
            continue

        device_info = get_device_push_info(
            alarm.get("device", ""),
            alarm.get("area", "")
        )

        alarms.append({
            "alarm_id": alarm.get("alarm_id", ""),
            "level": alarm.get("level", ""),
            "type": alarm.get("type", ""),
            "device": alarm.get("device", ""),
            "area": alarm.get("area", "") or device_info.get("area", ""),
            "ip": device_info.get("ip", ""),
            "device_type": (
                alarm.get("device_type", "")
                or device_info.get("device_type", "")
            ),
            "parent_switch": device_info.get("parent_switch", ""),
            "level1": device_info.get("level1", ""),
            "level2": device_info.get("level2", ""),
            "level3": device_info.get("level3", ""),
            "message": alarm.get("message", ""),
            "affected_count": alarm.get("affected_count", 0),
            "offline_count": alarm.get("offline_count", 0),
            "start_time": alarm.get("start_time", ""),
            "duration_seconds": alarm.get("duration_seconds", 0),
            "duration_text": alarm.get("duration_text", ""),
            "suggestion": alarm.get("suggestion", ""),
            "handling_status": alarm.get("handling_status", ""),
            "workflow_bucket": alarm.get("workflow_bucket", ""),
        })

    return {
        "generate_time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "platform": "柔远作业区数字化运维平台",
        "purpose": "mobile_push_pending",
        "alarms": alarms,
    }


@app.get("/push/recovered")
def get_push_recovered(minutes: int = 60):
    if minutes < 1:
        raise HTTPException(
            status_code=400,
            detail="minutes 必须大于等于 1"
        )

    now_ts = time.time()
    earliest_ts = now_ts - minutes * 60
    recovered = []

    for row in read_history_rows():
        if row.get("status") != "已恢复":
            continue

        recover_time = row.get("recover_time", "")
        recover_ts = parse_time(recover_time)

        if recover_ts is None or recover_ts < earliest_ts or recover_ts > now_ts:
            continue

        duration_seconds = row.get("duration_seconds", "")
        device_info = get_device_push_info(
            row.get("device", ""),
            row.get("area", "")
        )

        recovered.append({
            "alarm_id": row.get("alarm_id", ""),
            "device": row.get("device", ""),
            "area": row.get("area", "") or device_info.get("area", ""),
            "ip": device_info.get("ip", ""),
            "device_type": (
                row.get("device_type", "")
                or device_info.get("device_type", "")
            ),
            "parent_switch": device_info.get("parent_switch", ""),
            "level1": device_info.get("level1", ""),
            "level2": device_info.get("level2", ""),
            "level3": device_info.get("level3", ""),
            "type": row.get("type", ""),
            "level": row.get("level", ""),
            "message": row.get("message", ""),
            "start_time": row.get("start_time", ""),
            "recover_time": recover_time,
            "duration_seconds": duration_seconds,
            "duration_text": format_duration_text(duration_seconds),
        })

    recovered.sort(
        key=lambda item: item.get("recover_time", ""),
        reverse=True
    )

    return {
        "generate_time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "platform": "柔远作业区数字化运维平台",
        "purpose": "mobile_push_recovered",
        "minutes": minutes,
        "recovered": recovered,
    }


@app.get("/push/maintenance")
def get_push_maintenance():
    maintenance = get_maintenance_list()
    source_summary = maintenance.get("summary", {})
    source_tasks = maintenance.get("tasks", [])
    summary = {
        "total": source_summary.get("total", 0),
        "serious": source_summary.get("serious", 0),
        "medium": source_summary.get("medium", 0),
        "normal": source_summary.get("normal", 0),
        "unconfirmed": source_summary.get("unconfirmed", 0),
        "review": source_summary.get("review_pending", 0),
    }
    tasks = []

    for task in source_tasks[:10]:
        device_info = get_device_push_info(
            task.get("device", ""),
            task.get("area", "")
        )

        tasks.append({
            "alarm_id": task.get("alarm_id", ""),
            "level": task.get("level", ""),
            "type": task.get("fault_type", ""),
            "device": task.get("device", ""),
            "area": task.get("area", "") or device_info.get("area", ""),
            "ip": task.get("ip", "") or device_info.get("ip", ""),
            "device_type": (
                task.get("device_type", "")
                or device_info.get("device_type", "")
            ),
            "parent_switch": device_info.get("parent_switch", ""),
            "level1": device_info.get("level1", ""),
            "level2": device_info.get("level2", ""),
            "level3": device_info.get("level3", ""),
            "message": task.get("message", ""),
            "affected_count": task.get("affected_count", 0),
            "offline_count": task.get("offline_count", 0),
            "start_time": task.get("start_time", ""),
            "duration_seconds": task.get("duration_seconds", 0),
            "duration_text": task.get("duration_text", ""),
            "suggestion": task.get("suggestion", ""),
            "handling_status": task.get("handling_status", ""),
            "workflow_bucket": task.get("workflow_bucket", ""),
        })

    if summary["total"]:
        text = (
            f"今日待处理故障 {summary['total']} 项，其中严重 "
            f"{summary['serious']} 项、较重 {summary['medium']} 项、"
            f"一般 {summary['normal']} 项。"
        )
    else:
        text = "当前无待处理故障"

    return {
        "generate_time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "platform": "柔远作业区数字化运维平台",
        "purpose": "mobile_push_maintenance",
        "summary": summary,
        "tasks": tasks,
        "text": text,
    }


@app.post("/alarms/{alarm_id}/ack")
def acknowledge_alarm(alarm_id: str, payload: dict = Body(default={})):
    now_str = time.strftime("%Y-%m-%d %H:%M:%S")
    ack_user = str(payload.get("ack_user") or "").strip()
    remark = str(payload.get("remark") or "").strip()

    if not ack_user:
        raise HTTPException(
            status_code=400,
            detail="确认人不能为空"
        )

    with alarm_lock:
        alarm = active_alarms.get(alarm_id)

        if not alarm:
            raise HTTPException(
                status_code=404,
                detail="报警不存在或已恢复"
            )

        alarm["acknowledged"] = True
        alarm["ack_time"] = now_str
        alarm["ack_user"] = ack_user
        alarm["handling_status"] = "已确认"
        alarm["remark"] = remark

        result = alarm.copy()

    save_alarm_history_event(result, "已确认")

    return result


@app.post("/history/{alarm_id}/ack")
def acknowledge_history_alarm(
    alarm_id: str,
    payload: dict = Body(default={})
):
    now_str = time.strftime("%Y-%m-%d %H:%M:%S")
    start_time = str(payload.get("start_time") or "").strip()
    ack_user = str(payload.get("ack_user") or "").strip()
    remark = str(payload.get("remark") or "").strip()

    if not start_time:
        raise HTTPException(
            status_code=400,
            detail="告警开始时间不能为空"
        )

    if not ack_user:
        raise HTTPException(
            status_code=400,
            detail="确认人不能为空"
        )

    incident_rows = [
        row
        for row in read_history_rows()
        if (
            row.get("alarm_id") == alarm_id
            and row.get("start_time") == start_time
        )
    ]

    if not incident_rows:
        raise HTTPException(
            status_code=404,
            detail="未找到对应历史告警"
        )

    latest = incident_rows[-1].copy()
    already_acknowledged = (
        str(latest.get("acknowledged", "")).lower() == "true"
        or latest.get("handling_status")
        in {"已确认", "已派发", "处理中", "已处理", "误报"}
    )

    if already_acknowledged:
        return latest

    latest["acknowledged"] = True
    latest["ack_time"] = now_str
    latest["ack_user"] = ack_user
    latest["handling_status"] = "已确认"
    latest["remark"] = remark or latest.get("remark", "")

    save_alarm_history_event(latest, "已确认")

    return latest


@app.post("/alarms/{alarm_id}/status")
def update_alarm_status(alarm_id: str, payload: dict = Body(default={})):
    allowed_statuses = {
        "已确认",
        "已派发",
        "处理中",
        "已处理",
        "误报",
    }
    now_str = time.strftime("%Y-%m-%d %H:%M:%S")
    handling_status = str(
        payload.get("handling_status") or ""
    ).strip()
    handled_user = str(
        payload.get("handled_user") or ""
    ).strip()
    assigned_user = str(
        payload.get("assigned_user") or ""
    ).strip()
    fault_reason = str(
        payload.get("fault_reason") or ""
    ).strip()
    action_taken = str(
        payload.get("action_taken") or ""
    ).strip()
    review_user = str(
        payload.get("review_user") or ""
    ).strip()
    review_result = str(
        payload.get("review_result") or ""
    ).strip()
    remark = str(payload.get("remark") or "").strip()

    if handling_status not in allowed_statuses:
        raise HTTPException(
            status_code=400,
            detail="处理状态只能是：已确认、已派发、处理中、已处理、误报"
        )

    if not handled_user:
        raise HTTPException(
            status_code=400,
            detail="处理人不能为空"
        )

    with alarm_lock:
        alarm = active_alarms.get(alarm_id)

        if not alarm:
            raise HTTPException(
                status_code=404,
                detail="报警不存在或已恢复"
            )

        alarm["acknowledged"] = True
        alarm["ack_time"] = alarm.get("ack_time") or now_str
        alarm["ack_user"] = alarm.get("ack_user") or handled_user
        if handling_status == "已派发":
            alarm["assigned_time"] = now_str
            alarm["assigned_user"] = assigned_user or handled_user
        alarm["handling_status"] = handling_status
        if handling_status in {"处理中", "已处理", "误报"}:
            alarm["handled_time"] = now_str
        alarm["handled_user"] = handled_user
        alarm["fault_reason"] = fault_reason
        alarm["action_taken"] = action_taken
        if review_user or review_result:
            alarm["review_time"] = now_str
            alarm["review_user"] = review_user
            alarm["review_result"] = review_result
        alarm["remark"] = remark

        result = alarm.copy()

    save_alarm_history_event(result, handling_status)

    return result


def get_analysis_result():
    return analyze_devices(get_devices())


def query_history_rows(
    status="",
    level="",
    device="",
    area="",
    start_time="",
    end_time="",
    limit=100
):
    result = []

    for item in read_history_rows():
        if status and item.get("status") != status:
            continue

        if level and item.get("level") != level:
            continue

        if device and device not in item.get("device", ""):
            continue

        if area and area not in item.get("area", ""):
            continue

        event_time = (
            item.get("recover_time")
            or item.get("ack_time")
            or item.get("start_time")
        )

        if start_time and event_time < start_time:
            continue

        if end_time and event_time > end_time:
            continue

        result.append(item)

    result.reverse()

    return result[:limit]


@app.get("/history")
def get_history(
    status: str = Query(default=""),
    level: str = Query(default=""),
    device: str = Query(default=""),
    area: str = Query(default=""),
    start_time: str = Query(default=""),
    end_time: str = Query(default=""),
    limit: int = Query(default=100, ge=1, le=1000)
):
    return query_history_rows(
        status=status,
        level=level,
        device=device,
        area=area,
        start_time=start_time,
        end_time=end_time,
        limit=limit
    )


@app.get("/history/data-quality")
def history_data_quality():
    return get_history_data_quality()


@app.post("/history/rebuild-derived")
def rebuild_history_derived():
    quality = get_history_data_quality()

    if not quality.get("header_match"):
        raise HTTPException(
            status_code=400,
            detail="alarm_history.csv 表头不匹配，请先运行迁移脚本"
        )

    if (
        quality.get("invalid_column_count", 0)
        or quality.get("incident_in_device_count", 0)
        or quality.get("invalid_time_count", 0)
    ):
        raise HTTPException(
            status_code=400,
            detail="alarm_history.csv 数据质量异常，请先修复迁移错误"
        )

    return rebuild_v4_derived_data()


@app.get("/history/export")
def export_history(
    status: str = Query(default=""),
    level: str = Query(default=""),
    device: str = Query(default=""),
    area: str = Query(default=""),
    start_time: str = Query(default=""),
    end_time: str = Query(default="")
):
    rows = query_history_rows(
        status=status,
        level=level,
        device=device,
        area=area,
        start_time=start_time,
        end_time=end_time,
        limit=10000
    )
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=HISTORY_FIELDS)
    writer.writeheader()

    for row in rows:
        writer.writerow({
            field: row.get(field, "")
            for field in HISTORY_FIELDS
        })

    content = "\ufeff" + output.getvalue()

    return Response(
        content=content,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": (
                "attachment; filename=alarm_history_export.csv"
            )
        }
    )


def normalize_report_date(value):
    if not value:
        return time.strftime("%Y-%m-%d")

    try:
        return time.strftime(
            "%Y-%m-%d",
            time.strptime(value, "%Y-%m-%d")
        )
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail="日期格式应为 YYYY-MM-DD"
        )


def normalize_report_month(value):
    if not value:
        return time.strftime("%Y-%m")

    try:
        return time.strftime(
            "%Y-%m",
            time.strptime(value, "%Y-%m")
        )
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail="月份格式应为 YYYY-MM"
        )


def normalize_period_dates(start_date="", end_date=""):
    today = date.today()

    try:
        end_value = (
            datetime.strptime(end_date, "%Y-%m-%d").date()
            if end_date
            else today
        )
        start_value = (
            datetime.strptime(start_date, "%Y-%m-%d").date()
            if start_date
            else end_value - timedelta(days=29)
        )
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail="日期格式应为 YYYY-MM-DD"
        )

    if start_value > end_value:
        raise HTTPException(
            status_code=400,
            detail="开始日期不能晚于结束日期"
        )

    return (
        start_value.strftime("%Y-%m-%d"),
        end_value.strftime("%Y-%m-%d"),
        (end_value - start_value).days + 1,
    )


def is_date_in_period(value, start_date, end_date):
    if not value:
        return False

    event_date = str(value)[:10]
    return start_date <= event_date <= end_date


def get_history_event_time(row):
    status = row.get("status", "")

    if status == "已恢复":
        return row.get("recover_time") or row.get("start_time", "")

    if status == "已派发":
        return (
            row.get("assigned_time")
            or row.get("ack_time")
            or row.get("start_time", "")
        )

    if status in {"处理中", "已处理", "误报"}:
        return (
            row.get("handled_time")
            or row.get("ack_time")
            or row.get("start_time", "")
        )

    if status == "已确认":
        return row.get("ack_time") or row.get("start_time", "")

    return row.get("start_time", "")


def count_unique_alarms(rows, predicate):
    keys = set()

    for index, row in enumerate(rows):
        if not predicate(row):
            continue

        key = incident_identity(row)
        keys.add(key)

    return len(keys)


def get_report_device_snapshot():
    try:
        all_devices = load_all_devices()

        if not isinstance(all_devices, list):
            all_devices = []
    except (OSError, json.JSONDecodeError, TypeError):
        all_devices = []

    try:
        devices_with_status = apply_device_status([
            device.copy()
            for device in all_devices
            if isinstance(device, dict)
        ])
    except (OSError, json.JSONDecodeError, TypeError, KeyError, ValueError):
        devices_with_status = []

    status_counts = {
        "online": 0,
        "offline": 0,
        "suspected_offline": 0,
        "unknown": 0,
        "disabled": 0,
    }

    for device in devices_with_status:
        status = device.get("status", STATUS_UNKNOWN)

        if status in status_counts:
            status_counts[status] += 1
        else:
            status_counts["unknown"] += 1

    monitored_count = max(0, len(all_devices) - status_counts["disabled"])
    online_rate = (
        round(status_counts["online"] / monitored_count * 100, 1)
        if monitored_count
        else 0
    )

    return {
        "device_total": len(all_devices),
        "enabled_device_count": monitored_count,
        "online_count": status_counts["online"],
        "offline_count": status_counts["offline"],
        "online_rate": online_rate,
    }


def build_daily_report(report_date):
    history = read_history_rows()
    day_rows = [
        row
        for row in history
        if is_same_date(get_history_event_time(row), report_date)
    ]
    occurred_rows = alarm_occurrence_rows(day_rows)
    recovered_rows = [
        row for row in day_rows
        if row.get("status") == "已恢复"
    ]
    latest_by_incident = {}

    for row in history:
        incident_key = incident_identity(row)
        latest_by_incident[incident_key] = row

    faults = []

    for row in occurred_rows:
        incident_key = incident_identity(row)
        latest = latest_by_incident.get(incident_key, row)
        faults.append({
            "alarm_id": row.get("alarm_id", ""),
            "device": row.get("device", ""),
            "area": row.get("area", ""),
            "device_type": row.get("device_type", ""),
            "type": row.get("type", ""),
            "level": row.get("level", ""),
            "message": row.get("message", ""),
            "start_time": row.get("start_time", ""),
            "recover_time": latest.get("recover_time", ""),
            "duration_seconds": latest.get("duration_seconds", ""),
            "duration_text": format_duration_text(
                latest.get("duration_seconds", 0)
            ),
            "acknowledged": latest.get("acknowledged", ""),
            "ack_time": latest.get("ack_time", ""),
            "ack_user": latest.get("ack_user", ""),
            "handling_status": latest.get("handling_status", ""),
            "handled_user": latest.get("handled_user", ""),
            "fault_reason": latest.get("fault_reason", ""),
            "action_taken": latest.get("action_taken", ""),
            "remark": latest.get("remark", ""),
        })

    faults.sort(
        key=lambda item: item.get("start_time", ""),
        reverse=True
    )

    with alarm_lock:
        active_alarm_rows = [
            normalize_alarm_for_client(alarm)
            for alarm in active_alarms.values()
        ]

    review_total = len([
        alarm
        for alarm in active_alarm_rows
        if (
            alarm.get("workflow_bucket") == "待复核"
            or alarm.get("handling_status") == "已处理"
        )
    ])
    device_summary = get_report_device_snapshot()
    duration = average_duration(recovered_rows)
    incident_latest_rows = [
        latest_by_incident.get(
            incident_identity(row),
            row
        )
        for row in occurred_rows
    ]
    summary = {
        **device_summary,
        "alarm_total": len(occurred_rows),
        "recovered_total": len(recovered_rows),
        "active_alarm_total": len(active_alarm_rows),
        "confirmed_total": count_unique_alarms(
            incident_latest_rows,
            lambda row: (
                row.get("status") == "已确认"
                or str(row.get("acknowledged", "")).lower() == "true"
            )
        ),
        "assigned_total": count_unique_alarms(
            incident_latest_rows,
            lambda row: (
                row.get("status") == "已派发"
                or row.get("handling_status") == "已派发"
            )
        ),
        "processing_total": count_unique_alarms(
            incident_latest_rows,
            lambda row: row.get("handling_status") == "处理中"
        ),
        "handled_total": count_unique_alarms(
            incident_latest_rows,
            lambda row: row.get("handling_status") == "已处理"
        ),
        "false_alarm_total": count_unique_alarms(
            incident_latest_rows,
            lambda row: row.get("handling_status") == "误报"
        ),
        "review_total": review_total,
        "average_duration_text": duration["text"],
    }
    suggestion_summary = {
        **summary,
        "serious_total": len([
            row for row in occurred_rows
            if row.get("level") == "严重"
        ]),
    }

    return {
        "report_type": "daily",
        "date": report_date,
        "generate_time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "summary": summary,
        "faults": faults,
        "level_summary": summarize_counts(occurred_rows, "level"),
        "type_summary": summarize_counts(occurred_rows, "type"),
        "area_summary": summarize_counts(occurred_rows, "area"),
        "suggestions": build_report_suggestions(
            "daily",
            suggestion_summary
        ),
    }


def build_monthly_report(report_month):
    history = read_history_rows()
    month_rows = [
        row
        for row in history
        if (
            is_same_month(row.get("start_time"), report_month)
            or is_same_month(row.get("recover_time"), report_month)
        )
    ]
    occurred_rows = [
        row for row in alarm_occurrence_rows(month_rows)
        if is_same_month(row.get("start_time"), report_month)
    ]
    recovered_rows = [
        row for row in month_rows
        if (
            row.get("status") == "已恢复"
            and is_same_month(row.get("recover_time"), report_month)
        )
    ]
    trend_counts = {}

    for row in occurred_rows:
        day = str(row.get("start_time") or "")[:10]

        if day:
            trend_counts.setdefault(
                day,
                {"date": day, "alarm_count": 0, "recovered_count": 0}
            )
            trend_counts[day]["alarm_count"] += 1

    for row in recovered_rows:
        day = str(row.get("recover_time") or "")[:10]

        if day:
            trend_counts.setdefault(
                day,
                {"date": day, "alarm_count": 0, "recovered_count": 0}
            )
            trend_counts[day]["recovered_count"] += 1

    daily_trend = [
        trend_counts[key]
        for key in sorted(trend_counts)
    ]
    top_devices = summarize_counts(occurred_rows, "device", limit=10)
    top_areas = summarize_counts(occurred_rows, "area", limit=10)
    duration = average_duration(recovered_rows)
    summary = {
        "device_total": get_report_device_snapshot()["device_total"],
        "alarm_total": len(occurred_rows),
        "recovered_total": len(recovered_rows),
        "serious_total": len([
            row for row in occurred_rows
            if row.get("level") == "严重"
        ]),
        "medium_total": len([
            row for row in occurred_rows
            if row.get("level") == "较重"
        ]),
        "normal_total": len([
            row for row in occurred_rows
            if row.get("level") == "一般"
        ]),
        "handled_total": count_unique_alarms(
            month_rows,
            lambda row: row.get("handling_status") == "已处理"
        ),
        "false_alarm_total": count_unique_alarms(
            month_rows,
            lambda row: row.get("handling_status") == "误报"
        ),
        "average_duration_text": duration["text"],
    }

    return {
        "report_type": "monthly",
        "month": report_month,
        "generate_time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "summary": summary,
        "daily_trend": daily_trend,
        "top_devices": top_devices,
        "top_areas": top_areas,
        "type_summary": summarize_counts(occurred_rows, "type"),
        "level_summary": summarize_counts(occurred_rows, "level"),
        "suggestions": build_report_suggestions(
            "monthly",
            summary,
            top_areas=top_areas,
            top_devices=top_devices
        ),
    }


def build_report_csv(report):
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["报表", "项目", "数值", "说明"])

    for key, value in report.get("summary", {}).items():
        writer.writerow(["摘要", key, value, ""])

    if report.get("report_type") == "daily":
        for fault in report.get("faults", []):
            writer.writerow([
                "故障清单",
                fault.get("device", ""),
                fault.get("type", ""),
                " | ".join([
                    fault.get("level", ""),
                    fault.get("area", ""),
                    fault.get("start_time", ""),
                    fault.get("handling_status", ""),
                    fault.get("duration_text", ""),
                ]),
            ])

        summary_sections = [
            ("等级汇总", "level_summary"),
            ("类型汇总", "type_summary"),
            ("区域汇总", "area_summary"),
        ]
    else:
        for item in report.get("daily_trend", []):
            writer.writerow([
                "每日趋势",
                item.get("date", ""),
                item.get("alarm_count", 0),
                f"恢复 {item.get('recovered_count', 0)}",
            ])

        summary_sections = [
            ("高频设备", "top_devices"),
            ("高频区域", "top_areas"),
            ("类型汇总", "type_summary"),
            ("等级汇总", "level_summary"),
        ]

    for section_name, field in summary_sections:
        for item in report.get(field, []):
            writer.writerow([
                section_name,
                item.get("name", ""),
                item.get("count", 0),
                "",
            ])

    for suggestion in report.get("suggestions", []):
        writer.writerow(["系统建议", suggestion, "", ""])

    return "\ufeff" + output.getvalue()


def get_period_devices():
    try:
        devices = load_all_devices()
    except (OSError, json.JSONDecodeError, TypeError):
        return []

    return [
        device
        for device in devices
        if isinstance(device, dict)
    ]


def get_incident_latest_rows(history):
    latest_by_incident = {}

    for row in history:
        key = incident_identity(row)
        latest_by_incident[key] = row

    return latest_by_incident


def get_period_typical_cases(occurred_rows, latest_by_incident):
    candidates = []

    for row in occurred_rows:
        key = incident_identity(row)
        latest = latest_by_incident.get(key, row)

        try:
            duration_seconds = int(
                float(latest.get("duration_seconds") or 0)
            )
        except (TypeError, ValueError):
            duration_seconds = 0

        fault_type = row.get("type", "")
        message = row.get("message", "")
        has_network_scope = (
            any(
                keyword in fault_type
                for keyword in ("交换机", "区域", "集中离线")
            )
            or any(
                keyword in message
                for keyword in ("影响下级", "区域网络异常", "集中离线")
            )
        )
        has_action = bool(
            latest.get("fault_reason")
            or latest.get("action_taken")
        )
        score = (
            1000 if row.get("level") == "严重" else
            500 if row.get("level") == "较重" else
            0
        )
        score += min(duration_seconds // 60, 500)
        score += 300 if has_network_scope else 0
        score += 200 if has_action else 0

        if has_network_scope:
            value = (
                "该案例体现了平台通过拓扑关系辅助定位上级网络故障，"
                "减少逐台排查工作量。"
            )
        elif has_action:
            value = (
                "该案例形成了故障原因和处置措施记录，"
                "可为同类问题复用处置经验。"
            )
        elif duration_seconds >= 3600:
            value = (
                "该案例体现了平台对长时间未恢复问题的持续跟踪能力，"
                "有助于维护人员安排处置优先级。"
            )
        else:
            value = (
                "该案例体现了平台对设备异常的自动发现和过程留痕能力。"
            )

        candidates.append({
            "_score": score,
            "device": row.get("device", ""),
            "area": row.get("area", ""),
            "type": fault_type,
            "level": row.get("level", ""),
            "start_time": row.get("start_time", ""),
            "recover_time": latest.get("recover_time", ""),
            "duration_text": format_duration_text(duration_seconds),
            "message": message,
            "fault_reason": latest.get("fault_reason", ""),
            "action_taken": latest.get("action_taken", ""),
            "value": value,
        })

    candidates.sort(
        key=lambda item: (
            -item["_score"],
            item.get("start_time", "")
        )
    )

    result = []

    for item in candidates[:5]:
        result.append({
            key: value
            for key, value in item.items()
            if key != "_score"
        })

    return result


def build_period_stats(start_date, end_date):
    start_date, end_date, run_days = normalize_period_dates(
        start_date,
        end_date
    )
    devices = get_period_devices()
    history = read_history_rows()
    occurred_rows = [
        row
        for row in alarm_occurrence_rows(history)
        if is_date_in_period(
            row.get("start_time"),
            start_date,
            end_date
        )
    ]
    recovered_rows = [
        row
        for row in history
        if (
            row.get("status") == "已恢复"
            and is_date_in_period(
                row.get("recover_time") or row.get("start_time"),
                start_date,
                end_date
            )
        )
    ]
    period_event_rows = [
        row
        for row in history
        if is_date_in_period(
            get_history_event_time(row),
            start_date,
            end_date
        )
    ]
    latest_by_incident = get_incident_latest_rows(history)
    period_incident_latest = []

    for row in occurred_rows:
        key = incident_identity(row)
        period_incident_latest.append(
            latest_by_incident.get(key, row)
        )

    with alarm_lock:
        active_alarm_rows = [
            normalize_alarm_for_client(alarm)
            for alarm in active_alarms.values()
        ]

    review_total = len([
        alarm
        for alarm in active_alarm_rows
        if alarm.get("workflow_bucket") == "待复核"
    ])
    average = average_duration(recovered_rows)
    durations = []

    for row in recovered_rows:
        try:
            durations.append(
                max(0, int(float(row.get("duration_seconds") or 0)))
            )
        except (TypeError, ValueError):
            continue

    max_duration_seconds = max(durations) if durations else 0
    basic = {
        "run_days": run_days,
        "device_total": len(devices),
        "enabled_device_total": len([
            device
            for device in devices
            if str(device.get("enabled", "1")) != "0"
        ]),
        "camera_total": len([
            device for device in devices
            if device.get("type") == "camera"
        ]),
        "rtu_total": len([
            device for device in devices
            if device.get("type") == "rtu"
        ]),
        "plc_total": len([
            device for device in devices
            if device.get("type") == "plc"
        ]),
        "switch_total": len([
            device for device in devices
            if device.get("type") == "switch"
        ]),
        "server_total": len([
            device for device in devices
            if device.get("type") == "server"
        ]),
    }
    alarm_summary = {
        "alarm_total": len(occurred_rows),
        "recovered_total": len(recovered_rows),
        "active_alarm_total": len(active_alarm_rows),
        "serious_total": len([
            row for row in occurred_rows
            if row.get("level") == "严重"
        ]),
        "medium_total": len([
            row for row in occurred_rows
            if row.get("level") == "较重"
        ]),
        "normal_total": len([
            row for row in occurred_rows
            if row.get("level") == "一般"
        ]),
        "confirmed_total": count_unique_alarms(
            period_incident_latest,
            lambda row: (
                row.get("status") == "已确认"
                or str(row.get("acknowledged", "")).lower() == "true"
            )
        ),
        "assigned_total": count_unique_alarms(
            period_event_rows,
            lambda row: (
                row.get("status") == "已派发"
                or row.get("handling_status") == "已派发"
            )
        ),
        "processing_total": count_unique_alarms(
            period_event_rows,
            lambda row: row.get("handling_status") == "处理中"
        ),
        "handled_total": count_unique_alarms(
            period_event_rows,
            lambda row: row.get("handling_status") == "已处理"
        ),
        "false_alarm_total": count_unique_alarms(
            period_event_rows,
            lambda row: row.get("handling_status") == "误报"
        ),
        "review_total": review_total,
        "average_duration_text": average["text"],
        "max_duration_text": format_duration_text(max_duration_seconds),
    }
    trend = {}

    for row in occurred_rows:
        day = str(row.get("start_time", ""))[:10]
        trend.setdefault(day, {
            "date": day,
            "alarm_count": 0,
            "recovered_count": 0,
            "serious_count": 0,
            "handled_count": 0,
        })
        trend[day]["alarm_count"] += 1

        if row.get("level") == "严重":
            trend[day]["serious_count"] += 1

    for row in recovered_rows:
        day = str(
            row.get("recover_time") or row.get("start_time", "")
        )[:10]
        trend.setdefault(day, {
            "date": day,
            "alarm_count": 0,
            "recovered_count": 0,
            "serious_count": 0,
            "handled_count": 0,
        })
        trend[day]["recovered_count"] += 1

    for row in period_event_rows:
        if row.get("handling_status") != "已处理":
            continue

        day = str(get_history_event_time(row))[:10]
        trend.setdefault(day, {
            "date": day,
            "alarm_count": 0,
            "recovered_count": 0,
            "serious_count": 0,
            "handled_count": 0,
        })
        trend[day]["handled_count"] += 1

    daily_trend = [
        trend[key]
        for key in sorted(trend)
        if key
    ]
    top_fault_devices = summarize_counts(
        occurred_rows,
        "device",
        limit=10
    )
    top_fault_areas = summarize_counts(
        occurred_rows,
        "area",
        limit=10
    )
    fault_type_summary = summarize_counts(occurred_rows, "type")
    level_summary = summarize_counts(occurred_rows, "level")
    device_type_summary = summarize_counts(
        occurred_rows,
        "device_type"
    )
    typical_cases = get_period_typical_cases(
        occurred_rows,
        latest_by_incident
    )
    estimated_saved_minutes = run_days * 25
    efficiency_estimate = {
        "manual_check_minutes_before": 30,
        "manual_check_minutes_after": 5,
        "saved_minutes_per_day": 25,
        "estimated_saved_minutes": estimated_saved_minutes,
        "estimated_saved_hours": round(
            estimated_saved_minutes / 60,
            1
        ),
    }
    period_summary = (
        f"本周期为 {start_date} 至 {end_date}，共 {run_days} 天，"
        f"平台纳入监测设备 {basic['device_total']} 台，其中摄像机"
        f" {basic['camera_total']} 台、RTU {basic['rtu_total']} 台、"
        f"PLC {basic['plc_total']} 台、交换机 {basic['switch_total']} 台、"
        f"服务器 {basic['server_total']} 台。周期内累计识别告警"
        f" {alarm_summary['alarm_total']} 条，恢复"
        f" {alarm_summary['recovered_total']} 条。"
    )
    effect_summary = (
        "运行周期内，平台通过在线监测、拓扑归因和闭环管理，"
        f"辅助识别严重故障 {alarm_summary['serious_total']} 条、"
        f"较重故障 {alarm_summary['medium_total']} 条、一般故障"
        f" {alarm_summary['normal_total']} 条，为维护人员快速掌握"
        "设备异常和安排处置任务提供了数据支撑。"
    )
    management_value = (
        "平台将原本分散的设备状态查看、故障确认、任务派发、"
        "处理跟踪和历史统计整合到统一流程中，提升了数字化设备"
        "运维透明度和闭环管理水平。"
    )
    next_step = (
        "后续将继续完善运行周期数据积累、典型故障案例库、"
        "重复故障治理分析和多终端协同使用能力，进一步提升平台"
        "推广应用价值。"
    )
    value_engine = {
        "available": False,
        "event_stats": {},
        "defect_stats": {},
        "health_summary": {},
        "health_ranking": {},
        "analysis": {},
        "priority_today": {},
        "value_summary": {},
        "paper_text": "",
    }

    try:
        event_snapshot = current_events_snapshot(write_snapshot=False)
        defect_snapshot = current_defects_snapshot(write_snapshot=False)
        health = asset_engine.health_summary(current_health_scores())
        priority = asset_engine.build_priority(
            event_snapshot.get("events", []),
            defect_snapshot.get("defects", [])
        )
        value = asset_engine.value_summary(load_ledger_records())
        analysis = build_unified_analysis(
            start_date=start_date,
            end_date=end_date
        )
        value_engine = {
            "available": True,
            "event_stats": event_snapshot.get("stats", {}),
            "defect_stats": defect_snapshot.get("stats", {}),
            "health_summary": health,
            "health_ranking": asset_engine.health_ranking(current_health_scores()),
            "analysis": analysis,
            "priority_today": priority,
            "value_summary": value,
            "paper_text": (
                "平台进一步将原始告警压缩为可处置事件，识别重复"
                "缺陷并形成设备健康评分和价值台账，为运维治理优先级"
                "排序、成果申报和论文分析提供可追溯的数据证据。"
            ),
        }
    except Exception:
        pass

    return {
        "report_type": "period_stats",
        "start_date": start_date,
        "end_date": end_date,
        "generate_time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "basic": basic,
        "alarm_summary": alarm_summary,
        "daily_trend": daily_trend,
        "top_fault_devices": top_fault_devices,
        "top_fault_areas": top_fault_areas,
        "fault_type_summary": fault_type_summary,
        "level_summary": level_summary,
        "device_type_summary": device_type_summary,
        "typical_cases": typical_cases,
        "efficiency_estimate": efficiency_estimate,
        "paper_ready_text": {
            "period_summary": period_summary,
            "effect_summary": effect_summary,
            "management_value": management_value,
            "next_step": next_step,
        },
        "value_engine": value_engine,
    }


def build_period_csv(report):
    output = io.StringIO()
    writer = csv.writer(output)
    basic = report.get("basic", {})
    alarm = report.get("alarm_summary", {})

    writer.writerow(["基本信息"])
    writer.writerow([
        "统计周期", "生成时间", "运行天数", "设备总数", "启用设备数",
        "摄像机", "RTU", "PLC", "交换机", "服务器"
    ])
    writer.writerow([
        f"{report.get('start_date', '')} 至 {report.get('end_date', '')}",
        report.get("generate_time", ""),
        basic.get("run_days", 0),
        basic.get("device_total", 0),
        basic.get("enabled_device_total", 0),
        basic.get("camera_total", 0),
        basic.get("rtu_total", 0),
        basic.get("plc_total", 0),
        basic.get("switch_total", 0),
        basic.get("server_total", 0),
    ])
    writer.writerow([])
    writer.writerow(["告警汇总"])
    writer.writerow([
        "累计告警", "已恢复", "当前活跃", "严重", "较重", "一般",
        "已确认", "已派发", "处理中", "已处理", "误报", "待复核",
        "平均持续时间", "最长持续时间"
    ])
    writer.writerow([
        alarm.get("alarm_total", 0),
        alarm.get("recovered_total", 0),
        alarm.get("active_alarm_total", 0),
        alarm.get("serious_total", 0),
        alarm.get("medium_total", 0),
        alarm.get("normal_total", 0),
        alarm.get("confirmed_total", 0),
        alarm.get("assigned_total", 0),
        alarm.get("processing_total", 0),
        alarm.get("handled_total", 0),
        alarm.get("false_alarm_total", 0),
        alarm.get("review_total", 0),
        alarm.get("average_duration_text", "0分钟"),
        alarm.get("max_duration_text", "0分钟"),
    ])
    sections = [
        (
            "每日趋势",
            ["日期", "发生数", "恢复数", "严重数", "已处理数"],
            [
                [
                    item.get("date", ""),
                    item.get("alarm_count", 0),
                    item.get("recovered_count", 0),
                    item.get("serious_count", 0),
                    item.get("handled_count", 0),
                ]
                for item in report.get("daily_trend", [])
            ],
        ),
        (
            "高频故障设备 Top10",
            ["设备", "次数"],
            [
                [item.get("name", ""), item.get("count", 0)]
                for item in report.get("top_fault_devices", [])
            ],
        ),
        (
            "高频故障区域 Top10",
            ["区域", "次数"],
            [
                [item.get("name", ""), item.get("count", 0)]
                for item in report.get("top_fault_areas", [])
            ],
        ),
        (
            "故障类型汇总",
            ["故障类型", "次数"],
            [
                [item.get("name", ""), item.get("count", 0)]
                for item in report.get("fault_type_summary", [])
            ],
        ),
    ]

    for title, headers, rows in sections:
        writer.writerow([])
        writer.writerow([title])
        writer.writerow(headers)

        for row in rows:
            writer.writerow(row)

    writer.writerow([])
    writer.writerow(["典型案例"])
    writer.writerow([
        "设备", "区域", "故障类型", "等级", "开始时间", "恢复时间",
        "持续时间", "故障描述", "现场原因", "处置措施", "价值说明"
    ])

    for item in report.get("typical_cases", []):
        writer.writerow([
            item.get("device", ""),
            item.get("area", ""),
            item.get("type", ""),
            item.get("level", ""),
            item.get("start_time", ""),
            item.get("recover_time", ""),
            item.get("duration_text", ""),
            item.get("message", ""),
            item.get("fault_reason", ""),
            item.get("action_taken", ""),
            item.get("value", ""),
        ])

    value_engine = report.get("value_engine", {})

    if value_engine.get("available"):
        metrics = value_engine.get("analysis", {}).get("result_metrics", {})
        alarm_metrics = metrics.get("alarm", {})
        event_metrics = metrics.get("event", {})
        defect_metrics = metrics.get("defect", {})
        health_metrics = metrics.get("health", {})
        value_metrics = metrics.get("value", {})
        event_stats = value_engine.get("event_stats", {})
        defect_stats = value_engine.get("defect_stats", {})
        health = value_engine.get("health_summary", {})
        health_ranking = value_engine.get("health_ranking", {})
        value = value_engine.get("value_summary", {})
        writer.writerow([])
        writer.writerow(["V4.0 价值引擎汇总"])
        writer.writerow(["指标", "数值"])
        writer.writerow(["原始告警数", alarm_metrics.get("raw_alarm_count", event_stats.get("raw_alarm_count", 0))])
        writer.writerow(["压缩后事件数", event_metrics.get("event_count", event_stats.get("event_count", 0))])
        writer.writerow(["告警压缩率", f"{event_metrics.get('compression_rate', event_stats.get('compression_rate', 0))}%"])
        writer.writerow(["重复缺陷数", defect_metrics.get("total", defect_stats.get("defect_count", 0))])
        writer.writerow(["紧急缺陷数", defect_metrics.get("urgent", defect_stats.get("urgent_count", 0))])
        writer.writerow(["治理中缺陷数", defect_metrics.get("governing", defect_stats.get("governing_count", 0))])
        writer.writerow(["健康平均分", health_metrics.get("average_score", health.get("average_score", 0))])
        writer.writerow(["高风险设备数", health_metrics.get("high_risk_count", health.get("distribution", {}).get("高风险", 0))])
        writer.writerow(["待确认创效记录", value_metrics.get("pending_count", value.get("pending_count", 0))])
        writer.writerow(["已确认创效记录", value_metrics.get("confirmed_count", value.get("confirmed_count", 0))])
        writer.writerow(["人工确认创效金额", value_metrics.get("confirmed_amount", value.get("confirmed_value", 0))])
        writer.writerow(["未确认估算金额", value_metrics.get("estimated_amount", value.get("estimated_value", 0))])
        writer.writerow([])
        writer.writerow(["低健康度设备Top10"])
        writer.writerow(["设备", "区域", "健康分", "主要风险"])
        for item in health_ranking.get("lowest_score", [])[:10]:
            writer.writerow([
                item.get("device", ""),
                item.get("area", ""),
                item.get("health_score", 0),
                item.get("main_risk", ""),
            ])

    return "\ufeff" + output.getvalue()


def markdown_table(headers, rows):
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join(["---"] * len(headers)) + " |",
    ]

    for row in rows:
        lines.append(
            "| " + " | ".join(
                str(value or "").replace("|", "\\|").replace("\n", " ")
                for value in row
            ) + " |"
        )

    return "\n".join(lines)


def build_period_markdown(report):
    basic = report.get("basic", {})
    alarm = report.get("alarm_summary", {})
    estimate = report.get("efficiency_estimate", {})
    paper = report.get("paper_ready_text", {})
    lines = [
        "# 柔远作业区数字化运维平台运行周期数据统计",
        "",
        "## 1. 统计周期",
        "",
        f"- 统计周期：{report.get('start_date', '')} 至 {report.get('end_date', '')}",
        f"- 运行天数：{basic.get('run_days', 0)} 天",
        f"- 生成时间：{report.get('generate_time', '')}",
        "",
        "## 2. 设备纳管情况",
        "",
        markdown_table(
            ["设备总数", "启用设备", "摄像机", "RTU", "PLC", "交换机", "服务器"],
            [[
                basic.get("device_total", 0),
                basic.get("enabled_device_total", 0),
                basic.get("camera_total", 0),
                basic.get("rtu_total", 0),
                basic.get("plc_total", 0),
                basic.get("switch_total", 0),
                basic.get("server_total", 0),
            ]]
        ),
        "",
        "## 3. 告警与闭环情况",
        "",
        markdown_table(
            [
                "累计告警", "已恢复", "当前活跃", "严重", "较重", "一般",
                "已确认", "已派发", "处理中", "已处理", "误报", "待复核"
            ],
            [[
                alarm.get("alarm_total", 0),
                alarm.get("recovered_total", 0),
                alarm.get("active_alarm_total", 0),
                alarm.get("serious_total", 0),
                alarm.get("medium_total", 0),
                alarm.get("normal_total", 0),
                alarm.get("confirmed_total", 0),
                alarm.get("assigned_total", 0),
                alarm.get("processing_total", 0),
                alarm.get("handled_total", 0),
                alarm.get("false_alarm_total", 0),
                alarm.get("review_total", 0),
            ]]
        ),
        "",
        f"- 平均持续时间：{alarm.get('average_duration_text', '0分钟')}",
        f"- 最长持续时间：{alarm.get('max_duration_text', '0分钟')}",
        "",
        "## 4. 每日趋势",
        "",
        markdown_table(
            ["日期", "发生数", "恢复数", "严重数", "已处理数"],
            [
                [
                    item.get("date", ""),
                    item.get("alarm_count", 0),
                    item.get("recovered_count", 0),
                    item.get("serious_count", 0),
                    item.get("handled_count", 0),
                ]
                for item in report.get("daily_trend", [])
            ]
        ),
        "",
        "## 5. 高频故障设备",
        "",
        markdown_table(
            ["设备", "次数"],
            [
                [item.get("name", ""), item.get("count", 0)]
                for item in report.get("top_fault_devices", [])
            ]
        ),
        "",
        "## 6. 高频故障区域",
        "",
        markdown_table(
            ["区域", "次数"],
            [
                [item.get("name", ""), item.get("count", 0)]
                for item in report.get("top_fault_areas", [])
            ]
        ),
        "",
        "## 7. 故障类型分布",
        "",
        markdown_table(
            ["故障类型", "次数"],
            [
                [item.get("name", ""), item.get("count", 0)]
                for item in report.get("fault_type_summary", [])
            ]
        ),
        "",
        "## 8. 典型故障案例",
        "",
    ]

    cases = report.get("typical_cases", [])

    if cases:
        for index, item in enumerate(cases, start=1):
            lines.extend([
                f"### 案例 {index}：{item.get('device', '')}",
                "",
                f"- 故障类型：{item.get('type', '')}",
                f"- 故障等级：{item.get('level', '')}",
                f"- 所属区域：{item.get('area', '')}",
                f"- 发生时间：{item.get('start_time', '')}",
                f"- 恢复时间：{item.get('recover_time', '') or '未恢复'}",
                f"- 持续时间：{item.get('duration_text', '')}",
                f"- 故障描述：{item.get('message', '')}",
                f"- 现场原因：{item.get('fault_reason', '') or '待补充'}",
                f"- 处置措施：{item.get('action_taken', '') or '待补充'}",
                f"- 价值说明：{item.get('value', '')}",
                "",
            ])
    else:
        lines.extend(["本周期暂无可提取的典型故障案例。", ""])

    lines.extend([
        "## 9. 保守创效估算",
        "",
        f"- 人工巡检耗时（优化前）：{estimate.get('manual_check_minutes_before', 30)} 分钟/天",
        f"- 人工巡检耗时（优化后）：{estimate.get('manual_check_minutes_after', 5)} 分钟/天",
        f"- 日均节省时间：{estimate.get('saved_minutes_per_day', 25)} 分钟",
        f"- 周期预计节省时间：{estimate.get('estimated_saved_minutes', 0)} 分钟，约 {estimate.get('estimated_saved_hours', 0)} 小时",
        "",
        "> 该创效估算为保守测算，后续可结合现场实际人工巡检耗时进一步修正。",
        "",
    ])

    value_engine = report.get("value_engine", {})

    if value_engine.get("available"):
        metrics = value_engine.get("analysis", {}).get("result_metrics", {})
        alarm_metrics = metrics.get("alarm", {})
        event_metrics = metrics.get("event", {})
        defect_metrics = metrics.get("defect", {})
        health_metrics = metrics.get("health", {})
        value_metrics = metrics.get("value", {})
        event_stats = value_engine.get("event_stats", {})
        defect_stats = value_engine.get("defect_stats", {})
        health = value_engine.get("health_summary", {})
        health_ranking = value_engine.get("health_ranking", {})
        value = value_engine.get("value_summary", {})
        priority = value_engine.get("priority_today", {}).get("items", [])
        lines.extend([
            "## 10. 数字资产可靠性与运维价值引擎",
            "",
            "### 告警压缩效果",
            "",
            markdown_table(
                ["原始告警", "压缩事件", "压缩率", "根因事件", "区域事件", "单点事件"],
                [[
                    alarm_metrics.get("raw_alarm_count", event_stats.get("raw_alarm_count", 0)),
                    event_metrics.get("event_count", event_stats.get("event_count", 0)),
                    f"{event_metrics.get('compression_rate', event_stats.get('compression_rate', 0))}%",
                    event_metrics.get("root_event_count", event_stats.get("root_event_count", 0)),
                    event_metrics.get("area_event_count", event_stats.get("area_event_count", 0)),
                    event_metrics.get("single_event_count", event_stats.get("single_event_count", 0)),
                ]]
            ),
            "",
            "### 重复缺陷治理情况",
            "",
            markdown_table(
                ["重复缺陷数", "紧急", "高优先级", "治理中", "观察中", "已减少告警"],
                [[
                    defect_metrics.get("total", defect_stats.get("defect_count", 0)),
                    defect_metrics.get("urgent", defect_stats.get("urgent_count", 0)),
                    defect_metrics.get("high", defect_stats.get("high_priority_count", 0)),
                    defect_metrics.get("governing", defect_stats.get("governing_count", 0)),
                    defect_metrics.get("observing", defect_stats.get("watching_count", 0)),
                    defect_stats.get("reduced_alarm_count", 0),
                ]]
            ),
            "",
            "### 设备健康度分布",
            "",
            markdown_table(
                ["设备总数", "平均分", "健康", "关注", "风险", "高风险"],
                [[
                    health.get("total", 0),
                    health_metrics.get("average_score", health.get("average_score", 0)),
                    health_metrics.get("healthy_count", health.get("distribution", {}).get("健康", 0)),
                    health_metrics.get("attention_count", health.get("distribution", {}).get("关注", 0)),
                    health_metrics.get("risk_count", health.get("distribution", {}).get("风险", 0)),
                    health_metrics.get("high_risk_count", health.get("distribution", {}).get("高风险", 0)),
                ]]
            ),
            "",
            "### 低健康度设备 Top10",
            "",
            markdown_table(
                ["设备", "区域", "健康分", "主要风险", "建议措施"],
                [
                    [
                        item.get("device", ""),
                        item.get("area", ""),
                        item.get("health_score", 0),
                        item.get("main_risk", ""),
                        item.get("recommended_action", ""),
                    ]
                    for item in health_ranking.get("lowest_score", [])[:10]
                ]
            ),
            "",
            "### 今日优先治理 Top5",
            "",
            markdown_table(
                ["设备", "区域", "原因", "预计减少告警", "预计减少故障时长"],
                [
                    [
                        item.get("device", ""),
                        item.get("area", ""),
                        item.get("reason", ""),
                        item.get("estimated_alarm_reduction", 0),
                        asset_engine.duration_text(
                            item.get("estimated_duration_reduction_seconds", 0)
                        ),
                    ]
                    for item in priority
                ]
            ),
            "",
            "### 创效数据台账",
            "",
            markdown_table(
                ["待确认记录", "已确认记录", "人工确认金额", "未确认估算", "确认节省工时", "确认减少出车"],
                [[
                    value_metrics.get("pending_count", value.get("pending_count", 0)),
                    value_metrics.get("confirmed_count", value.get("confirmed_count", 0)),
                    value_metrics.get("confirmed_amount", value.get("confirmed_value", 0)),
                    value_metrics.get("estimated_amount", value.get("estimated_value", 0)),
                    value_metrics.get("confirmed_labor_hours", value.get("confirmed_saved_hours", 0)),
                    value_metrics.get("confirmed_trip_count", value.get("confirmed_trip_reduction", 0)),
                ]]
            ),
            "",
            "> 数据口径：告警压缩、健康评分和优先级由规则模型自动生成；"
            "创效金额必须具备人工确认人和确认时间后，才计入正式创效。",
            "",
            "### 论文可引用文字",
            "",
            value_engine.get("paper_text", ""),
            "",
        ])

    lines.extend([
        "## 11. 论文可引用文字",
        "",
        "### 现场应用情况",
        "",
        paper.get("period_summary", ""),
        "",
        "### 应用效果",
        "",
        paper.get("effect_summary", ""),
        "",
        "### 管理效益",
        "",
        paper.get("management_value", ""),
        "",
        "## 12. 下一步建议",
        "",
        paper.get("next_step", ""),
        "",
    ])

    return "\n".join(lines)


@app.get("/period/stats")
def get_period_stats(
    start_date: str = Query(default=""),
    end_date: str = Query(default="")
):
    return build_period_stats(start_date, end_date)


@app.get("/period/export/csv")
def export_period_csv(
    start_date: str = Query(default=""),
    end_date: str = Query(default="")
):
    report = build_period_stats(start_date, end_date)
    filename = (
        f"period_stats_{report['start_date']}_to_{report['end_date']}.csv"
    )

    return Response(
        content=build_period_csv(report),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f"attachment; filename={filename}"
        }
    )


@app.get("/period/export/md")
def export_period_markdown(
    start_date: str = Query(default=""),
    end_date: str = Query(default="")
):
    report = build_period_stats(start_date, end_date)
    filename = (
        f"period_stats_{report['start_date']}_to_{report['end_date']}.md"
    )

    return Response(
        content=build_period_markdown(report),
        media_type="text/markdown; charset=utf-8",
        headers={
            "Content-Disposition": f"attachment; filename={filename}"
        }
    )


@app.get("/reports/daily")
def get_daily_report(date: str = Query(default="")):
    return build_daily_report(normalize_report_date(date))


@app.get("/reports/monthly")
def get_monthly_report(month: str = Query(default="")):
    return build_monthly_report(normalize_report_month(month))


@app.get("/reports/daily/export")
def export_daily_report(date: str = Query(default="")):
    report_date = normalize_report_date(date)
    report = build_daily_report(report_date)

    return Response(
        content=build_report_csv(report),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": (
                f"attachment; filename=daily_report_{report_date}.csv"
            )
        }
    )


@app.get("/reports/monthly/export")
def export_monthly_report(month: str = Query(default="")):
    report_month = normalize_report_month(month)
    report = build_monthly_report(report_month)

    return Response(
        content=build_report_csv(report),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": (
                f"attachment; filename=monthly_report_{report_month}.csv"
            )
        }
    )


@app.get("/ops/summary")
def get_ops_summary():
    devices = get_devices()
    enabled_devices = [
        device for device in devices
        if str(device.get("enabled", "1")) != "0"
    ]
    alarms = get_active_alarm_list()
    history = query_history_rows(limit=10000)
    offline_devices = [
        device for device in enabled_devices
        if device.get("online") is False
    ]
    active_work = [
        alarm for alarm in alarms
        if alarm.get("workflow_bucket") != "待复核"
    ]
    review_pending = [
        alarm for alarm in alarms
        if alarm.get("workflow_bucket") == "待复核"
    ]
    recovered_events = [
        item for item in history
        if item.get("status") == "已恢复"
    ]
    handled_events = [
        item for item in history
        if item.get("status") in {"已处理", "误报"}
    ]
    acknowledged_events = [
        item for item in history
        if item.get("status") in {"已确认", "已派发", "处理中", "已处理", "误报"}
    ]
    occurred_events = [
        item for item in history
        if item.get("status") == "发生"
    ]

    def count_by(field, rows, limit=8):
        counts = {}

        for row in rows:
            key = row.get(field) or "未分类"
            counts[key] = counts.get(key, 0) + 1

        items = [
            {"name": key, "count": value}
            for key, value in counts.items()
        ]
        items.sort(key=lambda item: item["count"], reverse=True)
        return items[:limit]

    total_duration = 0
    duration_count = 0

    for item in recovered_events:
        try:
            total_duration += int(item.get("duration_seconds") or 0)
            duration_count += 1
        except (TypeError, ValueError):
            continue

    avg_recovery_seconds = (
        total_duration // duration_count
        if duration_count
        else 0
    )

    closure_rate = (
        round(len(handled_events) / len(occurred_events) * 100, 1)
        if occurred_events
        else 100
    )
    acknowledge_rate = (
        round(len(acknowledged_events) / len(occurred_events) * 100, 1)
        if occurred_events
        else 100
    )

    return {
        "generated_time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "device": {
            "total": len(devices),
            "enabled_total": len(enabled_devices),
            "offline": len(offline_devices),
            "online_rate": (
                round((len(enabled_devices) - len(offline_devices)) / len(enabled_devices) * 100, 1)
                if enabled_devices
                else 0
            ),
        },
        "workflow": {
            "active": len(active_work),
            "review_pending": len(review_pending),
            "handled": len(handled_events),
            "recovered": len(recovered_events),
            "acknowledge_rate": acknowledge_rate,
            "closure_rate": closure_rate,
            "avg_recovery_seconds": avg_recovery_seconds,
            "avg_recovery_text": format_duration_text(avg_recovery_seconds),
        },
        "ranking": {
            "fault_types": count_by("type", history),
            "areas": count_by("area", history),
            "devices": count_by("device", history),
        },
    }


def ensure_v4_files():
    asset_engine.ensure_json_file(
        ASSET_CONFIG_FILE,
        asset_engine.DEFAULT_CONFIG
    )
    asset_engine.ensure_json_file(
        EVENT_HISTORY_FILE,
        {"events": [], "stats": {}}
    )
    asset_engine.ensure_json_file(
        RECURRING_DEFECTS_FILE,
        {"defects": []}
    )
    asset_engine.ensure_json_file(
        VALUE_CONFIG_FILE,
        asset_engine.DEFAULT_VALUE_CONFIG
    )
    asset_engine.ensure_json_file(
        VALUE_LEDGER_FILE,
        asset_engine.DEFAULT_LEDGER
    )


def load_asset_config():
    ensure_v4_files()
    config = asset_engine.read_json(
        ASSET_CONFIG_FILE,
        asset_engine.DEFAULT_CONFIG
    )

    if not isinstance(config, dict):
        return asset_engine.DEFAULT_CONFIG

    merged = asset_engine.DEFAULT_CONFIG.copy()
    merged.update(config)

    if isinstance(config.get("health"), dict):
        health = asset_engine.DEFAULT_CONFIG["health"].copy()
        health.update(config.get("health", {}))
        merged["health"] = health

    if isinstance(config.get("priority"), dict):
        priority = asset_engine.DEFAULT_CONFIG["priority"].copy()
        priority.update(config.get("priority", {}))
        merged["priority"] = priority

    return merged


def load_value_config():
    ensure_v4_files()
    config = asset_engine.read_json(
        VALUE_CONFIG_FILE,
        asset_engine.DEFAULT_VALUE_CONFIG
    )

    if not isinstance(config, dict):
        return asset_engine.DEFAULT_VALUE_CONFIG

    merged = asset_engine.DEFAULT_VALUE_CONFIG.copy()
    merged.update(config)
    return merged


def current_events_snapshot(write_snapshot=True):
    config = load_asset_config()
    devices = load_all_devices()
    history = read_history_rows()
    stored = asset_engine.read_json(
        EVENT_HISTORY_FILE,
        {"events": [], "stats": {}}
    )
    previous_events = (
        stored.get("events", [])
        if isinstance(stored, dict)
        else []
    )
    built_events = asset_engine.build_events(history, devices, config)
    events = asset_engine.merge_event_state(built_events, previous_events)
    previous_quality = asset_engine.validate_event_snapshot(previous_events)

    if (
        previous_events
        and not previous_quality.get("needs_attention")
        and len(previous_events) < len(events)
    ):
        events = asset_engine.merge_event_state(previous_events, built_events)
    stats = asset_engine.event_stats(
        events,
        len(asset_engine.occurred_rows(history))
    )
    data_quality = asset_engine.validate_event_snapshot(events)
    stats["data_quality"] = data_quality
    stats["needs_attention"] = data_quality.get("needs_attention", False)
    snapshot = {
        "generate_time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "events": events,
        "stats": stats,
        "data_quality": data_quality,
    }

    if write_snapshot:
        with v4_data_lock:
            asset_engine.write_json(EVENT_HISTORY_FILE, snapshot)

    return snapshot


def snapshot_count_summary(snapshot):
    events = snapshot.get("events", []) if isinstance(snapshot, dict) else []
    stats = (
        snapshot.get("stats", {})
        if isinstance(snapshot, dict)
        else {}
    )
    quality = (
        snapshot.get("data_quality")
        or stats.get("data_quality")
        or asset_engine.validate_event_snapshot(events)
    )

    return {
        "event_count": len(events),
        "active_event_count": len([
            event for event in events
            if asset_engine.is_active_event(event)
        ]),
        "recovered_event_count": len([
            event for event in events
            if asset_engine.is_recovered_event(event)
        ]),
        "legacy_status_count": quality.get("legacy_status_count", 0),
        "duplicate_source_count": quality.get("duplicate_source_alarm_key_count", 0),
        "duplicate_active_incident_count": quality.get("duplicate_active_incident_count", 0),
        "invalid_branch_event_count": quality.get("invalid_branch_event_count", 0),
        "needs_attention": quality.get("needs_attention", False),
    }


def rebuild_event_history_snapshot():
    ensure_v4_files()
    os.makedirs(BACKUP_DIR, exist_ok=True)
    timestamp = time.strftime("%Y%m%d_%H%M%S")
    old_snapshot = asset_engine.read_json(
        EVENT_HISTORY_FILE,
        {"events": [], "stats": {}}
    )
    backup_path = ""

    if os.path.exists(EVENT_HISTORY_FILE):
        backup_path = os.path.join(
            BACKUP_DIR,
            f"event_history_{timestamp}.json.bak"
        )
        shutil.copy2(EVENT_HISTORY_FILE, backup_path)

    history = read_history_rows()
    devices = load_all_devices()
    config = load_asset_config()
    previous_events = (
        old_snapshot.get("events", [])
        if isinstance(old_snapshot, dict)
        else []
    )
    built_events = asset_engine.build_events(history, devices, config)
    events = asset_engine.merge_event_state(built_events, previous_events)
    previous_quality = asset_engine.validate_event_snapshot(previous_events)

    if (
        previous_events
        and not previous_quality.get("needs_attention")
        and len(previous_events) < len(events)
    ):
        events = asset_engine.merge_event_state(previous_events, built_events)

    for event in events:
        if event.get("status") == "进行中":
            event["status"] = "活动中"
        elif str(event.get("status") or "") == "recovered":
            event["status"] = "已恢复"

    stats = asset_engine.event_stats(
        events,
        len(asset_engine.occurred_rows(history))
    )
    quality = asset_engine.validate_event_snapshot(events)
    stats["data_quality"] = quality
    stats["needs_attention"] = quality.get("needs_attention", False)
    new_snapshot = {
        "generate_time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "events": events,
        "stats": stats,
        "data_quality": quality,
    }
    tmp_path = f"{EVENT_HISTORY_FILE}.tmp"

    with open(tmp_path, "w", encoding="utf-8") as file:
        json.dump(new_snapshot, file, ensure_ascii=False, indent=2)

    os.replace(tmp_path, EVENT_HISTORY_FILE)
    report = {
        "status": "ok",
        "generate_time": new_snapshot["generate_time"],
        "backup_path": backup_path,
        "before": snapshot_count_summary(old_snapshot),
        "after": snapshot_count_summary(new_snapshot),
        "data_quality": quality,
    }
    report_path = os.path.join(
        BACKUP_DIR,
        f"event_rebuild_report_{timestamp}.json"
    )

    with open(report_path, "w", encoding="utf-8") as file:
        json.dump(report, file, ensure_ascii=False, indent=2)

    report["report_path"] = report_path
    clear_v4_cache()
    return report


def rebuild_derived_data_after_history_migration():
    before_events = asset_engine.read_json(
        EVENT_HISTORY_FILE,
        {"events": [], "stats": {}}
    )
    before_defects = asset_engine.read_json(
        RECURRING_DEFECTS_FILE,
        {"defects": [], "stats": {}}
    )
    restored = restore_active_alarms_from_history()
    event_report = rebuild_event_history_snapshot()
    defects_snapshot = current_defects_snapshot(write_snapshot=True)
    health_scores = current_health_scores()
    clear_v4_cache()

    return {
        "status": "ok",
        "generate_time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "restored_active_alarm_count": len(restored),
        "events": {
            "before": snapshot_count_summary(before_events),
            "after": event_report.get("after", {}),
            "backup_path": event_report.get("backup_path", ""),
            "report_path": event_report.get("report_path", ""),
        },
        "defects": {
            "before_count": len(before_defects.get("defects", []))
            if isinstance(before_defects, dict)
            else 0,
            "after_count": len(defects_snapshot.get("defects", [])),
        },
        "health": {
            "score_count": len(health_scores),
        },
        "value_ledger": {
            "preserved": True,
        },
    }


def event_manual_state_keys(event):
    keys = set()

    event_id = str(event.get("event_id") or "").strip()
    if event_id:
        keys.add(event_id)

    for field in ("incident_ids", "source_alarm_keys"):
        for value in event.get(field, []) or []:
            text = str(value or "").strip()
            if text:
                keys.add(text)

    return keys


def has_event_manual_state(event):
    manual_fields = [
        "acknowledged", "ack_user", "ack_time",
        "handling_status", "assigned_user", "assigned_time",
        "handled_user", "handled_time", "actual_reason",
        "actual_action", "review_result", "review_user",
        "review_time", "remark",
    ]

    return any(event.get(field) not in (None, "", False) for field in manual_fields)


def unmatched_manual_events(previous_events, new_events):
    new_keys = set()

    for event in new_events:
        new_keys.update(event_manual_state_keys(event))

    unmatched = []

    for event in previous_events or []:
        if not isinstance(event, dict) or not has_event_manual_state(event):
            continue

        if event_manual_state_keys(event) & new_keys:
            continue

        unmatched.append({
            "event_id": event.get("event_id", ""),
            "root_device": event.get("root_device", ""),
            "start_time": event.get("start_time", ""),
            "status": event.get("status", ""),
            "handling_status": event.get("handling_status", ""),
        })

    return unmatched


def normalize_event_statuses(events):
    for event in events:
        if event.get("status") == "进行中":
            event["status"] = "活动中"
        elif str(event.get("status") or "") == "recovered":
            event["status"] = "已恢复"

    return events


def atomic_write_json(path, value):
    tmp_path = f"{path}.tmp"

    with open(tmp_path, "w", encoding="utf-8") as file:
        json.dump(value, file, ensure_ascii=False, indent=2)
        file.write("\n")

    os.replace(tmp_path, path)


def rebuild_v4_derived_data():
    ensure_v4_files()
    header_report = validate_history_header()

    if not header_report.get("header_match"):
        raise RuntimeError(
            "alarm_history.csv 表头不匹配，禁止重建派生数据；"
            "请先完成历史CSV迁移"
        )

    timestamp = time.strftime("%Y%m%d_%H%M%S")
    backup_dir = os.path.join(BACKUP_DIR, f"v4_derived_rc3_1_{timestamp}")
    os.makedirs(backup_dir, exist_ok=True)

    for path in [EVENT_HISTORY_FILE, RECURRING_DEFECTS_FILE]:
        if os.path.exists(path):
            shutil.copy2(path, os.path.join(backup_dir, os.path.basename(path)))

    history = read_history_rows()
    devices = load_all_devices()
    config = load_asset_config()
    old_event_snapshot = asset_engine.read_json(
        EVENT_HISTORY_FILE,
        {"events": [], "stats": {}}
    )
    old_defect_snapshot = asset_engine.read_json(
        RECURRING_DEFECTS_FILE,
        {"defects": [], "stats": {}}
    )
    previous_events = (
        old_event_snapshot.get("events", [])
        if isinstance(old_event_snapshot, dict)
        else []
    )
    built_events = asset_engine.build_events(history, devices, config)
    events = asset_engine.merge_event_state(built_events, previous_events)
    events = normalize_event_statuses(events)
    raw_alarm_count = len(asset_engine.occurred_rows(history))
    event_stats = asset_engine.event_stats(events, raw_alarm_count)
    event_quality = asset_engine.validate_event_snapshot(events)
    event_stats["data_quality"] = event_quality
    event_stats["needs_attention"] = event_quality.get("needs_attention", False)
    event_snapshot = {
        "generate_time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "events": events,
        "stats": event_stats,
        "data_quality": event_quality,
    }
    previous_defects = {
        item.get("defect_id"): item
        for item in (
            old_defect_snapshot.get("defects", [])
            if isinstance(old_defect_snapshot, dict)
            else []
        )
        if isinstance(item, dict) and item.get("defect_id")
    }
    defects = asset_engine.build_recurring_defects(
        history,
        devices,
        previous_defects,
        config
    )
    defect_snapshot = {
        "generate_time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "defects": defects,
        "stats": asset_engine.defect_stats(defects, history),
    }
    health_scores = asset_engine.build_health_scores(
        history,
        devices,
        defects,
        config
    )
    report = {
        "status": "ok",
        "generate_time": event_snapshot["generate_time"],
        "backup_dir": backup_dir,
        "history": {
            "row_count": len(history),
            "raw_alarm_instance_count": raw_alarm_count,
            "header_match": header_report.get("header_match", False),
        },
        "events": {
            "before": snapshot_count_summary(old_event_snapshot),
            "after": snapshot_count_summary(event_snapshot),
            "unmatched_manual_records": unmatched_manual_events(
                previous_events,
                events
            ),
        },
        "defects": {
            "before_count": len(
                old_defect_snapshot.get("defects", [])
                if isinstance(old_defect_snapshot, dict)
                else []
            ),
            "after_count": len(defects),
            "not_evaluated_count": len([
                defect for defect in defects
                if defect.get("improvement_rate") is None
            ]),
            "pending_100_improvement_count": len([
                defect for defect in defects
                if (
                    defect.get("governance_status") == "待分析"
                    and defect.get("improvement_rate") == 100.0
                )
            ]),
        },
        "health": {
            "score_count": len(health_scores),
        },
        "value_ledger": {
            "preserved": True,
        },
    }

    atomic_write_json(EVENT_HISTORY_FILE, event_snapshot)
    atomic_write_json(RECURRING_DEFECTS_FILE, defect_snapshot)

    report_path = os.path.join(
        backup_dir,
        "rebuild_v4_derived_data_report.json"
    )
    atomic_write_json(report_path, report)
    clear_v4_cache()
    return report


def load_existing_defects():
    ensure_v4_files()
    stored = asset_engine.read_json(
        RECURRING_DEFECTS_FILE,
        {"defects": []}
    )
    defects = (
        stored.get("defects", [])
        if isinstance(stored, dict)
        else []
    )

    return {
        item.get("defect_id"): item
        for item in defects
        if isinstance(item, dict) and item.get("defect_id")
    }


def current_defects_snapshot(write_snapshot=True):
    devices = load_all_devices()
    history = read_history_rows()
    defects = asset_engine.build_recurring_defects(
        history,
        devices,
        load_existing_defects(),
        load_asset_config()
    )
    stats = asset_engine.defect_stats(defects, history)
    snapshot = {
        "generate_time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "defects": defects,
        "stats": stats,
    }

    if write_snapshot:
        with v4_data_lock:
            asset_engine.write_json(RECURRING_DEFECTS_FILE, snapshot)

    return snapshot


def current_health_scores():
    defects = current_defects_snapshot(write_snapshot=False).get(
        "defects",
        []
    )
    return asset_engine.build_health_scores(
        read_history_rows(),
        load_all_devices(),
        defects,
        load_asset_config()
    )


def load_ledger_records():
    ensure_v4_files()
    ledger = asset_engine.read_json(
        VALUE_LEDGER_FILE,
        asset_engine.DEFAULT_LEDGER
    )
    records = (
        ledger.get("records", [])
        if isinstance(ledger, dict)
        else []
    )
    value_config = load_value_config()

    return [
        asset_engine.normalize_ledger_record(row, value_config)
        for row in records
        if isinstance(row, dict)
    ]


def save_ledger_records(records):
    with v4_data_lock:
        asset_engine.write_json(
            VALUE_LEDGER_FILE,
            {"records": records}
        )


def create_defect_value_candidates(defect_id):
    defects = current_defects_snapshot(write_snapshot=False).get(
        "defects",
        []
    )
    target = None

    for defect in defects:
        if defect.get("defect_id") == defect_id:
            target = defect
            break

    if not target:
        return []

    records = load_ledger_records()
    existing_keys = {
        (
            row.get("related_defect_id"),
            row.get("value_type"),
            row.get("source_type"),
        )
        for row in records
    }
    created = []
    candidates = [
        {
            "value_type": "减少重复报警",
            "saved_quantity": max(
                0,
                asset_engine.to_int(target.get("before_alarm_count"))
                - asset_engine.to_int(target.get("after_alarm_count"))
            ),
            "unit": "条",
            "data_source": "重复缺陷治理状态",
        },
        {
            "value_type": "缩短故障持续时间",
            "saved_quantity": asset_engine.to_int(
                target.get("total_duration_30d"),
                0
            ) / 3600,
            "unit": "小时",
            "data_source": "重复缺陷累计离线时长",
        },
    ]

    for candidate in candidates:
        key = (defect_id, candidate["value_type"], "defect")

        if key in existing_keys:
            continue

        record = asset_engine.normalize_ledger_record({
            "date": time.strftime("%Y-%m-%d"),
            "value_type": candidate["value_type"],
            "source_type": "defect",
            "source_id": defect_id,
            "related_defect_id": defect_id,
            "device": target.get("device", ""),
            "ip": target.get("ip", ""),
            "area": target.get("area", ""),
            "saved_quantity": candidate["saved_quantity"],
            "unit": candidate["unit"],
            "unit_cost": 0,
            "status": "待确认",
            "data_source": candidate["data_source"],
            "evidence": f"重复缺陷 {defect_id} 已治理",
            "remark": "系统自动生成候选，需人工确认。",
        }, load_value_config())
        records.append(record)
        created.append(record)

    if created:
        save_ledger_records(records)
        clear_v4_cache()

    return created


def get_cached_v4(key, builder, ttl_seconds=60, write_snapshot=True):
    now = time.time()

    with v4_cache_lock:
        cached = v4_cache.get(key)

        if cached and now - cached.get("time", 0) <= ttl_seconds:
            return cached.get("value")

    value = builder(write_snapshot=write_snapshot)

    with v4_cache_lock:
        v4_cache[key] = {"time": now, "value": value}

    return value


def clear_v4_cache():
    with v4_cache_lock:
        v4_cache.clear()


def filter_by_text(value, keyword):
    if not keyword:
        return True

    return str(keyword).strip() in str(value or "")


def filter_time_range(value, start_time="", end_time=""):
    if start_time and str(value or "") < start_time:
        return False

    if end_time and str(value or "") > end_time:
        return False

    return True


def csv_response(content, filename):
    return Response(
        content=content,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )


def markdown_response(content, filename):
    return Response(
        content=content,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )


def simple_csv(rows, headers, fields):
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(headers)

    for row in rows:
        writer.writerow([row.get(field, "") for field in fields])

    return "\ufeff" + output.getvalue()


def simple_markdown(title, rows, headers, fields):
    lines = [
        f"# {title}",
        "",
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join(["---"] * len(headers)) + " |",
    ]

    for row in rows:
        lines.append(
            "| " + " | ".join(
                str(row.get(field, "")).replace("|", "\\|").replace("\n", " ")
                for field in fields
            ) + " |"
        )

    return "\n".join(lines)


def load_feishu_push_stats():
    if not os.path.exists(FEISHU_PUSH_STATS_FILE):
        return {"_missing": True}

    value = asset_engine.read_json(
        FEISHU_PUSH_STATS_FILE,
        {}
    )

    if not isinstance(value, dict):
        return {"_invalid": True}

    if not value:
        return {"_missing": True}

    return value


def feishu_config_status():
    stats = load_feishu_push_stats()
    gateway_config = asset_engine.read_json(
        FEISHU_GATEWAY_CONFIG_FILE,
        {}
    )

    if not isinstance(gateway_config, dict):
        gateway_config = {}

    webhook = (
        os.environ.get("FEISHU_WEBHOOK")
        or os.environ.get("FEISHU_WEBHOOK_URL")
        or gateway_config.get("feishu_webhook")
        or ""
    )
    platform_url = (
        os.environ.get("PLATFORM_BASE_URL")
        or os.environ.get("RYOPS_PLATFORM_BASE_URL")
        or gateway_config.get("platform_base_url")
        or ""
    )
    placeholders = {
        "",
        "未配置",
        "todo",
        "TODO",
        "your_webhook",
        "http://example.com",
        "http://生产网服务器IP:8000",
        "填写飞书机器人webhook",
    }
    configured = (
        str(webhook).strip() not in placeholders
        and str(platform_url).strip() not in placeholders
    )
    success_count = asset_engine.to_int(stats.get("success_count"), 0)
    failure_count = asset_engine.to_int(stats.get("failure_count"), 0)

    if not configured:
        state = "未配置"
    elif success_count > 0:
        state = "测试成功"
    elif failure_count > 0:
        state = "测试失败"
    else:
        state = "已配置未测试"

    return {
        "state": state,
        "configured": configured,
        "stats_update_time": stats.get("update_time", ""),
        "success_count": success_count,
        "failure_count": failure_count,
        "stats_missing": bool(stats.get("_missing")),
        "stats_invalid": bool(stats.get("_invalid")),
        "config_source": (
            "env" if os.environ.get("FEISHU_WEBHOOK") or os.environ.get("FEISHU_WEBHOOK_URL")
            else "feishu_gateway_config.json"
        ),
    }


def v4_data_signature():
    paths = [
        HISTORY_FILE,
        EVENT_HISTORY_FILE,
        RECURRING_DEFECTS_FILE,
        VALUE_LEDGER_FILE,
        DEVICES_FILE,
        FEISHU_PUSH_STATS_FILE,
    ]
    signature = []

    for path in paths:
        try:
            signature.append((path, os.path.getmtime(path), os.path.getsize(path)))
        except OSError:
            signature.append((path, 0, 0))

    return tuple(signature)


def get_platform_runtime_snapshot():
    devices = load_all_devices()
    enabled = [
        device for device in devices
        if str(device.get("enabled", "1")) != "0"
    ]
    data_file_status = {
        "devices_json": os.path.exists(DEVICES_FILE),
        "alarm_history_csv": os.path.exists(HISTORY_FILE),
        "event_history_json": os.path.exists(EVENT_HISTORY_FILE),
        "recurring_defects_json": os.path.exists(RECURRING_DEFECTS_FILE),
        "value_ledger_json": os.path.exists(VALUE_LEDGER_FILE),
        "feishu_push_stats_json": os.path.exists(FEISHU_PUSH_STATS_FILE),
    }
    start = asset_engine.parse_time(service_start_time)
    run_days = (
        max(1, (datetime.now() - start).days + 1)
        if start else "数据不足"
    )

    return {
        "run_days": run_days,
        "service_start_time": service_start_time,
        "check_rounds": check_round_count,
        "last_check_time": last_check_time,
        "average_check_duration_seconds": (
            round(last_check_duration_seconds, 2)
            if last_check_duration_seconds else "数据不足"
        ),
        "max_check_duration_seconds": (
            round(max_check_duration_seconds, 2)
            if max_check_duration_seconds else "数据不足"
        ),
        "checked_device_count": last_checked_count or len(enabled),
        "check_success_rate": "数据不足",
        "data_file_status": data_file_status,
        "feishu_config_status": feishu_config_status(),
    }


def build_unified_analysis(
    start_date="",
    end_date="",
    area="",
    device_type="",
    value_type="",
    status=""
):
    cache_key = (
        "value_analysis",
        start_date,
        end_date,
        area,
        device_type,
        value_type,
        status,
        v4_data_signature(),
    )
    now = time.time()

    with v4_cache_lock:
        cached = v4_cache.get(cache_key)

        if cached and now - cached.get("time", 0) <= 60:
            return cached.get("value")

    events = current_events_snapshot(write_snapshot=False).get("events", [])
    defects = current_defects_snapshot(write_snapshot=False).get("defects", [])
    health_scores = current_health_scores()
    ledger = load_ledger_records()
    try:
        analysis = result_metrics_service.build_analysis(
            read_history_rows(),
            load_all_devices(),
            events,
            defects,
            health_scores,
            ledger,
            start_date=start_date,
            end_date=end_date,
            area=area,
            device_type=device_type,
            value_type=value_type,
            status=status,
            runtime=get_platform_runtime_snapshot(),
            feishu_stats=load_feishu_push_stats(),
        )
    except result_metrics_service.DateRangeError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error

    with v4_cache_lock:
        v4_cache[cache_key] = {"time": now, "value": analysis}

    return analysis


def analysis_from_query(
    start_date="",
    end_date="",
    area="",
    device_type="",
    value_type="",
    status=""
):
    return build_unified_analysis(
        start_date=start_date,
        end_date=end_date,
        area=area,
        device_type=device_type,
        value_type=value_type,
        status=status,
    )


def prune_result_packages(keep_count=20):
    if not os.path.isdir(EXPORTS_DIR):
        return

    packages = {}

    for item in os.listdir(EXPORTS_DIR):
        if not item.startswith("V4.0成果数据包_"):
            continue

        path = os.path.join(EXPORTS_DIR, item)
        base = item[:-4] if item.endswith(".zip") else item
        packages.setdefault(base, {
            "name": base,
            "paths": [],
            "mtime": 0,
        })
        packages[base]["paths"].append(path)
        packages[base]["mtime"] = max(
            packages[base]["mtime"],
            os.path.getmtime(path)
        )

    ordered = sorted(
        packages.values(),
        key=lambda item: item.get("mtime", 0),
        reverse=True
    )

    for package in ordered[max(0, keep_count):]:
        for old_path in package.get("paths", []):
            try:
                if os.path.isdir(old_path):
                    shutil.rmtree(old_path)
                else:
                    os.remove(old_path)
            except OSError:
                pass


def safe_package_name():
    return "V4.0成果数据包_" + time.strftime("%Y%m%d_%H%M%S")


def write_text_file(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp_path = path + ".tmp"

    with open(tmp_path, "w", encoding="utf-8") as file:
        file.write(content)

    os.replace(tmp_path, path)


def write_bytes_file(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp_path = path + ".tmp"

    with open(tmp_path, "wb") as file:
        file.write(content)

    os.replace(tmp_path, path)


def result_package_config():
    config = load_asset_config()
    exports = config.get("exports")

    if not isinstance(exports, dict):
        exports = {}

    return {
        "export_full_ip": bool(exports.get("export_full_ip", True)),
        "mask_ip_in_leadership_view": bool(exports.get("mask_ip_in_leadership_view", True)),
        "result_package_keep_count": int(exports.get("result_package_keep_count", 20)),
        "max_active_event_hours": int(exports.get("max_active_event_hours", 720)),
    }


def build_result_package(start_date="", end_date=""):
    os.makedirs(EXPORTS_DIR, exist_ok=True)
    config = result_package_config()
    analysis = build_unified_analysis(
        start_date=start_date,
        end_date=end_date
    )
    devices = load_all_devices()
    events = current_events_snapshot(write_snapshot=False).get("events", [])
    defects = current_defects_snapshot(write_snapshot=False).get("defects", [])
    health_scores = current_health_scores()
    ledger = load_ledger_records()
    confirmed_ledger = [
        row for row in ledger
        if (
            row.get("status") == "已确认"
            and row.get("confirmed_by")
            and row.get("confirmed_time")
        )
    ]
    validation = result_metrics_service.validate_result_package_data(
        analysis,
        events,
        ledger,
        max_active_hours=int(config.get("max_active_event_hours", 720))
    )

    if not validation.get("valid"):
        raise RuntimeError(
            "成果包数据质量校验失败："
            + "；".join(validation.get("errors", []))
        )

    package_name = safe_package_name()
    package_dir = os.path.join(EXPORTS_DIR, package_name)
    os.makedirs(package_dir, exist_ok=False)
    period_report = build_period_stats(start_date, end_date)
    files = []
    generated_files = []

    def add_file(name, content):
        generated_files.append({
            "name": name,
            "content": content,
        })
        write_text_file(os.path.join(package_dir, name), content)
        files.append(name)

    add_file(
        "01_运行周期综合报告.md",
        build_period_markdown(period_report)
        + "\n\n## 数据质量说明\n\n"
        + f"- 状态：{validation.get('status')}\n"
        + f"- 质量分：{validation.get('quality_score')}\n"
        + f"- 警告数量：{len(validation.get('warnings', []))}\n"
        + "- 待确认估算不会计入正式创效；缺少现场原因和处置结果的事件不会写成成功治理案例。\n"
    )
    add_file("02_运行周期核心指标.csv", result_metrics_service.analysis_csv(analysis))
    add_file(
        "03_事件压缩统计.csv",
        result_metrics_service.csv_from_rows(
            ["指标", "数值"],
            result_metrics_service.analysis_summary_rows(analysis)
        )
    )
    add_file(
        "04_事件明细.csv",
        simple_csv(
            events,
            ["事件ID", "等级", "类型", "根因设备", "IP", "区域", "影响设备", "原始告警", "持续", "状态"],
            ["event_id", "event_level", "event_type", "root_device", "root_device_ip", "area", "affected_count", "raw_alarm_count", "duration_text", "status"]
        )
    )
    add_file(
        "05_重复缺陷清单.csv",
        simple_csv(
            defects,
            ["缺陷ID", "优先级", "设备", "IP", "区域", "30天次数", "累计离线", "健康分", "状态", "建议"],
            ["defect_id", "priority_level", "device", "ip", "area", "occurrence_count_30d", "total_duration_30d_text", "health_score", "governance_status", "recommended_action"]
        )
    )
    add_file(
        "06_设备健康评分.csv",
        simple_csv(
            health_scores,
            ["设备", "IP", "区域", "类型", "健康分", "等级", "30天告警", "累计离线", "主要风险", "建议"],
            ["device", "ip", "area", "device_type", "health_score", "health_level", "fault_count_30d", "offline_duration_30d_text", "main_risk", "recommended_action"]
        )
    )
    add_file("07_运维价值台账.csv", asset_engine.ledger_csv(ledger))
    add_file("08_已确认创效明细.csv", asset_engine.ledger_csv(confirmed_ledger))
    add_file(
        "09_典型事件案例.md",
        result_metrics_service.typical_events_markdown(events, validation)
    )
    add_file("10_典型重复缺陷案例.md", result_metrics_service.typical_defects_markdown(defects))
    add_file("11_论文可引用文字.md", result_metrics_service.paper_markdown(analysis, len(devices)))
    add_file("12_成果申报摘要.md", result_metrics_service.application_summary_markdown(analysis, len(devices)))
    add_file("13_指标口径说明.md", result_metrics_service.indicator_definition_markdown())
    add_file("14_数据来源与计算公式.md", result_metrics_service.formula_markdown())
    add_file("15_下一阶段治理建议.md", result_metrics_service.governance_suggestion_markdown(analysis))
    add_file("16_数据质量检查报告.md", result_metrics_service.data_quality_markdown(validation))

    validation = result_metrics_service.validate_result_package_data(
        analysis,
        events,
        ledger,
        generated_files=generated_files,
        max_active_hours=int(config.get("max_active_event_hours", 720))
    )

    if not validation.get("valid"):
        shutil.rmtree(package_dir, ignore_errors=True)
        raise RuntimeError(
            "成果包内容敏感信息或数据质量校验失败："
            + "；".join(validation.get("errors", []))
        )

    file_details = [
        result_metrics_service.build_file_detail(
            os.path.join(package_dir, file_name),
            package_dir
        )
        for file_name in files
    ]
    manifest_data = result_metrics_service.manifest(
        analysis,
        len(devices),
        files,
        data_quality=validation,
        file_details=file_details,
        excluded_records_count=len(validation.get("excluded_records", []))
    )
    add_file(
        "manifest.json",
        result_metrics_service.json_text(manifest_data)
    )
    manifest_sha256 = result_metrics_service.file_sha256(
        os.path.join(package_dir, "manifest.json")
    )

    zip_path = package_dir + ".zip"
    tmp_zip_path = zip_path + ".tmp"

    with zipfile.ZipFile(tmp_zip_path, "w", zipfile.ZIP_DEFLATED) as archive:
        for file_name in files:
            full_path = os.path.join(package_dir, file_name)
            archive.write(
                full_path,
                arcname=os.path.join(package_name, file_name)
            )

    os.replace(tmp_zip_path, zip_path)
    prune_result_packages(config.get("result_package_keep_count", 20))

    return {
        "status": "success",
        "package_name": package_name,
        "package_dir": package_dir,
        "zip_path": zip_path,
        "manifest": manifest_data,
        "manifest_sha256": manifest_sha256,
        "data_quality": manifest_data.get("data_quality", {}),
    }


@app.get("/events")
def get_events(
    view: str = Query(default="active"),
    status: str = Query(default=""),
    event_level: str = Query(default=""),
    event_type: str = Query(default=""),
    area: str = Query(default=""),
    root_device: str = Query(default=""),
    start_time: str = Query(default=""),
    end_time: str = Query(default=""),
    limit: int = Query(default=200)
):
    snapshot = get_cached_v4(
        "events",
        current_events_snapshot,
        ttl_seconds=60,
        write_snapshot=False,
    )
    events = snapshot.get("events", [])
    filtered = []
    view = view if view in {"active", "recovered", "closed", "all"} else "active"

    for event in events:
        is_active = asset_engine.is_active_event(event)
        is_recovered = (
            event.get("status") == "已恢复"
            or bool(event.get("recover_time"))
        )
        is_closed = (
            event.get("status") in {"已忽略", "已归档"}
            or event.get("handling_status") == "误报"
        )

        if view == "active" and not is_active:
            continue
        if view == "recovered" and not is_recovered:
            continue
        if view == "closed" and not is_closed:
            continue

        if (
            status
            and event.get("status") != status
            and not (
                status == "活动中"
                and asset_engine.is_active_status(event.get("status"))
            )
        ):
            continue
        if event_level and event.get("event_level") != event_level:
            continue
        if event_type and event.get("event_type") != event_type:
            continue
        if not filter_by_text(event.get("area", ""), area):
            continue
        if not filter_by_text(event.get("root_device", ""), root_device):
            continue
        if not filter_time_range(
            event.get("start_time", ""),
            start_time,
            end_time
        ):
            continue
        filtered.append(event)

    filtered.sort(
        key=lambda item: (
            0 if asset_engine.is_active_event(item) else 1,
            {"严重": 0, "较重": 1, "一般": 2}.get(item.get("event_level"), 9),
            -asset_engine.to_int(item.get("affected_count"), 0),
            item.get("start_time", ""),
        )
    )

    items = filtered[:max(1, limit)]

    return {
        "generate_time": snapshot.get("generate_time", ""),
        "view": view,
        "total": len(filtered),
        "events": items,
        "items": items,
    }


@app.get("/events/stats")
def get_events_stats():
    return get_cached_v4(
        "events",
        current_events_snapshot,
        ttl_seconds=60,
        write_snapshot=False,
    ).get("stats", {})


def build_rc4_observability(days=7, top_limit=10):
    all_devices = load_all_devices()
    devices = apply_device_status([
        item.copy()
        for item in all_devices
        if (
            isinstance(item, dict)
            and str(item.get("enabled", "1")).strip() != "0"
        )
    ])
    history = read_history_rows()
    config = load_asset_config()
    stored = asset_engine.read_json(
        EVENT_HISTORY_FILE,
        {"events": [], "stats": {}},
    )
    previous_events = (
        stored.get("events", [])
        if isinstance(stored, dict)
        else []
    )
    events = asset_engine.merge_event_state(
        asset_engine.build_events(history, all_devices, config),
        previous_events,
    )
    return rc4_observability.build_summary(
        devices,
        history,
        events,
        config=config,
        days=days,
        top_limit=top_limit,
    )


@app.get("/observability/summary")
def get_observability_summary(
    days: int = Query(default=7, ge=1, le=30),
    top_limit: int = Query(default=10, ge=1, le=50),
):
    return build_rc4_observability(days=days, top_limit=top_limit)


@app.get("/observability/baseline/export")
def export_observability_baseline(
    days: int = Query(default=7, ge=1, le=30),
):
    summary = build_rc4_observability(days=days, top_limit=20)
    return markdown_response(
        rc4_observability.baseline_markdown(summary),
        f"V4.0-RC4_{days}day_baseline_report.md",
    )


@app.get("/events/export/csv")
def export_events_csv():
    events = current_events_snapshot(write_snapshot=False).get("events", [])
    fields = [
        "event_id", "event_level", "event_type", "root_device",
        "root_device_ip", "area", "affected_count", "raw_alarm_count",
        "duration_text", "status", "handling_status", "start_time",
        "recover_time", "probable_cause", "recommended_action",
    ]
    headers = [
        "事件ID", "等级", "事件类型", "根因设备", "IP", "区域",
        "影响设备数", "原始告警数", "持续时间", "状态", "处理状态",
        "开始时间", "恢复时间", "疑似原因", "建议措施",
    ]
    return csv_response(simple_csv(events, headers, fields), "events.csv")


@app.get("/events/export/md")
def export_events_markdown():
    events = current_events_snapshot(write_snapshot=False).get("events", [])
    fields = [
        "event_level", "event_type", "root_device", "area",
        "affected_count", "duration_text", "status", "recommended_action",
    ]
    headers = ["等级", "类型", "根因设备", "区域", "影响", "持续", "状态", "建议"]
    return markdown_response(
        simple_markdown("事件中心导出", events, headers, fields),
        "events.md"
    )


@app.post("/events/rebuild")
def rebuild_events():
    return rebuild_event_history_snapshot()


@app.get("/events/{event_id}")
def get_event_detail(event_id: str):
    events = current_events_snapshot(write_snapshot=False).get("events", [])

    for event in events:
        if event.get("event_id") == event_id:
            source_keys = set(
                event.get("incident_ids", [])
                or event.get("source_alarm_keys", [])
                or []
            )
            source_ids = set(event.get("source_alarm_ids", []))
            related_rows = [
                row for row in read_history_rows()
                if (
                    incident_identity(row) in source_keys
                    or row.get("alarm_id") in source_ids
                )
            ]
            return {
                "event": event,
                "raw_alarms": related_rows[:200],
            }

    raise HTTPException(status_code=404, detail="事件不存在")


def update_event_fields(event_id, fields):
    snapshot = current_events_snapshot(write_snapshot=False)
    events = snapshot.get("events", [])

    for event in events:
        if event.get("event_id") != event_id:
            continue

        event.update(fields)
        snapshot["events"] = events
        snapshot["stats"] = asset_engine.event_stats(
            events,
            snapshot.get("stats", {}).get("raw_alarm_count", 0)
        )
        snapshot["data_quality"] = asset_engine.validate_event_snapshot(events)
        snapshot["stats"]["data_quality"] = snapshot["data_quality"]
        snapshot["stats"]["needs_attention"] = snapshot["data_quality"].get(
            "needs_attention",
            False
        )

        with v4_data_lock:
            asset_engine.write_json(EVENT_HISTORY_FILE, snapshot)

        clear_v4_cache()
        return event

    raise HTTPException(status_code=404, detail="事件不存在")


@app.post("/events/{event_id}/ack")
def ack_event(event_id: str, payload: dict = Body(default={})):
    user = str(payload.get("user") or payload.get("ack_user") or "").strip()

    if not user:
        raise HTTPException(status_code=400, detail="确认人不能为空")

    return update_event_fields(event_id, {
        "acknowledged": True,
        "ack_user": user,
        "ack_time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "handling_status": "已确认",
        "remark": payload.get("remark", ""),
    })


@app.post("/events/{event_id}/assign")
def assign_event(event_id: str, payload: dict = Body(default={})):
    assigned_user = str(payload.get("assigned_user") or "").strip()

    if not assigned_user:
        raise HTTPException(status_code=400, detail="派发对象不能为空")

    return update_event_fields(event_id, {
        "assigned_user": assigned_user,
        "handling_status": "已派发",
        "remark": payload.get("remark", ""),
    })


@app.post("/events/{event_id}/status")
def update_event_status(event_id: str, payload: dict = Body(default={})):
    allowed = {"未确认", "已确认", "已派发", "处理中", "已处理", "误报"}
    handling_status = str(payload.get("handling_status") or "").strip()

    if handling_status not in allowed:
        raise HTTPException(status_code=400, detail="处理状态不合法")

    status = payload.get("status") or (
        "已归档" if handling_status in {"已处理", "误报"} else ""
    )
    fields = {
        "handling_status": handling_status,
        "remark": payload.get("remark", ""),
    }

    if status:
        fields["status"] = status

    return update_event_fields(event_id, fields)


@app.post("/events/{event_id}/ignore")
def ignore_event(event_id: str, payload: dict = Body(default={})):
    return update_event_fields(event_id, {
        "status": "已忽略",
        "handling_status": payload.get("handling_status", "误报"),
        "remark": payload.get("remark", ""),
    })


@app.get("/defects/recurring")
def get_recurring_defects(
    governance_status: str = Query(default=""),
    priority_level: str = Query(default=""),
    area: str = Query(default=""),
    device: str = Query(default=""),
    limit: int = Query(default=100)
):
    defects = get_cached_v4(
        "defects",
        current_defects_snapshot,
        ttl_seconds=60
    ).get("defects", [])
    filtered = []

    for defect in defects:
        if governance_status and defect.get("governance_status") != governance_status:
            continue
        if priority_level and defect.get("priority_level") != priority_level:
            continue
        if not filter_by_text(defect.get("area", ""), area):
            continue
        if not filter_by_text(defect.get("device", ""), device):
            continue
        filtered.append(defect)

    return {
        "generate_time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "total": len(filtered),
        "defects": filtered[:max(1, limit)],
    }


@app.get("/defects/stats")
def get_defects_stats():
    return get_cached_v4(
        "defects",
        current_defects_snapshot,
        ttl_seconds=60
    ).get("stats", {})


@app.get("/defects/export/csv")
def export_defects_csv():
    defects = current_defects_snapshot().get("defects", [])
    fields = [
        "defect_id", "priority_level", "priority_score", "device", "ip",
        "area", "fault_type", "occurrence_count_7d",
        "occurrence_count_30d", "total_duration_30d_text",
        "health_score", "governance_status", "owner", "last_seen",
        "suspected_pattern", "recommended_action",
    ]
    headers = [
        "缺陷ID", "优先级", "优先分", "设备", "IP", "区域",
        "故障类型", "7天次数", "30天次数", "30天离线时长",
        "健康评分", "治理状态", "责任人", "最近发生",
        "疑似模式", "建议措施",
    ]
    return csv_response(simple_csv(defects, headers, fields), "defects.csv")


@app.get("/defects/export/md")
def export_defects_markdown():
    defects = current_defects_snapshot().get("defects", [])
    fields = [
        "priority_level", "device", "area", "fault_type",
        "occurrence_count_30d", "total_duration_30d_text",
        "health_score", "governance_status",
    ]
    headers = ["优先级", "设备", "区域", "故障", "30天次数", "时长", "健康分", "状态"]
    return markdown_response(
        simple_markdown("重复缺陷治理导出", defects, headers, fields),
        "defects.md"
    )


@app.get("/defects/{defect_id}")
def get_defect_detail(defect_id: str):
    defects = current_defects_snapshot().get("defects", [])

    for defect in defects:
        if defect.get("defect_id") == defect_id:
            rows = [
                row for row in read_history_rows()
                if (
                    row.get("device") == defect.get("device")
                    and row.get("type") == defect.get("fault_type")
                )
            ]
            events = [
                event for event in current_events_snapshot(write_snapshot=False).get("events", [])
                if defect.get("device") in event.get("affected_devices", [])
                or event.get("root_device") == defect.get("device")
            ]
            return {
                "defect": defect,
                "history": rows[-200:],
                "events": events[:50],
            }

    raise HTTPException(status_code=404, detail="重复缺陷不存在")


@app.put("/defects/{defect_id}")
def update_defect(defect_id: str, payload: dict = Body(default={})):
    snapshot = current_defects_snapshot(write_snapshot=False)
    defects = snapshot.get("defects", [])
    allowed_fields = {
        "governance_status",
        "owner",
        "planned_action",
        "planned_finish_time",
        "analysis_note",
        "suspected_cause",
        "recommended_action",
        "completed_time",
        "before_alarm_count",
        "after_alarm_count",
        "remark",
    }
    found = False

    for defect in defects:
        if defect.get("defect_id") != defect_id:
            continue

        for field in allowed_fields:
            if field in payload:
                defect[field] = payload.get(field, "")

        matching_rows = [
            row for row in asset_engine.occurred_rows(read_history_rows())
            if (
                row.get("device") == defect.get("device")
                and row.get("type") == defect.get("fault_type")
            )
        ]
        improvement = asset_engine.defect_improvement_state(
            defect,
            matching_rows,
            load_asset_config()
        )
        defect.update(improvement)
        defect["last_update_time"] = time.strftime("%Y-%m-%d %H:%M:%S")
        found = True
        break

    if not found:
        raise HTTPException(status_code=404, detail="重复缺陷不存在")

    snapshot["defects"] = defects
    snapshot["stats"] = asset_engine.defect_stats(
        defects,
        read_history_rows()
    )
    with v4_data_lock:
        asset_engine.write_json(RECURRING_DEFECTS_FILE, snapshot)
    clear_v4_cache()
    return {
        "status": "ok",
        "defect_id": defect_id,
    }


@app.post("/defects/{defect_id}/status")
def update_defect_status(defect_id: str, payload: dict = Body(default={})):
    allowed = {"待分析", "待治理", "治理中", "观察中", "已治理", "治理无效", "已忽略"}
    status = str(payload.get("governance_status") or payload.get("status") or "").strip()

    if status not in allowed:
        raise HTTPException(status_code=400, detail="治理状态不合法")

    result = update_defect(defect_id, {
        "governance_status": status,
        "remark": payload.get("remark", ""),
        "completed_time": (
            time.strftime("%Y-%m-%d %H:%M:%S")
            if status == "已治理"
            else payload.get("completed_time", "")
        ),
    })

    if status == "已治理":
        create_defect_value_candidates(defect_id)

    return result


@app.post("/defects/{defect_id}/assign")
def assign_defect(defect_id: str, payload: dict = Body(default={})):
    owner = str(payload.get("owner") or "").strip()

    if not owner:
        raise HTTPException(status_code=400, detail="责任人不能为空")

    return update_defect(defect_id, {
        "owner": owner,
        "governance_status": payload.get("governance_status", "待治理"),
        "planned_action": payload.get("planned_action", ""),
        "planned_finish_time": payload.get("planned_finish_time", ""),
        "remark": payload.get("remark", ""),
    })


@app.post("/defects/{defect_id}/ignore")
def ignore_defect(defect_id: str, payload: dict = Body(default={})):
    return update_defect(defect_id, {
        "governance_status": "已忽略",
        "remark": payload.get("remark", ""),
    })


@app.get("/health/scores")
def get_health_scores(
    health_level: str = Query(default=""),
    device_type: str = Query(default=""),
    area: str = Query(default=""),
    min_score: str = Query(default=""),
    max_score: str = Query(default=""),
    sort: str = Query(default="score"),
    limit: int = Query(default=500)
):
    scores = current_health_scores()
    filtered = []
    min_value = float(min_score) if str(min_score).strip() else None
    max_value = float(max_score) if str(max_score).strip() else None

    for score in scores:
        if health_level and score.get("health_level") != health_level:
            continue
        if device_type and score.get("device_type") != device_type:
            continue
        if not filter_by_text(score.get("area", ""), area):
            continue
        current_score = float(score.get("health_score") or 0)
        if min_value is not None and current_score < min_value:
            continue
        if max_value is not None and current_score > max_value:
            continue
        filtered.append(score)

    if sort == "fault_count":
        filtered.sort(key=lambda item: item.get("fault_count_30d", 0), reverse=True)
    elif sort == "duration":
        filtered.sort(key=lambda item: item.get("offline_duration_30d", 0), reverse=True)
    else:
        filtered.sort(key=lambda item: item.get("health_score", 100))

    return {
        "generate_time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "total": len(filtered),
        "scores": filtered[:max(1, limit)],
    }


@app.get("/health/summary")
def get_health_summary():
    return asset_engine.health_summary(current_health_scores())


@app.get("/health/ranking")
def get_health_ranking():
    return asset_engine.health_ranking(current_health_scores())


@app.get("/health/trend")
def get_health_trend(device: str = Query(default="")):
    scores = current_health_scores()
    selected = [
        item for item in scores
        if not device or item.get("device") == device
    ]
    return {
        "generate_time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "trend": [
            {
                "device": item.get("device", ""),
                "score_change_7d": item.get("score_change_7d", 0),
                "score_change_30d": item.get("score_change_30d", 0),
                "health_score": item.get("health_score", 0),
            }
            for item in selected[:200]
        ],
    }


@app.get("/health/export/csv")
def export_health_csv():
    scores = current_health_scores()
    fields = [
        "device", "ip", "area", "device_type", "health_score",
        "health_level", "score_change_7d", "fault_count_30d",
        "offline_duration_30d_text", "main_risk", "recommended_action",
    ]
    headers = [
        "设备", "IP", "区域", "类型", "健康分", "健康等级",
        "7天变化", "30天告警", "累计离线", "主要风险", "建议措施",
    ]
    return csv_response(simple_csv(scores, headers, fields), "health_scores.csv")


@app.get("/health/export/md")
def export_health_markdown():
    scores = current_health_scores()
    fields = [
        "device", "area", "device_type", "health_score",
        "health_level", "main_risk", "recommended_action",
    ]
    headers = ["设备", "区域", "类型", "健康分", "等级", "风险", "建议"]
    return markdown_response(
        simple_markdown("设备健康度导出", scores, headers, fields),
        "health_scores.md"
    )


@app.get("/health/devices/{device_id}")
def get_health_device(device_id: str):
    scores = current_health_scores()

    for item in scores:
        if str(item.get("device_id")) == str(device_id) or item.get("device") == device_id:
            events = [
                event for event in current_events_snapshot(write_snapshot=False).get("events", [])
                if item.get("device") in event.get("affected_devices", [])
                or item.get("device") == event.get("root_device")
            ]
            defects = [
                defect for defect in current_defects_snapshot(write_snapshot=False).get("defects", [])
                if defect.get("device") == item.get("device")
            ]
            return {
                "device": item,
                "events": events[:50],
                "defects": defects,
            }

    raise HTTPException(status_code=404, detail="设备健康记录不存在")


@app.get("/priority/today")
def get_today_priority():
    events = current_events_snapshot(write_snapshot=False).get(
        "events",
        []
    )
    defects = current_defects_snapshot(write_snapshot=False).get(
        "defects",
        []
    )
    return asset_engine.build_priority(events, defects)


@app.get("/value/analysis")
def get_value_analysis(
    start_date: str = Query(default=""),
    end_date: str = Query(default=""),
    area: str = Query(default=""),
    device_type: str = Query(default=""),
    value_type: str = Query(default=""),
    status: str = Query(default="")
):
    return analysis_from_query(
        start_date,
        end_date,
        area,
        device_type,
        value_type,
        status,
    )


@app.get("/value/analysis/trend")
def get_value_analysis_trend(
    start_date: str = Query(default=""),
    end_date: str = Query(default="")
):
    analysis = build_unified_analysis(start_date=start_date, end_date=end_date)
    return {
        "generate_time": analysis.get("generate_time", ""),
        "alarm_compression_trend": analysis.get("charts", {}).get("alarm_compression_trend", []),
        "monthly_value_trend": analysis.get("charts", {}).get("monthly_value_trend", []),
        "confirmed_pending_compare": analysis.get("charts", {}).get("confirmed_pending_compare", []),
    }


@app.get("/value/analysis/by-area")
def get_value_analysis_by_area(
    start_date: str = Query(default=""),
    end_date: str = Query(default="")
):
    analysis = build_unified_analysis(start_date=start_date, end_date=end_date)
    return {
        "generate_time": analysis.get("generate_time", ""),
        "defect_area_top10": analysis.get("charts", {}).get("defect_area_top10", []),
        "high_risk_area_top10": analysis.get("health", {}).get("high_risk_area_top10", []),
        "top_area_contributors": analysis.get("charts", {}).get("top_area_contributors", []),
    }


@app.get("/value/analysis/by-device-type")
def get_value_analysis_by_device_type(
    start_date: str = Query(default=""),
    end_date: str = Query(default="")
):
    analysis = build_unified_analysis(start_date=start_date, end_date=end_date)
    charts = analysis.get("charts", {})
    return {
        "generate_time": analysis.get("generate_time", ""),
        "raw_alarm_by_device_type": charts.get("raw_alarm_by_device_type", []),
        "event_root_type_distribution": charts.get("event_root_type_distribution", []),
        "health_type_lowest": charts.get("health_type_lowest", []),
    }


@app.get("/value/analysis/by-value-type")
def get_value_analysis_by_value_type(
    start_date: str = Query(default=""),
    end_date: str = Query(default="")
):
    analysis = build_unified_analysis(start_date=start_date, end_date=end_date)
    return {
        "generate_time": analysis.get("generate_time", ""),
        "items": analysis.get("charts", {}).get("value_type_distribution", []),
    }


@app.get("/value/analysis/top-contributors")
def get_value_analysis_top_contributors(
    start_date: str = Query(default=""),
    end_date: str = Query(default="")
):
    analysis = build_unified_analysis(start_date=start_date, end_date=end_date)
    return {
        "generate_time": analysis.get("generate_time", ""),
        "devices": analysis.get("charts", {}).get("top_device_contributors", []),
        "areas": analysis.get("charts", {}).get("top_area_contributors", []),
    }


@app.get("/value/analysis/export/csv")
def export_value_analysis_csv(
    start_date: str = Query(default=""),
    end_date: str = Query(default=""),
    area: str = Query(default=""),
    device_type: str = Query(default=""),
    value_type: str = Query(default=""),
    status: str = Query(default="")
):
    analysis = analysis_from_query(
        start_date,
        end_date,
        area,
        device_type,
        value_type,
        status,
    )
    return csv_response(
        result_metrics_service.analysis_csv(analysis),
        "value_analysis.csv"
    )


@app.get("/value/analysis/export/md")
def export_value_analysis_markdown(
    start_date: str = Query(default=""),
    end_date: str = Query(default=""),
    area: str = Query(default=""),
    device_type: str = Query(default=""),
    value_type: str = Query(default=""),
    status: str = Query(default="")
):
    analysis = analysis_from_query(
        start_date,
        end_date,
        area,
        device_type,
        value_type,
        status,
    )
    return markdown_response(
        result_metrics_service.analysis_markdown(analysis),
        "value_analysis.md"
    )


@app.get("/leadership/overview")
def get_leadership_overview(
    start_date: str = Query(default=""),
    end_date: str = Query(default="")
):
    analysis = build_unified_analysis(
        start_date=start_date,
        end_date=end_date
    )
    overview = result_metrics_service.leadership_view(
        analysis,
        len(load_all_devices())
    )

    if result_package_config().get("mask_ip_in_leadership_view", True):
        for item in overview.get("typical_cases", []):
            if "ip" in item:
                item["ip"] = result_metrics_service.mask_ip_text(item.get("ip", ""))

    return overview


@app.get("/push/events")
def get_push_events(
    include_general: bool = Query(default=False),
    limit: int = Query(default=50)
):
    events = current_events_snapshot(write_snapshot=False).get("events", [])
    push_items = []
    seen_ids = set()

    for event in events:
        event_id = str(event.get("event_id") or "").strip()

        if not event_id or event_id in seen_ids:
            continue
        if not asset_engine.is_active_event(event):
            continue
        if event.get("event_level") == "一般" and not include_general:
            continue
        if not event.get("root_device") and not event.get("affected_devices"):
            continue

        seen_ids.add(event_id)

        push_items.append({
            "event_id": event_id,
            "event_level": event.get("event_level", event.get("level", "")),
            "event_type": event.get("event_type", ""),
            "root_device": event.get("root_device", ""),
            "root_device_ip": event.get("root_device_ip", ""),
            "area": event.get("area", ""),
            "affected_devices": event.get("affected_devices", []),
            "affected_count": event.get("affected_count", 0),
            "raw_alarm_count": event.get("raw_alarm_count", 0),
            "start_time": event.get("start_time", ""),
            "duration_seconds": event.get("duration_seconds", 0),
            "duration_text": event.get("duration_text", ""),
            "probable_cause": event.get("probable_cause", ""),
            "recommended_action": event.get("recommended_action", ""),
            "status": event.get("status", ""),
            "handling_status": event.get("handling_status", ""),
            "source_alarm_keys": event.get("source_alarm_keys", []),
            "source_alarm_ids": [
                str(key).split("|", 1)[0]
                for key in event.get("source_alarm_keys", [])
                if str(key).split("|", 1)[0]
            ],
        })

    push_items.sort(
        key=lambda item: (
            {"严重": 0, "较重": 1, "一般": 2}.get(item.get("event_level"), 9),
            -asset_engine.to_int(item.get("affected_count"), 0),
            -asset_engine.to_int(item.get("duration_seconds"), 0),
        )
    )

    return {
        "generate_time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "events": push_items[:max(1, limit)],
    }


@app.get("/push/events/recovered")
def get_push_recovered_events(
    minutes: int = Query(default=60),
    limit: int = Query(default=50)
):
    events = current_events_snapshot(write_snapshot=False).get("events", [])
    threshold = datetime.now() - timedelta(minutes=max(1, minutes))
    recovered = []
    seen_keys = set()

    for event in events:
        event_id = str(event.get("event_id") or "").strip()
        recover_time = asset_engine.parse_time(event.get("recover_time", ""))

        if not event_id or recover_time is None or recover_time < threshold:
            continue
        if event.get("handling_status") in {"误报", "已归档"}:
            continue
        if event.get("status") in {"已忽略", "已归档"}:
            continue

        key = f"{event_id}|{event.get('recover_time', '')}"

        if key in seen_keys:
            continue

        seen_keys.add(key)
        recovered.append({
            "event_id": event_id,
            "event_level": event.get("event_level", event.get("level", "")),
            "event_type": event.get("event_type", ""),
            "root_device": event.get("root_device", ""),
            "root_device_ip": event.get("root_device_ip", ""),
            "area": event.get("area", ""),
            "affected_devices": event.get("affected_devices", []),
            "affected_count": event.get("affected_count", 0),
            "recover_time": event.get("recover_time", ""),
            "duration_seconds": event.get("duration_seconds", 0),
            "duration_text": event.get("duration_text", ""),
        })

    recovered.sort(key=lambda item: item.get("recover_time", ""), reverse=True)
    return {
        "generate_time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "events": recovered[:max(1, limit)],
    }


@app.get("/push/value-summary")
def get_push_value_summary(
    start_date: str = Query(default=""),
    end_date: str = Query(default="")
):
    analysis = build_unified_analysis(
        start_date=start_date,
        end_date=end_date
    )
    metrics = analysis.get("result_metrics", {})
    alarm = metrics.get("alarm", {})
    event_metrics = metrics.get("event", {})
    defects = metrics.get("defect", {})
    health = metrics.get("health", {})
    value = metrics.get("value", {})
    events = current_events_snapshot(write_snapshot=False).get("events", [])

    return {
        "generate_time": analysis.get("generate_time", ""),
        "raw_alarm_count": alarm.get("raw_alarm_count", 0),
        "event_count": event_metrics.get("event_count", 0),
        "compression_rate": event_metrics.get("compression_rate", 0),
        "recurring_defect_count": defects.get("total", 0),
        "high_risk_device_count": health.get("high_risk_count", 0),
        "confirmed_saved_hours": value.get("confirmed_labor_hours", 0),
        "confirmed_value_amount": value.get("confirmed_amount", 0),
        "active_serious_event_count": len([
            event for event in events
            if asset_engine.is_active_event(event)
            and (
                event.get("event_level") == "严重"
                or event.get("level") == "严重"
            )
        ]),
    }


@app.get("/value/ledger")
def get_value_ledger(
    status: str = Query(default=""),
    value_type: str = Query(default=""),
    device: str = Query(default=""),
    limit: int = Query(default=500)
):
    records = load_ledger_records()
    filtered = []

    for record in records:
        if status and record.get("status") != status:
            continue
        if value_type and record.get("value_type") != value_type:
            continue
        if not filter_by_text(record.get("device", ""), device):
            continue
        filtered.append(record)

    filtered.sort(
        key=lambda item: (
            item.get("date", ""),
            item.get("create_time", "")
        ),
        reverse=True
    )

    return {
        "generate_time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "total": len(filtered),
        "records": filtered[:max(1, limit)],
    }


@app.post("/value/ledger")
def create_value_ledger(payload: dict = Body(default={})):
    records = load_ledger_records()
    record = asset_engine.normalize_ledger_record(
        payload,
        load_value_config()
    )
    records.append(record)
    save_ledger_records(records)
    clear_v4_cache()
    return record


@app.get("/value/ledger/{value_id}")
def get_value_record(value_id: str):
    for record in load_ledger_records():
        if record.get("value_id") == value_id:
            return record

    raise HTTPException(status_code=404, detail="台账记录不存在")


@app.put("/value/ledger/{value_id}")
def update_value_ledger(value_id: str, payload: dict = Body(default={})):
    records = load_ledger_records()
    found = False
    updated = None

    for index, record in enumerate(records):
        if record.get("value_id") != value_id:
            continue

        merged = record.copy()
        merged.update(payload)
        merged["value_id"] = value_id
        updated = asset_engine.normalize_ledger_record(
            merged,
            load_value_config()
        )
        records[index] = updated
        found = True
        break

    if not found:
        raise HTTPException(status_code=404, detail="台账记录不存在")

    save_ledger_records(records)
    clear_v4_cache()
    return updated


@app.post("/value/ledger/{value_id}/confirm")
def confirm_value_ledger(value_id: str, payload: dict = Body(default={})):
    confirmed_by = str(payload.get("confirmed_by") or "").strip()

    if not confirmed_by:
        raise HTTPException(status_code=400, detail="确认人不能为空")

    return update_value_ledger(value_id, {
        "status": "已确认",
        "confirmed_by": confirmed_by,
        "confirmed_time": payload.get(
            "confirmed_time",
            time.strftime("%Y-%m-%d %H:%M:%S")
        ),
        "remark": payload.get("remark", ""),
    })


@app.post("/value/ledger/{value_id}/reject")
def reject_value_ledger(value_id: str, payload: dict = Body(default={})):
    return update_value_ledger(value_id, {
        "status": "已驳回",
        "rejected_reason": payload.get("rejected_reason", ""),
        "remark": payload.get("remark", ""),
    })


@app.post("/value/ledger/{value_id}/cancel")
def cancel_value_ledger(value_id: str, payload: dict = Body(default={})):
    return update_value_ledger(value_id, {
        "status": "已作废",
        "remark": payload.get("remark", ""),
    })


@app.get("/value/summary")
def get_value_summary():
    return asset_engine.value_summary(load_ledger_records())


@app.get("/value/export/csv")
def export_value_csv():
    return Response(
        content=asset_engine.ledger_csv(load_ledger_records()),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": "attachment; filename=value_ledger.csv"
        }
    )


@app.get("/value/export/md")
def export_value_markdown():
    return Response(
        content=asset_engine.ledger_markdown(load_ledger_records()),
        media_type="text/markdown; charset=utf-8",
        headers={
            "Content-Disposition": "attachment; filename=value_ledger.md"
        }
    )


def run_result_package_job(start_date="", end_date=""):
    global result_package_status

    with result_package_lock:
        result_package_status.update({
            "status": "running",
            "message": "成果数据包生成中",
            "package_name": "",
            "zip_path": "",
            "generate_time": time.strftime("%Y-%m-%d %H:%M:%S"),
            "manifest": {},
            "data_quality": {},
            "error": "",
        })

    try:
        result = build_result_package(start_date, end_date)
        with result_package_lock:
            result_package_status.update({
                "status": "success",
                "message": "成果数据包已生成",
                "package_name": result.get("package_name", ""),
                "zip_path": result.get("zip_path", ""),
                "generate_time": time.strftime("%Y-%m-%d %H:%M:%S"),
                "manifest": result.get("manifest", {}),
                "data_quality": result.get("data_quality", {}),
                "manifest_sha256": result.get("manifest_sha256", ""),
                "error": "",
            })
    except Exception as error:
        with result_package_lock:
            result_package_status.update({
                "status": "failed",
                "message": str(error),
                "generate_time": time.strftime("%Y-%m-%d %H:%M:%S"),
                "error": str(error),
            })


@app.post("/exports/result-package")
def start_result_package(
    payload: dict = Body(default={})
):
    with result_package_lock:
        if result_package_status.get("status") == "running":
            return JSONResponse(
                status_code=409,
                content={
                    **result_package_status,
                    "message": "已有成果数据包生成任务正在运行",
                }
            )

    start_date = str(payload.get("start_date") or "")
    end_date = str(payload.get("end_date") or "")
    thread = threading.Thread(
        target=run_result_package_job,
        args=(start_date, end_date),
        daemon=True
    )
    thread.start()
    return {
        "status": "running",
        "message": "成果数据包生成任务已启动",
    }


@app.get("/exports/result-package")
def generate_result_package_direct(
    start_date: str = Query(default=""),
    end_date: str = Query(default="")
):
    with result_package_lock:
        if result_package_status.get("status") == "running":
            raise HTTPException(status_code=409, detail="已有成果数据包生成任务正在运行")

    try:
        result = build_result_package(start_date, end_date)
    except RuntimeError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error

    return FileResponse(
        result["zip_path"],
        media_type="application/zip",
        filename=os.path.basename(result["zip_path"])
    )


@app.get("/exports/result-package/status")
def get_result_package_status():
    with result_package_lock:
        return result_package_status.copy()


@app.get("/exports/result-package/list")
def list_result_packages():
    os.makedirs(EXPORTS_DIR, exist_ok=True)
    items = []

    for name in os.listdir(EXPORTS_DIR):
        if not name.startswith("V4.0成果数据包_"):
            continue

        path = os.path.join(EXPORTS_DIR, name)
        manifest = {}
        manifest_path = (
            os.path.join(EXPORTS_DIR, name[:-4], "manifest.json")
            if name.endswith(".zip")
            else os.path.join(path, "manifest.json")
        )

        if os.path.exists(manifest_path):
            try:
                with open(manifest_path, "r", encoding="utf-8") as file:
                    manifest = json.load(file)
            except (OSError, json.JSONDecodeError):
                manifest = {}

        data_quality = manifest.get("data_quality", {})
        items.append({
            "name": name,
            "path": path,
            "is_zip": name.endswith(".zip"),
            "size": os.path.getsize(path) if os.path.isfile(path) else 0,
            "modified_time": time.strftime(
                "%Y-%m-%d %H:%M:%S",
                time.localtime(os.path.getmtime(path))
            ),
            "data_quality_status": data_quality.get("status", ""),
            "data_quality_score": data_quality.get("score", ""),
            "warning_count": data_quality.get("warning_count", 0),
            "error_count": data_quality.get("error_count", 0),
            "period": manifest.get("period", {}),
        })

    items.sort(key=lambda item: item.get("modified_time", ""), reverse=True)
    return {
        "generate_time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "packages": items,
    }


@app.get("/exports/result-package/download")
def download_result_package(name: str = Query(default="")):
    if not name or "/" in name or "\\" in name or ".." in name:
        raise HTTPException(status_code=400, detail="成果包名称不合法")

    exports_root = os.path.abspath(EXPORTS_DIR)
    path = os.path.abspath(os.path.join(EXPORTS_DIR, name))

    if not path.endswith(".zip"):
        path = path + ".zip"

    if (
        not path.startswith(exports_root + os.sep)
        or not os.path.isfile(path)
    ):
        raise HTTPException(status_code=404, detail="成果包不存在")

    return FileResponse(
        path,
        media_type="application/zip",
        filename=os.path.basename(path)
    )
