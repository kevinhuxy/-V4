from collections import defaultdict
from datetime import datetime, time as datetime_time, timedelta

import asset_engine


DEFAULT_DAYS = 7
DEFAULT_SHORT_FLUCTUATION_SECONDS = 600

DURATION_BUCKETS = [
    ("0-10分钟", 0, 10 * 60),
    ("10-30分钟", 10 * 60, 30 * 60),
    ("30分钟-2小时", 30 * 60, 2 * 3600),
    ("2-24小时", 2 * 3600, 24 * 3600),
    ("24小时及以上", 24 * 3600, None),
]


def to_int(value, default=0):
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def format_duration(seconds):
    seconds = max(0, to_int(seconds, 0))
    if seconds < 60:
        return f"{seconds}秒"
    if seconds < 3600:
        return f"{seconds // 60}分钟"

    hours, remainder = divmod(seconds, 3600)
    minutes = remainder // 60
    if minutes:
        return f"{hours}小时{minutes}分钟"
    return f"{hours}小时"


def observation_window(days=DEFAULT_DAYS, now=None):
    days = min(90, max(1, to_int(days, DEFAULT_DAYS)))
    now = now or datetime.now()
    start_date = now.date() - timedelta(days=days - 1)
    start = datetime.combine(start_date, datetime_time.min)
    return days, start, now


def enabled_devices(devices):
    return [
        item for item in devices or []
        if (
            isinstance(item, dict)
            and str(item.get("enabled", "1")).strip() != "0"
        )
    ]


def device_status_summary(devices):
    summary = {
        "enabled": 0,
        "online": 0,
        "offline": 0,
        "suspected_offline": 0,
        "unknown": 0,
    }

    for device in enabled_devices(devices):
        summary["enabled"] += 1
        status = str(device.get("status") or "unknown").strip()
        if status not in summary or status == "enabled":
            status = "unknown"
        summary[status] += 1

    summary["status_pending"] = (
        summary["suspected_offline"] + summary["unknown"]
    )
    summary["online_rate"] = (
        round(summary["online"] / summary["enabled"] * 100, 1)
        if summary["enabled"] else 0
    )
    return summary


def event_duration_seconds(event, now=None):
    now = now or datetime.now()
    raw_duration = event.get("duration_seconds")

    if raw_duration not in (None, ""):
        duration = to_int(raw_duration, -1)
        if duration >= 0:
            return duration

    start = asset_engine.parse_time(event.get("start_time"))
    end = asset_engine.parse_time(event.get("recover_time"))
    if start is None:
        return None
    if end is None and asset_engine.is_active_event(event):
        end = now
    if end is None:
        return None
    return max(0, int((end - start).total_seconds()))


def event_overlaps_window(event, start, end):
    event_start = asset_engine.parse_time(event.get("start_time"))
    if event_start is None or event_start > end:
        return False

    event_end = asset_engine.parse_time(event.get("recover_time"))
    if event_end is None and not asset_engine.is_active_event(event):
        event_end = event_start
    return event_end is None or event_end >= start


def duration_bucket_name(seconds):
    if seconds is None:
        return "时长未知"

    for label, lower, upper in DURATION_BUCKETS:
        if upper is None and seconds >= lower:
            return label
        if lower <= seconds < upper:
            return label
    return "时长未知"


def duration_layers(events, start, end, now=None):
    now = now or end
    labels = [item[0] for item in DURATION_BUCKETS] + ["时长未知"]
    layers = {
        label: {
            "label": label,
            "count": 0,
            "active_count": 0,
            "recovered_count": 0,
            "closed_count": 0,
            "share": 0,
        }
        for label in labels
    }
    observed = [
        event for event in events or []
        if isinstance(event, dict) and event_overlaps_window(event, start, end)
    ]

    for event in observed:
        label = duration_bucket_name(event_duration_seconds(event, now))
        layer = layers[label]
        layer["count"] += 1
        if asset_engine.is_active_event(event):
            layer["active_count"] += 1
        elif event.get("recover_time") or event.get("status") == "已恢复":
            layer["recovered_count"] += 1
        else:
            layer["closed_count"] += 1

    total = len(observed)
    for layer in layers.values():
        layer["share"] = (
            round(layer["count"] / total * 100, 1)
            if total else 0
        )

    return {
        "total": total,
        "active_count": sum(item["active_count"] for item in layers.values()),
        "recovered_count": sum(item["recovered_count"] for item in layers.values()),
        "closed_count": sum(item["closed_count"] for item in layers.values()),
        "layers": [layers[label] for label in labels],
    }


def incident_duration_seconds(occurred, latest):
    duration = latest.get("duration_seconds")
    if duration not in (None, ""):
        parsed = to_int(duration, -1)
        if parsed >= 0:
            return parsed

    start = asset_engine.parse_time(occurred.get("start_time"))
    recover = asset_engine.parse_time(latest.get("recover_time"))
    if start is None or recover is None:
        return None
    return max(0, int((recover - start).total_seconds()))


def short_fluctuation_rows(
    history,
    start,
    end,
    threshold_seconds=DEFAULT_SHORT_FLUCTUATION_SECONDS,
):
    threshold_seconds = max(1, to_int(
        threshold_seconds,
        DEFAULT_SHORT_FLUCTUATION_SECONDS,
    ))
    latest_by_incident = asset_engine.latest_by_incident(history or [])
    result = []

    for occurred in asset_engine.occurred_rows(history or []):
        occurred_time = asset_engine.parse_time(occurred.get("start_time"))
        if occurred_time is None or occurred_time < start or occurred_time > end:
            continue

        key = asset_engine.incident_key(occurred)
        latest = latest_by_incident.get(key, occurred)
        if not (latest.get("recover_time") or latest.get("status") == "已恢复"):
            continue

        duration = incident_duration_seconds(occurred, latest)
        if duration is None or duration <= 0 or duration > threshold_seconds:
            continue

        result.append({
            "incident_id": occurred.get("incident_id") or key,
            "device": occurred.get("device", "") or "未命名设备",
            "area": occurred.get("area", "") or latest.get("area", ""),
            "device_type": occurred.get("device_type", ""),
            "fault_type": occurred.get("type", "") or occurred.get("event_type", ""),
            "level": occurred.get("level", ""),
            "start_time": occurred.get("start_time", ""),
            "recover_time": latest.get("recover_time", ""),
            "duration_seconds": duration,
        })

    return result


def short_fluctuation_top(rows, limit=10):
    grouped = defaultdict(lambda: {
        "device": "",
        "area": "",
        "device_type": "",
        "fluctuation_count": 0,
        "total_duration_seconds": 0,
        "latest_time": "",
        "fault_types": set(),
    })

    for row in rows or []:
        device = row.get("device", "") or "未命名设备"
        item = grouped[device]
        item["device"] = device
        item["area"] = item["area"] or row.get("area", "")
        item["device_type"] = item["device_type"] or row.get("device_type", "")
        item["fluctuation_count"] += 1
        item["total_duration_seconds"] += to_int(row.get("duration_seconds"), 0)
        item["latest_time"] = max(item["latest_time"], row.get("start_time", ""))
        if row.get("fault_type"):
            item["fault_types"].add(row.get("fault_type"))

    result = []
    for item in grouped.values():
        count = item["fluctuation_count"]
        item["average_duration_seconds"] = (
            round(item["total_duration_seconds"] / count)
            if count else 0
        )
        item["average_duration_text"] = format_duration(
            item["average_duration_seconds"]
        )
        item["total_duration_text"] = format_duration(
            item["total_duration_seconds"]
        )
        item["fault_types"] = "、".join(sorted(item["fault_types"]))
        result.append(item)

    result.sort(key=lambda item: (
        -item["fluctuation_count"],
        -item["total_duration_seconds"],
        item["device"],
    ))
    return result[:max(1, to_int(limit, 10))]


def daily_baseline(history, events, start, end, fluctuation_rows):
    occurred = asset_engine.occurred_rows(history or [])
    latest_by_incident = asset_engine.latest_by_incident(history or [])
    fluctuations_by_day = defaultdict(int)
    for row in fluctuation_rows:
        fluctuations_by_day[str(row.get("start_time", ""))[:10]] += 1

    result = []
    current_date = start.date()
    while current_date <= end.date():
        day_text = current_date.isoformat()
        day_occurrences = [
            row for row in occurred
            if str(row.get("start_time", ""))[:10] == day_text
        ]
        recovered_durations = []
        for row in day_occurrences:
            latest = latest_by_incident.get(asset_engine.incident_key(row), row)
            duration = incident_duration_seconds(row, latest)
            if (
                duration is not None
                and (latest.get("recover_time") or latest.get("status") == "已恢复")
            ):
                recovered_durations.append(duration)

        day_events = [
            event for event in events or []
            if str(event.get("start_time", ""))[:10] == day_text
        ]
        result.append({
            "date": day_text,
            "alarm_incident_count": len(day_occurrences),
            "event_count": len(day_events),
            "recovered_incident_count": len(recovered_durations),
            "short_fluctuation_count": fluctuations_by_day[day_text],
            "average_recovery_seconds": (
                round(sum(recovered_durations) / len(recovered_durations))
                if recovered_durations else 0
            ),
            "average_recovery_text": (
                format_duration(sum(recovered_durations) / len(recovered_durations))
                if recovered_durations else "无恢复样本"
            ),
        })
        current_date += timedelta(days=1)

    return result


def latest_history_time(history):
    values = []
    for row in history or []:
        for field in ("start_time", "recover_time"):
            parsed = asset_engine.parse_time(row.get(field))
            if parsed:
                values.append(parsed)
    return max(values) if values else None


def build_summary(
    devices,
    history,
    events,
    config=None,
    days=DEFAULT_DAYS,
    now=None,
    top_limit=10,
):
    days, start, end = observation_window(days, now)
    config = config or {}
    short_seconds = to_int(
        config.get("short_recover_seconds"),
        DEFAULT_SHORT_FLUCTUATION_SECONDS,
    )
    fluctuations = short_fluctuation_rows(
        history,
        start,
        end,
        threshold_seconds=short_seconds,
    )
    latest = latest_history_time(history)
    freshness_hours = (
        round(max(0, (end - latest).total_seconds()) / 3600, 1)
        if latest else None
    )

    return {
        "version": "V4.0-RC4",
        "generate_time": end.strftime(asset_engine.TIME_FORMAT),
        "period": {
            "days": days,
            "start_time": start.strftime(asset_engine.TIME_FORMAT),
            "end_time": end.strftime(asset_engine.TIME_FORMAT),
        },
        "device_status": device_status_summary(devices),
        "event_duration": duration_layers(events, start, end, end),
        "short_fluctuation": {
            "threshold_seconds": short_seconds,
            "threshold_text": format_duration(short_seconds),
            "incident_count": len(fluctuations),
            "device_count": len({row.get("device", "") for row in fluctuations}),
            "top_devices": short_fluctuation_top(fluctuations, top_limit),
        },
        "daily_baseline": daily_baseline(
            history,
            events,
            start,
            end,
            fluctuations,
        ),
        "data_quality": {
            "history_latest_time": (
                latest.strftime(asset_engine.TIME_FORMAT) if latest else ""
            ),
            "history_freshness_hours": freshness_hours,
            "history_occurrence_count": len(asset_engine.occurred_rows(history or [])),
            "event_snapshot_count": len(events or []),
            "status": (
                "数据不足"
                if latest is None else
                "需关注"
                if freshness_hours is not None and freshness_hours > 24 else
                "正常"
            ),
        },
        "definitions": {
            "active_event": "活动状态、无恢复时间且未被误报/忽略/归档的事件",
            "duration_layer": "与观察窗口有交集的事件，按事件完整持续时间分层",
            "short_fluctuation": (
                f"观察窗口内已恢复且持续不超过{format_duration(short_seconds)}的独立告警事件"
            ),
            "threshold_scope": "仅用于RC4观察统计，不修改重复缺陷、告警或离线判定阈值",
        },
    }


def markdown_table(headers, rows):
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join(["---"] * len(headers)) + " |",
    ]
    for row in rows:
        lines.append(
            "| " + " | ".join(
                str(value if value not in (None, "") else "-")
                .replace("|", "\\|")
                .replace("\n", " ")
                for value in row
            ) + " |"
        )
    return "\n".join(lines)


def baseline_markdown(summary):
    period = summary.get("period", {})
    status = summary.get("device_status", {})
    duration = summary.get("event_duration", {})
    fluctuation = summary.get("short_fluctuation", {})
    quality = summary.get("data_quality", {})

    duration_rows = [
        [
            row.get("label"),
            row.get("count", 0),
            f"{row.get('share', 0)}%",
            row.get("active_count", 0),
            row.get("recovered_count", 0),
            row.get("closed_count", 0),
        ]
        for row in duration.get("layers", [])
    ]
    top_rows = [
        [
            index,
            row.get("device", ""),
            row.get("area", ""),
            row.get("fluctuation_count", 0),
            row.get("average_duration_text", ""),
            row.get("fault_types", ""),
            row.get("latest_time", ""),
        ]
        for index, row in enumerate(fluctuation.get("top_devices", []), 1)
    ]
    daily_rows = [
        [
            row.get("date", ""),
            row.get("alarm_incident_count", 0),
            row.get("event_count", 0),
            row.get("recovered_incident_count", 0),
            row.get("short_fluctuation_count", 0),
            row.get("average_recovery_text", ""),
        ]
        for row in summary.get("daily_baseline", [])
    ]

    lines = [
        "# V4.0-RC4 7天基线观察报表",
        "",
        f"- 观察周期：{period.get('start_time', '')} 至 {period.get('end_time', '')}",
        f"- 生成时间：{summary.get('generate_time', '')}",
        f"- 数据新鲜度：{quality.get('status', '')}；最新历史记录 {quality.get('history_latest_time') or '无'}",
        "- 保护边界：本报表仅做只读派生统计，不修改现有告警、历史数据和重复缺陷阈值。",
        "",
        "## 当前状态完整性",
        "",
        markdown_table(
            ["启用设备", "在线", "离线", "疑似离线", "未知/等待检测", "在线率"],
            [[
                status.get("enabled", 0),
                status.get("online", 0),
                status.get("offline", 0),
                status.get("suspected_offline", 0),
                status.get("unknown", 0),
                f"{status.get('online_rate', 0)}%",
            ]],
        ),
        "",
        "## 事件持续时间分层",
        "",
        markdown_table(
            ["持续时间层", "事件数", "占比", "活动", "已恢复", "已关闭"],
            duration_rows,
        ),
        "",
        "## 短时波动 Top 设备",
        "",
        f"统计口径：{summary.get('definitions', {}).get('short_fluctuation', '')}。",
        "",
        markdown_table(
            ["排名", "设备", "区域", "波动次数", "平均持续", "故障类型", "最近发生"],
            top_rows or [["-", "暂无短时波动", "-", 0, "-", "-", "-"]],
        ),
        "",
        "## 每日基线",
        "",
        markdown_table(
            ["日期", "独立告警", "压缩事件", "已恢复", "短时波动", "平均恢复时长"],
            daily_rows,
        ),
        "",
        "## 指标口径",
        "",
        f"- 活动事件：{summary.get('definitions', {}).get('active_event', '')}。",
        f"- 持续时间分层：{summary.get('definitions', {}).get('duration_layer', '')}。",
        f"- 阈值边界：{summary.get('definitions', {}).get('threshold_scope', '')}。",
        "",
    ]
    return "\n".join(lines)
