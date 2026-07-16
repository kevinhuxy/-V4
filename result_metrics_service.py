import csv
import hashlib
import io
import json
import os
import time
from datetime import datetime

import asset_engine


DATE_FMT = "%Y-%m-%d"


def today_text():
    return time.strftime(DATE_FMT)


def now_text():
    return time.strftime(asset_engine.TIME_FORMAT)


class DateRangeError(ValueError):
    pass


def parse_date(value):
    if not value:
        return None

    try:
        text = str(value).strip()
        return datetime.strptime(text[:10], DATE_FMT).date()
    except (TypeError, ValueError):
        return None


def validate_period(start_date="", end_date=""):
    start_text = str(start_date or "").strip()
    end_text = str(end_date or "").strip()

    if start_text and len(start_text) != 10:
        raise DateRangeError("start_date 必须使用 YYYY-MM-DD 格式")

    if end_text and len(end_text) != 10:
        raise DateRangeError("end_date 必须使用 YYYY-MM-DD 格式")

    start = parse_date(start_text)
    end = parse_date(end_text)

    if start_text and start is None:
        raise DateRangeError("start_date 必须使用 YYYY-MM-DD 格式")

    if end_text and end is None:
        raise DateRangeError("end_date 必须使用 YYYY-MM-DD 格式")

    if start and end and start > end:
        raise DateRangeError("start_date 不能晚于 end_date")

    return start, end


def in_date_range(value, start_date="", end_date=""):
    current = parse_date(value)

    if current is None:
        return not start_date and not end_date

    start = parse_date(start_date)
    end = parse_date(end_date)

    if start and current < start:
        return False

    if end and current > end:
        return False

    return True


def unique_rows(rows, key_fields, fallback_fields=None):
    fallback_fields = fallback_fields or key_fields
    seen = set()
    result = []

    for index, row in enumerate(rows):
        key = tuple(str(row.get(field, "")) for field in key_fields)

        if not any(key):
            key = tuple(str(row.get(field, "")) for field in fallback_fields)

        if not any(key):
            key = ("row", index)

        if key in seen:
            continue

        seen.add(key)
        result.append(row)

    return result


def alarm_incident_identity(row):
    return asset_engine.incident_identity(row)


def alarm_occurrence_rows(rows):
    seen = set()
    result = []

    for index, row in enumerate(rows):
        if row.get("status") != "发生":
            continue

        key = alarm_incident_identity(row)

        if not key or key == "|||":
            key = f"row_{index}"

        if key in seen:
            continue

        seen.add(key)
        result.append(row)

    return result


def is_active_event(row):
    return asset_engine.is_active_event(row)


def enabled_devices(devices):
    return [
        item for item in devices
        if str(item.get("enabled", "1")) != "0"
    ]


def health_enabled_filter(health_scores, devices):
    enabled = enabled_devices(devices)
    names = {str(item.get("name", "")) for item in enabled}
    ids = {
        str(item.get("id", ""))
        for item in enabled
        if item.get("id", "") != ""
    }

    return [
        item for item in health_scores
        if (
            str(item.get("device", "")) in names
            or str(item.get("device_id", "")) in ids
            or not names
        )
    ]


def safe_float(value, default=0):
    try:
        return float(value or default)
    except (TypeError, ValueError):
        return default


def confirmed_records(records):
    return [
        row for row in records
        if (
            row.get("status") == "已确认"
            and str(row.get("confirmed_by") or "").strip()
            and str(row.get("confirmed_time") or "").strip()
        )
    ]


def history_time(row):
    return (
        row.get("start_time")
        or row.get("recover_time")
        or row.get("date")
        or ""
    )


def event_time(row):
    return (
        row.get("start_time")
        or row.get("recover_time")
        or ""
    )


def filter_inputs(
    history,
    events,
    defects,
    health_scores,
    ledger,
    start_date="",
    end_date="",
    area="",
    device_type="",
    value_type="",
    status="",
):
    area = str(area or "").strip()
    device_type = str(device_type or "").strip()
    value_type = str(value_type or "").strip()
    status = str(status or "").strip()

    history_rows = [
        row for row in history
        if in_date_range(history_time(row), start_date, end_date)
        and (not area or area in str(row.get("area", "")))
        and (not device_type or row.get("device_type") == device_type)
    ]
    event_rows = [
        row for row in events
        if in_date_range(event_time(row), start_date, end_date)
        and (not area or area in str(row.get("area", "")))
        and (not device_type or row.get("root_device_type") == device_type)
        and (not status or row.get("status") == status or row.get("handling_status") == status)
    ]
    defect_rows = [
        row for row in defects
        if in_date_range(row.get("last_seen") or row.get("first_seen"), start_date, end_date)
        and (not area or area in str(row.get("area", "")))
        and (not device_type or row.get("device_type") == device_type)
        and (not status or row.get("governance_status") == status)
    ]
    health_rows = [
        row for row in health_scores
        if (not area or area in str(row.get("area", "")))
        and (not device_type or row.get("device_type") == device_type)
    ]
    ledger_rows = [
        row for row in ledger
        if in_date_range(row.get("date"), start_date, end_date)
        and (not area or area in str(row.get("area", "")))
        and (not value_type or row.get("value_type") == value_type)
        and (not status or row.get("status") == status)
    ]

    return history_rows, event_rows, defect_rows, health_rows, ledger_rows


def count_by(rows, field, limit=10):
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


def sum_value(rows, field):
    total = 0

    for row in rows:
        try:
            total += float(row.get(field) or 0)
        except (TypeError, ValueError):
            continue

    return round(total, 2)


def value_quantity(rows, value_type):
    return round(
        sum_value([
            row for row in rows
            if row.get("value_type") == value_type
        ], "saved_quantity"),
        2
    )


def day_bucket(rows, time_getter, value_getter=None):
    result = {}

    for row in rows:
        day = str(time_getter(row) or "")[:10]

        if not day:
            continue

        result.setdefault(day, 0)
        result[day] += value_getter(row) if value_getter else 1

    return [
        {"date": key, "value": round(value, 2)}
        for key, value in sorted(result.items())
    ]


def month_bucket(rows, time_getter, value_getter=None):
    result = {}

    for row in rows:
        month = str(time_getter(row) or "")[:7]

        if len(month) != 7:
            continue

        result.setdefault(month, 0)
        result[month] += value_getter(row) if value_getter else 1

    return [
        {"month": key, "value": round(value, 2)}
        for key, value in sorted(result.items())
    ]


def runtime_metrics(runtime=None, devices=None):
    runtime = runtime or {}
    devices = devices or []
    return {
        "run_days": runtime.get("run_days", "数据不足"),
        "service_start_time": runtime.get("service_start_time", "数据不足"),
        "check_rounds": runtime.get("check_rounds", "数据不足"),
        "last_check_time": runtime.get("last_check_time", "数据不足"),
        "average_check_duration_seconds": runtime.get("average_check_duration_seconds", "数据不足"),
        "max_check_duration_seconds": runtime.get("max_check_duration_seconds", "数据不足"),
        "checked_device_count": runtime.get("checked_device_count", len(devices)),
        "check_success_rate": runtime.get("check_success_rate", "数据不足"),
        "data_file_status": runtime.get("data_file_status", {}),
    }


def feishu_metrics(feishu_stats=None):
    stats = feishu_stats if isinstance(feishu_stats, dict) else {}
    return {
        "alarm_push_count": stats.get("alarm_push_count", 0),
        "recovery_push_count": stats.get("recovery_push_count", 0),
        "maintenance_push_count": stats.get("maintenance_push_count", 0),
        "event_push_count": stats.get("event_push_count", 0),
        "event_recovery_push_count": stats.get("event_recovery_push_count", 0),
        "summary_push_count": (
            stats.get("summary_push_count", 0)
            or asset_engine.to_int(stats.get("value_summary_push_count"), 0)
            + asset_engine.to_int(stats.get("weekly_summary_push_count"), 0)
        ),
        "success_count": stats.get("success_count", 0),
        "failure_count": stats.get("failure_count", 0),
        "dedup_skip_count": stats.get("dedup_skip_count", 0),
        "short_alarm_filter_count": stats.get("short_alarm_filter_count", 0),
        "source": stats.get("source", "办公网飞书网关统计文件或人工导入"),
        "updated_time": stats.get("updated_time", ""),
    }


def build_result_metrics(
    history,
    devices,
    events,
    defects,
    health_scores,
    ledger,
    start_date=None,
    end_date=None,
    mask_ip=False,
    area="",
    device_type="",
    value_type="",
    status="",
    runtime=None,
    feishu_stats=None,
):
    validate_period(start_date or "", end_date or "")
    warnings = []
    history_rows, event_rows, defect_rows, health_rows, ledger_rows = filter_inputs(
        history,
        events,
        defects,
        health_enabled_filter(health_scores, devices),
        ledger,
        start_date or "",
        end_date or "",
        area,
        device_type,
        value_type,
        status,
    )
    raw_alarm_rows = alarm_occurrence_rows(history_rows)
    unique_event_rows = unique_rows(
        event_rows,
        ["event_id"],
        ["root_device", "event_type", "start_time"]
    )
    unique_defect_rows = unique_rows(
        defect_rows,
        ["defect_id"],
        ["device", "fault_type"]
    )
    enabled = enabled_devices(devices)
    online = [
        item for item in enabled
        if item.get("online") is True
    ]
    offline = [
        item for item in enabled
        if item.get("online") is False
    ]
    raw_count = len(raw_alarm_rows)
    event_count = len(unique_event_rows)
    suppressed = max(0, raw_count - event_count)
    compression = (
        round(suppressed / raw_count * 100, 1)
        if raw_count else 0
    )
    health_rows = health_enabled_filter(health_rows, devices)
    distribution = {"健康": 0, "关注": 0, "风险": 0, "高风险": 0}

    for row in health_rows:
        score = safe_float(row.get("health_score"), 100)

        if score >= 90:
            level = "健康"
        elif score >= 75:
            level = "关注"
        elif score >= 60:
            level = "风险"
        else:
            level = "高风险"

        distribution[level] += 1

    confirmed = confirmed_records(ledger_rows)
    pending = [
        row for row in ledger_rows
        if row.get("status") in {"待确认", "自动生成", "暂估"}
    ]
    rejected = [
        row for row in ledger_rows
        if row.get("status") in {"已驳回", "已作废"}
    ]
    feishu = feishu_metrics(feishu_stats)

    if not isinstance(feishu_stats, dict) or not feishu_stats:
        warnings.append("飞书推送统计文件不存在或为空，飞书协同指标按0展示")
    elif feishu_stats.get("_missing"):
        warnings.append("飞书推送统计文件不存在，飞书协同指标按0展示")
    elif feishu_stats.get("_invalid"):
        warnings.append("飞书推送统计文件格式异常，飞书协同指标按0展示")

    runtime_data = runtime_metrics(runtime, devices)
    run_days = runtime_data.get("run_days", 0)

    if not isinstance(run_days, int):
        run_days = 0

    metrics = {
        "period": {
            "start_date": start_date or "",
            "end_date": end_date or "",
            "running_days": run_days,
        },
        "device": {
            "total": len(devices),
            "enabled": len(enabled),
            "online": len(online),
            "offline": len(offline),
            "online_rate": (
                round(len(online) / len(enabled) * 100, 1)
                if enabled else 0
            ),
        },
        "alarm": {
            "raw_alarm_count": raw_count,
            "serious_count": len([row for row in raw_alarm_rows if row.get("level") == "严重"]),
            "medium_count": len([row for row in raw_alarm_rows if row.get("level") == "较重"]),
            "normal_count": len([row for row in raw_alarm_rows if row.get("level") == "一般"]),
        },
        "event": {
            "event_count": event_count,
            "active_event_count": len([row for row in unique_event_rows if is_active_event(row)]),
            "active_severe_event_count": len([
                row for row in unique_event_rows
                if (
                    is_active_event(row)
                    and (
                        row.get("event_level") == "严重"
                        or row.get("level") == "严重"
                    )
                )
            ]),
            "recovered_event_count": len([
                row for row in unique_event_rows
                if row.get("status") == "已恢复" or row.get("recover_time")
            ]),
            "root_event_count": len([row for row in unique_event_rows if row.get("event_type") == "根因事件"]),
            "area_event_count": len([row for row in unique_event_rows if row.get("event_type") == "区域事件"]),
            "single_event_count": len([row for row in unique_event_rows if row.get("event_type") == "单点事件"]),
            "suppressed_alarm_count": suppressed,
            "compression_rate": compression,
        },
        "defect": {
            "total": len(unique_defect_rows),
            "urgent": len([row for row in unique_defect_rows if row.get("priority_level") == "紧急"]),
            "high": len([row for row in unique_defect_rows if row.get("priority_level") == "高"]),
            "governing": len([row for row in unique_defect_rows if row.get("governance_status") == "治理中"]),
            "observing": len([row for row in unique_defect_rows if row.get("governance_status") == "观察中"]),
            "resolved": len([row for row in unique_defect_rows if row.get("governance_status") == "已治理"]),
        },
        "health": {
            "average_score": (
                round(sum(safe_float(row.get("health_score"), 0) for row in health_rows) / len(health_rows), 1)
                if health_rows else 0
            ),
            "healthy_count": distribution["健康"],
            "attention_count": distribution["关注"],
            "risk_count": distribution["风险"],
            "high_risk_count": distribution["高风险"],
        },
        "value": {
            "record_count": len(ledger_rows),
            "pending_count": len(pending),
            "confirmed_count": len(confirmed),
            "rejected_count": len(rejected),
            "estimated_amount": sum_value(pending, "estimated_value"),
            "confirmed_amount": sum_value(confirmed, "confirmed_value"),
            "confirmed_labor_hours": round(
                value_quantity(confirmed, "节省人工巡检时间")
                + value_quantity(confirmed, "节省人工统计时间"),
                2
            ),
            "confirmed_trip_count": value_quantity(confirmed, "减少车辆出行次数"),
            "confirmed_distance_km": value_quantity(confirmed, "减少车辆行驶里程"),
        },
        "feishu": {
            "event_push_count": asset_engine.to_int(feishu.get("event_push_count"), 0),
            "event_recovery_push_count": asset_engine.to_int(feishu.get("event_recovery_push_count"), 0),
            "summary_push_count": asset_engine.to_int(feishu.get("summary_push_count"), 0),
            "success_count": asset_engine.to_int(feishu.get("success_count"), 0),
            "failure_count": asset_engine.to_int(feishu.get("failure_count"), 0),
        },
        "data_quality": {
            "status": "需关注" if warnings else "正常",
            "warnings": warnings,
        },
        "generate_time": now_text(),
    }

    if mask_ip:
        for row in health_rows:
            row["ip"] = mask_ip_text(row.get("ip", ""))

    return metrics


def mask_ip_text(value):
    parts = str(value or "").split(".")

    if len(parts) == 4:
        return ".".join(parts[:2] + ["*", "*"])

    return "" if not value else "已隐藏"


def build_analysis(
    history,
    devices,
    events,
    defects,
    health_scores,
    ledger,
    start_date="",
    end_date="",
    area="",
    device_type="",
    value_type="",
    status="",
    runtime=None,
    feishu_stats=None,
):
    result_metrics = build_result_metrics(
        history,
        devices,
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
        runtime=runtime,
        feishu_stats=feishu_stats,
    )
    history_rows, event_rows, defect_rows, health_rows, ledger_rows = filter_inputs(
        history,
        events,
        defects,
        health_scores,
        ledger,
        start_date,
        end_date,
        area,
        device_type,
        value_type,
        status,
    )
    occurred = alarm_occurrence_rows(history_rows)
    event_rows = unique_rows(
        event_rows,
        ["event_id"],
        ["root_device", "event_type", "start_time"]
    )
    defect_rows = unique_rows(
        defect_rows,
        ["defect_id"],
        ["device", "fault_type"]
    )
    health_rows = health_enabled_filter(health_rows, devices)
    raw_alarm_count = result_metrics["alarm"]["raw_alarm_count"]
    event_count = result_metrics["event"]["event_count"]
    suppressed_count = result_metrics["event"]["suppressed_alarm_count"]
    compression_rate = result_metrics["event"]["compression_rate"]
    active_events = [
        row for row in event_rows
        if is_active_event(row)
    ]
    recovered_events = [
        row for row in event_rows
        if row.get("recover_time") or row.get("status") == "已恢复"
    ]
    long_unrecovered = [
        row for row in active_events
        if asset_engine.to_int(row.get("duration_seconds"), 0) >= 24 * 3600
    ]
    confirmed = confirmed_records(ledger_rows)
    pending = [
        row for row in ledger_rows
        if row.get("status") in {"待确认", "自动生成"}
    ]
    distribution = {
        "健康": result_metrics["health"]["healthy_count"],
        "关注": result_metrics["health"]["attention_count"],
        "风险": result_metrics["health"]["risk_count"],
        "高风险": result_metrics["health"]["high_risk_count"],
    }

    high_risk_areas = count_by(
        [
            row for row in health_rows
            if row.get("health_level") == "高风险"
        ],
        "area",
        10
    )
    improved = [
        row for row in health_rows
        if float(row.get("score_change_30d") or 0) > 0
    ]
    declined = [
        row for row in health_rows
        if float(row.get("score_change_30d") or 0) < 0
    ]
    needs_attention = [
        row for row in event_rows
        if row.get("event_level") in {"严重", "较重"}
        or is_active_event(row)
    ]
    closed_events = [
        row for row in event_rows
        if row.get("handling_status") == "已处理"
        or row.get("recover_time")
        or row.get("status") == "已恢复"
    ]
    closure_rate = (
        round(len(closed_events) / len(needs_attention) * 100, 1)
        if needs_attention else 100
    )

    result = {
        "platform": "柔远作业区数字化运维平台",
        "version": "V4.0",
        "generate_time": now_text(),
        "result_metrics": result_metrics,
        "start_date": start_date,
        "end_date": end_date,
        "filters": {
            "area": area,
            "device_type": device_type,
            "value_type": value_type,
            "status": status,
        },
        "noise_reduction": {
            "raw_alarm_count": raw_alarm_count,
            "event_count": event_count,
            "reduced_display_count": suppressed_count,
            "compression_rate": compression_rate,
            "root_event_count": len([row for row in event_rows if row.get("event_type") == "根因事件"]),
            "area_event_count": len([row for row in event_rows if row.get("event_type") == "区域事件"]),
            "cluster_event_count": len([row for row in event_rows if row.get("event_type") in {"根因事件", "区域事件"}]),
            "single_event_count": len([row for row in event_rows if row.get("event_type") == "单点事件"]),
            "suppressed_alarm_count": suppressed_count,
            "suppressed_child_alarm_count": suppressed_count,
            "effective_event_count": len(needs_attention),
        },
        "efficiency": {
            "auto_detect_device_count": len([d for d in devices if str(d.get("enabled", "1")) != "0"]),
            "manual_inspection_baseline_minutes_per_day": "待补充人工基线",
            "platform_inspection_minutes_per_day": "待补充人工基线",
            "saved_work_hours": value_quantity(confirmed, "节省人工巡检时间") + value_quantity(confirmed, "节省人工统计时间"),
            "daily_report_count": "数据不足",
            "monthly_report_count": "数据不足",
            "maintenance_list_count": feishu_metrics(feishu_stats).get("maintenance_push_count", 0),
        },
        "fault_handling": {
            "average_discovery_time": "数据不足",
            "average_ack_time": "数据不足",
            "average_recovery_time_seconds": average_event_duration(recovered_events),
            "average_recovery_time_text": asset_engine.duration_text(average_event_duration(recovered_events)),
            "serious_event_recovery_seconds": average_event_duration([row for row in recovered_events if row.get("event_level") == "严重"]),
            "medium_event_recovery_seconds": average_event_duration([row for row in recovered_events if row.get("event_level") == "较重"]),
            "long_unrecovered_event_count": len(long_unrecovered),
            "root_cause_count": len([row for row in event_rows if row.get("event_type") == "根因事件"]),
            "avoided_device_check_count": sum(asset_engine.to_int(row.get("affected_count"), 0) for row in event_rows if row.get("event_type") == "根因事件"),
            "closure_rate": closure_rate,
        },
        "defect_governance": {
            "recurring_defect_count": result_metrics["defect"]["total"],
            "urgent_defect_count": result_metrics["defect"]["urgent"],
            "high_priority_defect_count": (
                result_metrics["defect"]["urgent"]
                + result_metrics["defect"]["high"]
            ),
            "resolved_count": result_metrics["defect"]["resolved"],
            "watching_count": result_metrics["defect"]["observing"],
            "failed_count": len([row for row in defect_rows if row.get("governance_status") == "治理无效"]),
            "potential_alarm_reduction": sum(asset_engine.to_int(row.get("occurrence_count_30d"), 0) for row in defect_rows),
            "potential_duration_reduction_seconds": sum(asset_engine.to_int(row.get("total_duration_30d"), 0) for row in defect_rows),
            "top_devices": count_by(defect_rows, "device", 10),
            "top_areas": count_by(defect_rows, "area", 10),
        },
        "health": {
            "average_score": result_metrics["health"]["average_score"],
            "distribution": distribution,
            "high_risk_device_count": result_metrics["health"]["high_risk_count"],
            "risk_device_count": result_metrics["health"]["risk_count"],
            "improved_device_count": len(improved),
            "declined_device_count": len(declined),
            "lowest_top10": sorted(health_rows, key=lambda row: row.get("health_score", 100))[:10],
            "declined_top10": sorted(health_rows, key=lambda row: row.get("score_change_30d", 0))[:10],
            "high_risk_area_top10": high_risk_areas,
        },
        "economic_management": {
            "confirmed_saved_hours": result_metrics["value"]["confirmed_labor_hours"],
            "confirmed_trip_reduction": result_metrics["value"]["confirmed_trip_count"],
            "confirmed_mileage_reduction": result_metrics["value"]["confirmed_distance_km"],
            "confirmed_fault_duration_reduction_hours": value_quantity(confirmed, "缩短故障持续时间"),
            "confirmed_blind_spot_reduction_hours": value_quantity(confirmed, "减少监控盲区时长"),
            "confirmed_data_interruption_reduction_hours": value_quantity(confirmed, "减少数据采集中断时长"),
            "confirmed_value_count": result_metrics["value"]["confirmed_count"],
            "confirmed_value_amount": result_metrics["value"]["confirmed_amount"],
            "pending_estimated_count": result_metrics["value"]["pending_count"],
            "pending_estimated_amount": result_metrics["value"]["estimated_amount"],
        },
        "runtime": runtime_metrics(runtime, devices),
        "feishu": feishu_metrics(feishu_stats),
        "charts": {
            "alarm_compression_trend": build_compression_trend(occurred, event_rows),
            "event_type_distribution": count_by(event_rows, "event_type", 10),
            "raw_alarm_by_device_type": count_by(occurred, "device_type", 20),
            "event_root_type_distribution": count_by(event_rows, "root_device_type", 20),
            "health_type_lowest": sorted(
                health_rows,
                key=lambda row: row.get("health_score", 100)
            )[:20],
            "defect_area_top10": count_by(defect_rows, "area", 10),
            "health_distribution": [
                {"name": key, "count": value}
                for key, value in distribution.items()
            ],
            "value_type_distribution": value_type_distribution(ledger_rows),
            "monthly_value_trend": month_bucket(ledger_rows, lambda row: row.get("date"), lambda row: float(row.get("confirmed_value") or 0)),
            "confirmed_pending_compare": [
                {"name": "已确认", "count": len(confirmed), "amount": sum_value(confirmed, "confirmed_value")},
                {"name": "待确认", "count": len(pending), "amount": sum_value(pending, "estimated_value")},
            ],
            "top_device_contributors": top_contributors(ledger_rows, "device"),
            "top_area_contributors": top_contributors(ledger_rows, "area"),
        },
        "metric_notes": metric_notes(),
    }
    return result


def average_event_duration(events):
    values = [
        asset_engine.to_int(row.get("duration_seconds"), 0)
        for row in events
    ]
    return int(sum(values) / len(values)) if values else 0


def build_compression_trend(occurred, events):
    raw_by_day = {
        item["date"]: item["value"]
        for item in day_bucket(occurred, lambda row: row.get("start_time"))
    }
    event_by_day = {
        item["date"]: item["value"]
        for item in day_bucket(events, lambda row: row.get("start_time"))
    }
    days = sorted(set(raw_by_day) | set(event_by_day))
    rows = []

    for day in days:
        raw = raw_by_day.get(day, 0)
        event_count = event_by_day.get(day, 0)
        suppressed = max(0, raw - event_count)
        rows.append({
            "date": day,
            "raw_alarm_count": raw,
            "event_count": event_count,
            "compression_rate": (
                round(suppressed / raw * 100, 1)
                if raw else 0
            ),
        })

    return rows


def value_type_distribution(records):
    grouped = {}

    for row in records:
        key = row.get("value_type") or "未分类"
        grouped.setdefault(key, {
            "name": key,
            "count": 0,
            "confirmed_value": 0,
            "estimated_value": 0,
        })
        grouped[key]["count"] += 1
        grouped[key]["confirmed_value"] += float(row.get("confirmed_value") or 0)
        grouped[key]["estimated_value"] += float(row.get("estimated_value") or 0)

    result = list(grouped.values())
    result.sort(
        key=lambda item: item.get("confirmed_value", 0) + item.get("estimated_value", 0),
        reverse=True
    )
    return result


def top_contributors(records, field, limit=10):
    grouped = {}

    for row in records:
        key = row.get(field) or "未填写"
        grouped.setdefault(key, {
            "name": key,
            "count": 0,
            "confirmed_value": 0,
            "estimated_value": 0,
        })
        grouped[key]["count"] += 1
        grouped[key]["confirmed_value"] += float(row.get("confirmed_value") or 0)
        grouped[key]["estimated_value"] += float(row.get("estimated_value") or 0)

    result = list(grouped.values())
    result.sort(
        key=lambda item: (
            item.get("confirmed_value", 0),
            item.get("estimated_value", 0),
            item.get("count", 0),
        ),
        reverse=True
    )
    return result[:limit]


def metric_notes():
    now = now_text()
    return [
        {
            "metric": "告警压缩率",
            "definition": "原始告警压缩为有效事件后的降噪比例。",
            "formula": "(原始告警数 - 有效事件数) / 原始告警数 * 100%",
            "source": "alarm_history.csv + event_history.json",
            "updated_time": now,
            "confirmed": "自动统计",
            "limit": "事件压缩按规则模型生成，不代表人工最终定责。",
        },
        {
            "metric": "重复缺陷",
            "definition": "按7天次数、30天次数和累计离线时长识别的治理对象。",
            "formula": "满足配置阈值后进入重复缺陷清单。",
            "source": "alarm_history.csv + recurring_defects.json",
            "updated_time": now,
            "confirmed": "自动统计，治理状态可人工维护",
            "limit": "未实施治理闭环前，只代表潜在治理价值。",
        },
        {
            "metric": "健康评分",
            "definition": "设备近30天可靠性规则评分。",
            "formula": "100 - 故障次数扣分 - 持续时长扣分 - 重复缺陷扣分 - 等级扣分 + 稳定奖励",
            "source": "devices.json + alarm_history.csv + recurring_defects.json",
            "updated_time": now,
            "confirmed": "自动统计",
            "limit": "不替代现场设备完好性鉴定。",
        },
        {
            "metric": "已确认创效",
            "definition": "人工确认后的价值台账金额。",
            "formula": "saved_quantity * unit_cost * conservative_factor",
            "source": "value_ledger.json",
            "updated_time": now,
            "confirmed": "人工确认",
            "limit": "未配置单价或未确认的数据不计入正式金额。",
        },
    ]


def analysis_summary_rows(analysis):
    metrics = analysis.get("result_metrics", {})
    alarm = metrics.get("alarm", {})
    event = metrics.get("event", {})
    defect = metrics.get("defect", {})
    health = metrics.get("health", {})
    value = metrics.get("value", {})
    return [
        ["原始告警数", alarm.get("raw_alarm_count", 0)],
        ["有效事件数", event.get("event_count", 0)],
        ["告警压缩率", f"{event.get('compression_rate', 0)}%"],
        ["重复缺陷数", defect.get("total", 0)],
        ["高风险设备数", health.get("high_risk_count", 0)],
        ["已确认节省工时", value.get("confirmed_labor_hours", 0)],
        ["已确认创效金额", value.get("confirmed_amount", 0)],
        ["待确认估算金额", value.get("estimated_amount", 0)],
    ]


def csv_from_rows(headers, rows):
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(headers)
    writer.writerows(rows)
    return "\ufeff" + output.getvalue()


def analysis_csv(analysis):
    return csv_from_rows(["指标", "数值"], analysis_summary_rows(analysis))


def markdown_table(headers, rows):
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join(["---"] * len(headers)) + " |",
    ]

    for row in rows:
        lines.append(
            "| " + " | ".join(str(value).replace("|", "\\|") for value in row) + " |"
        )

    return "\n".join(lines)


def file_sha256(path):
    digest = hashlib.sha256()

    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


def build_file_detail(path, base_dir):
    return {
        "name": os.path.relpath(path, base_dir).replace(os.sep, "/"),
        "size": os.path.getsize(path),
        "generate_time": now_text(),
        "sha256": file_sha256(path),
    }


def event_source_keys(event):
    keys = []

    for key in event.get("source_alarm_keys", []) or []:
        text = str(key or "").strip()

        if text:
            keys.append(text)

    if not keys:
        for alarm_id in event.get("source_alarm_ids", []) or []:
            text = str(alarm_id or "").strip()

            if text:
                keys.append(text)

    return keys


def event_time_issue(event, max_active_hours=720):
    start = asset_engine.parse_time(event.get("start_time", ""))
    recover = asset_engine.parse_time(event.get("recover_time", ""))

    if start and recover and recover < start:
        return "恢复时间早于开始时间"

    duration = asset_engine.to_int(event.get("duration_seconds"), 0)

    if is_active_event(event) and duration > max_active_hours * 3600:
        return f"活动事件持续超过{max_active_hours}小时，需复核是否为历史残留"

    if recover and is_active_event(event):
        return "已存在恢复时间但状态仍为活动中"

    return ""


def event_exclusion_reason(event, duplicated_source_keys=None, max_active_hours=720):
    duplicated_source_keys = duplicated_source_keys or set()
    affected_count = asset_engine.to_int(event.get("affected_count"), 0)

    if event.get("event_type") in {"上级支路事件", "区域事件"} and affected_count <= 1:
        return "只有1台受影响设备，不应作为支路或区域事件案例"

    if any(key in duplicated_source_keys for key in event_source_keys(event)):
        return "来源报警重复归属多个活动事件"

    time_issue = event_time_issue(event, max_active_hours)

    if time_issue:
        return time_issue

    if (
        event.get("handling_status") in {"已治理", "已处理"}
        and not (
            event.get("actual_reason")
            or event.get("actual_action")
            or event.get("remark")
        )
    ):
        return "缺少现场原因和处置结果，不能作为成功治理案例"

    return ""


def validate_result_package_data(
    analysis,
    events,
    ledger,
    generated_files=None,
    max_active_hours=720
):
    metrics = analysis.get("result_metrics", {})
    alarm = metrics.get("alarm", {})
    event_metrics = metrics.get("event", {})
    raw_alarm_count = asset_engine.to_int(alarm.get("raw_alarm_count"), 0)
    event_count = asset_engine.to_int(event_metrics.get("event_count"), 0)
    compression_rate = float(event_metrics.get("compression_rate") or 0)
    errors = []
    warnings = []
    excluded = []
    snapshot_quality = asset_engine.validate_event_snapshot(events)

    if raw_alarm_count < event_count:
        errors.append("原始告警数小于事件数，告警压缩统计口径异常")

    if compression_rate < 0 or compression_rate > 100:
        errors.append("告警压缩率不在0至100%范围内")

    if snapshot_quality.get("duplicate_active_incident_count", 0) > 0:
        errors.append(
            "同一告警实例被多个活动事件重复使用："
            + "、".join(snapshot_quality.get("duplicate_active_incidents", [])[:5])
        )

    if snapshot_quality.get("duplicate_source_alarm_key_count", 0) > 0:
        errors.append(
            "同一来源告警被多个活动事件重复使用："
            + "、".join(snapshot_quality.get("duplicate_source_alarm_keys", [])[:5])
        )

    warning_map = {
        "recovered_but_active_count": "存在已恢复时间但状态仍为活动中的事件",
        "legacy_status_count": "存在旧状态“进行中”，建议执行事件重建",
        "invalid_branch_event_count": "存在受影响设备数为1的支路或区域事件",
        "missing_event_id_count": "存在缺少事件ID的记录",
        "missing_event_start_count": "存在缺少开始时间的事件记录",
    }

    for field, message in warning_map.items():
        count = snapshot_quality.get(field, 0)

        if count > 0:
            warnings.append(f"{message}：{count}条")

    event_ids = {}
    active_source_owners = {}
    duplicated_source_keys = set()

    for event in events:
        event_id = str(event.get("event_id") or "").strip()

        if event_id:
            event_ids.setdefault(event_id, 0)
            event_ids[event_id] += 1

        if is_active_event(event):
            for key in event_source_keys(event):
                owner = active_source_owners.get(key)

                if owner and owner != event_id:
                    duplicated_source_keys.add(key)
                else:
                    active_source_owners[key] = event_id

    for event_id, count in event_ids.items():
        if count > 1:
            errors.append(f"同一事件ID重复：{event_id}，出现{count}次")

    if duplicated_source_keys:
        errors.append(
            "同一来源报警被多个活动事件重复使用："
            + "、".join(sorted(duplicated_source_keys)[:5])
        )

    for event in events:
        reason = event_exclusion_reason(
            event,
            duplicated_source_keys,
            max_active_hours
        )

        if reason:
            excluded.append({
                "record_type": "event",
                "record_id": event.get("event_id", ""),
                "device": event.get("root_device", ""),
                "reason": reason,
            })

            if "恢复时间早于开始时间" in reason:
                errors.append(
                    f"事件时间异常：{event.get('event_id', '')} {reason}"
                )
            else:
                warnings.append(
                    f"典型案例排除：{event.get('event_id', '')} {reason}"
                )

    for row in ledger:
        if row.get("status") == "已确认" and (
            not row.get("confirmed_by")
            or not row.get("confirmed_time")
        ):
            warnings.append(
                "已确认价值记录缺少确认人或确认时间："
                + str(row.get("value_id") or row.get("device") or "")
            )

    sensitive_patterns = [
        "feishu_webhook",
        "feishu_secret",
        "生产网密码",
        "认证令牌",
        "push_sent.json",
    ]

    for item in generated_files or []:
        name = item.get("name", "")
        content = item.get("content", "")

        for pattern in sensitive_patterns:
            if pattern in name or pattern in content:
                errors.append(f"成果包文件包含敏感信息标识：{name} / {pattern}")

    seen_warnings = []

    for warning in warnings:
        if warning not in seen_warnings:
            seen_warnings.append(warning)

    seen_errors = []

    for error in errors:
        if error not in seen_errors:
            seen_errors.append(error)

    score = max(0, 100 - len(seen_errors) * 20 - len(seen_warnings) * 5)
    status = "failed" if seen_errors else ("warning" if seen_warnings else "ok")
    return {
        "valid": not seen_errors,
        "status": status,
        "errors": seen_errors,
        "warnings": seen_warnings,
        "excluded_records": excluded,
        "quality_score": score,
        "event_snapshot": snapshot_quality,
    }


def analysis_markdown(analysis):
    lines = [
        "# 运维价值分析报告",
        "",
        f"- 生成时间：{analysis.get('generate_time', '')}",
        f"- 统计周期：{analysis.get('start_date') or '全部'} 至 {analysis.get('end_date') or '全部'}",
        "",
        "## 核心指标",
        "",
        markdown_table(["指标", "数值"], analysis_summary_rows(analysis)),
        "",
        "## 指标口径",
        "",
    ]

    for note in analysis.get("metric_notes", []):
        lines.extend([
            f"### {note.get('metric', '')}",
            "",
            f"- 定义：{note.get('definition', '')}",
            f"- 公式：{note.get('formula', '')}",
            f"- 数据来源：{note.get('source', '')}",
            f"- 确认属性：{note.get('confirmed', '')}",
            f"- 适用限制：{note.get('limit', '')}",
            "",
        ])

    return "\n".join(lines)


def leadership_view(analysis, device_count=0):
    metrics = analysis.get("result_metrics", {})
    period = metrics.get("period", {})
    alarm = metrics.get("alarm", {})
    event = metrics.get("event", {})
    defect = metrics.get("defect", {})
    health = metrics.get("health", {})
    value = metrics.get("value", {})
    return {
        "generate_time": analysis.get("generate_time", ""),
        "run_days": period.get("running_days", "数据不足"),
        "device_count": device_count,
        "raw_alarm_count": alarm.get("raw_alarm_count", 0),
        "event_count": event.get("event_count", 0),
        "active_severe_event_count": event.get("active_severe_event_count", 0),
        "compression_rate": event.get("compression_rate", 0),
        "recurring_defect_count": defect.get("total", 0),
        "high_risk_device_count": health.get("high_risk_count", 0),
        "confirmed_saved_hours": value.get("confirmed_labor_hours", 0),
        "confirmed_value_amount": value.get("confirmed_amount", 0),
        "typical_cases": analysis.get("health", {}).get("lowest_top10", [])[:3],
    }


def paper_text(analysis, device_count=0):
    nr = analysis.get("noise_reduction", {})
    dg = analysis.get("defect_governance", {})
    health = analysis.get("health", {})
    value = analysis.get("economic_management", {})
    feishu = analysis.get("feishu", {})
    confirmed_value = value.get("confirmed_value_amount", 0)
    pending_value = value.get("pending_estimated_amount", 0)

    return {
        "平台建设情况": (
            f"平台统计显示，平台纳管数字化设备 {device_count} 台，采用无代理在线检测、"
            "拓扑归因、告警事件压缩、重复缺陷识别、设备健康评分和价值台账"
            "相结合的轻量化运维模式。"
        ),
        "现场应用情况": (
            f"运行数据表明，统计期内平台记录原始告警 {nr.get('raw_alarm_count', 0)} 条，"
            f"压缩形成有效事件 {nr.get('event_count', 0)} 个，"
            f"告警压缩率 {nr.get('compression_rate', 0)}%。"
        ),
        "事件压缩效果": (
            f"试运行结果初步表明，平台识别根因事件 {nr.get('root_event_count', 0)} 个、"
            f"区域或集中离线事件 {nr.get('cluster_event_count', 0)} 个，"
            f"减少前端重复展示 {nr.get('reduced_display_count', 0)} 条。"
        ),
        "重复缺陷识别效果": (
            f"数据趋势显示，平台识别重复缺陷 {dg.get('recurring_defect_count', 0)} 项，"
            f"其中高优先级缺陷 {dg.get('high_priority_defect_count', 0)} 项，"
            "为专项治理排序提供依据。"
        ),
        "设备健康度分析": (
            f"设备平均健康分 {health.get('average_score', 0)} 分，"
            f"高风险设备 {health.get('high_risk_device_count', 0)} 台。"
        ),
        "移动端协同效果": (
            f"平台具备生产网监测、办公网转发的隔离协同能力。飞书网关累计事件推送 {feishu.get('event_push_count', 0)} 次、"
            f"报警推送 {feishu.get('alarm_push_count', 0)} 次、"
            f"恢复推送 {feishu.get('recovery_push_count', 0)} 次。"
        ),
        "经济效益与管理效益": (
            f"已确认记录显示，已确认创效金额 {confirmed_value}，待确认估算金额 {pending_value}。"
            "未经过人工确认的数据仅作为估算，不计入正式创效；当前尚缺少完整人工闭环数据的部分，暂不进行经济金额认定。"
        ),
        "结论": (
            "平台将原始告警、事件处置、重复缺陷、健康评分和价值台账"
            "整合为可审计的运维证据链，支撑现场治理、管理决策和成果申报。"
            "后续需通过持续运行进一步验证治理闭环效果。"
        ),
    }


def paper_markdown(analysis, device_count=0):
    sections = paper_text(analysis, device_count)
    lines = ["# 论文可引用文字", ""]

    for title, body in sections.items():
        lines.extend([f"## {title}", "", body, ""])

    return "\n".join(lines)


def application_summary_markdown(analysis, device_count=0):
    text = paper_text(analysis, device_count)
    innovation = [
        "轻量化无代理设备监测",
        "连续失败判定",
        "基于拓扑的根因归因",
        "告警事件压缩",
        "重复缺陷自动识别",
        "设备健康评分",
        "生产网监测与办公网飞书转发",
        "可审计运维价值台账",
    ]
    lines = [
        "# 成果申报摘要",
        "",
        "## 项目背景",
        "",
        text["平台建设情况"],
        "",
        "## 主要问题",
        "",
        "原始告警数量大、重复告警集中、现场治理优先级不清晰，创效数据缺少统一证据链。",
        "",
        "## 创新方法",
        "",
        "通过事件压缩、重复缺陷识别、健康评分和价值台账，将运维数据转化为治理任务和成果证据。",
        "",
        "## 技术路线",
        "",
        "设备在线检测 -> 拓扑归因 -> 事件压缩 -> 重复缺陷识别 -> 健康评分 -> 价值台账 -> 报告与飞书协同。",
        "",
        "## 主要功能",
        "",
        "事件中心、重复缺陷治理、设备健康度、运维价值台账、价值分析、成果数据包和飞书事件推送。",
        "",
        "## 现场应用情况",
        "",
        text["现场应用情况"],
        "",
        "## 创新点",
        "",
    ]
    lines.extend([f"- {item}" for item in innovation])
    lines.extend([
        "",
        "## 管理创新",
        "",
        text["结论"],
        "",
        "## 已实现效果",
        "",
        text["经济效益与管理效益"],
        "",
        "## 待持续验证效果",
        "",
        "重复缺陷治理前后改善率、故障持续时间下降幅度和经济价值认定仍需依赖持续运行数据、现场处置记录和人工确认台账。",
        "",
        "## 推广价值",
        "",
        "该模式不依赖复杂数据库和公网暴露，适合生产网隔离环境下的数字化设备运维推广。",
        "",
        "## 推广条件",
        "",
        "需具备稳定的设备台账、生产网服务器、可访问生产网和飞书公网的办公网电脑，以及明确的人工确认流程。",
        "",
        "## 限制条件",
        "",
        "本成果不宣称完全替代人工、不宣称完全消除故障、不将未经确认的估算金额计入正式收益，也不宣称已实现AI预测性维护。",
        "",
    ])
    return "\n".join(lines)


def indicator_definition_markdown():
    rows = [
        ["原始告警", "alarm_history.csv中状态为发生的记录", "计数", "alarm_history.csv", "自动统计", "受历史记录完整性影响"],
        ["有效事件", "压缩后的可处置事件", "事件计数", "event_history.json", "自动统计", "规则模型结果"],
        ["告警压缩率", "原始告警减少展示比例", "(原始告警-事件)/原始告警*100%", "历史+事件", "自动统计", "无原始告警时为0"],
        ["重复缺陷", "达到重复发生或累计离线阈值的缺陷", "按配置阈值识别", "recurring_defects.json", "自动统计/人工治理", "治理结果需人工维护"],
        ["健康评分", "设备可靠性评分", "100分扣分模型", "历史+设备+缺陷", "自动统计", "不替代现场鉴定"],
        ["高风险设备", "健康评分低于60分的设备", "健康等级计数", "健康评分", "自动统计", "依赖告警记录"],
        ["节省工时", "已确认价值台账中的工时数量", "saved_quantity汇总", "value_ledger.json", "人工确认", "未确认不计入正式值"],
        ["减少出车", "已确认减少车辆出行次数", "saved_quantity汇总", "value_ledger.json", "人工确认", "需现场确认"],
        ["减少里程", "已确认减少车辆里程", "saved_quantity汇总", "value_ledger.json", "人工确认", "需现场确认"],
        ["已确认创效", "人工确认后的创效金额", "saved_quantity*unit_cost*保守系数", "value_ledger.json", "人工确认", "未配置单价则为0"],
        ["待确认估算", "尚未确认的估算金额", "同创效公式", "value_ledger.json", "待确认", "不计入正式创效"],
    ]
    return "# 指标口径说明\n\n" + markdown_table(
        ["指标", "定义", "计算公式", "数据来源", "是否人工确认", "适用限制"],
        rows
    ) + "\n"


def formula_markdown():
    return "\n".join([
        "# 数据来源与计算公式",
        "",
        "## 数据来源",
        "",
        "- `alarm_history.csv`：原始告警、恢复时间、持续时间和闭环字段。",
        "- `devices.json`：设备名称、IP、类型、区域和拓扑信息。",
        "- `event_history.json`：事件压缩结果和事件处理状态。",
        "- `recurring_defects.json`：重复缺陷识别与治理状态。",
        "- `value_ledger.json`：创效台账、人工确认状态和证据。",
        "- `feishu_push_stats.json`：办公网飞书网关统计，生产网不访问公网。",
        "",
        "## 公式",
        "",
        "- 告警压缩率 = (原始告警数 - 有效事件数) / 原始告警数 * 100%。",
        "- 健康评分 = 100 - 故障次数扣分 - 持续时长扣分 - 重复缺陷扣分 - 等级扣分 + 稳定奖励。",
        "- 创效估算 = saved_quantity * unit_cost * conservative_factor。",
        "- 已确认创效 = 状态为已确认的创效估算汇总。",
        "- 待确认估算 = 状态为待确认或自动生成的估算汇总。",
        "",
        "未配置单价或未人工确认的数据不得作为正式经济创效。",
        "",
    ])


def governance_suggestion_markdown(analysis):
    priority_items = analysis.get("charts", {}).get("top_device_contributors", [])
    health_low = analysis.get("health", {}).get("lowest_top10", [])
    defect_areas = analysis.get("defect_governance", {}).get("top_areas", [])
    lines = ["# 下一阶段治理建议", ""]
    lines.extend([
        "## 优先治理方向",
        "",
        "1. 优先处理严重或影响范围大的根因事件。",
        "2. 对30天内重复次数高、累计离线时长长的设备开展专项治理。",
        "3. 将健康评分最低设备纳入现场复核清单。",
        "4. 价值台账候选记录需补充人工确认人、证据和单价后再计入正式创效。",
        "",
        "## 低健康度设备",
        "",
        markdown_table(
            ["设备", "区域", "健康分", "风险", "建议"],
            [
                [
                    row.get("device", ""),
                    row.get("area", ""),
                    row.get("health_score", 0),
                    row.get("main_risk", ""),
                    row.get("recommended_action", ""),
                ]
                for row in health_low[:10]
            ]
        ),
        "",
        "## 高频缺陷区域",
        "",
        markdown_table(
            ["区域", "缺陷数"],
            [[row.get("name", ""), row.get("count", 0)] for row in defect_areas]
        ),
        "",
        "## 价值贡献对象",
        "",
        markdown_table(
            ["对象", "记录数", "已确认金额", "待确认估算"],
            [
                [
                    row.get("name", ""),
                    row.get("count", 0),
                    row.get("confirmed_value", 0),
                    row.get("estimated_value", 0),
                ]
                for row in priority_items
            ]
        ),
        "",
    ])
    return "\n".join(lines)


def event_case_score(event):
    level_score = {"严重": 30, "较重": 20, "一般": 8}.get(
        event.get("event_level") or event.get("level"),
        0
    )
    affected_score = min(
        25,
        asset_engine.to_int(event.get("affected_count"), 0) * 3
    )
    raw_score = min(
        20,
        asset_engine.to_int(event.get("raw_alarm_count"), 0) * 2
    )
    closure_fields = [
        event.get("ack_time"),
        event.get("assigned_user"),
        event.get("actual_reason"),
        event.get("actual_action"),
        event.get("remark"),
        event.get("recover_time"),
    ]
    closure_score = min(15, len([item for item in closure_fields if item]) * 3)
    reuse_score = 10 if event.get("event_type") in {"根因事件", "区域事件", "上级支路事件"} else 4
    return level_score + affected_score + raw_score + closure_score + reuse_score


def typical_events_markdown(events, validation=None, limit=10):
    excluded_ids = {
        item.get("record_id")
        for item in (validation or {}).get("excluded_records", [])
        if item.get("record_type") == "event"
    }
    selected = []
    device_counts = {}

    for row in sorted(events, key=event_case_score, reverse=True):
        event_id = row.get("event_id", "")

        if event_id in excluded_ids:
            continue

        root_device = row.get("root_device") or "未填写"

        if device_counts.get(root_device, 0) >= 2:
            continue

        selected.append(row)
        device_counts[root_device] = device_counts.get(root_device, 0) + 1

        if len(selected) >= limit:
            break

    lines = ["# 典型事件案例", ""]

    if not selected:
        lines.append("本周期暂无满足真实性筛选条件的典型事件。")
        return "\n".join(lines)

    for index, row in enumerate(selected, 1):
        raw_alarm_count = asset_engine.to_int(row.get("raw_alarm_count"), 0)
        affected_count = asset_engine.to_int(row.get("affected_count"), 0)
        compression_text = (
            f"由 {raw_alarm_count} 条原始告警压缩为 1 个可处置事件"
            if raw_alarm_count > 1
            else "单点事件，未产生多告警压缩"
        )
        actual_reason = (
            row.get("actual_reason")
            or row.get("fault_reason")
            or "现场原因待补充"
        )
        actual_action = (
            row.get("actual_action")
            or row.get("handling_result")
            or "处置结果待补充"
        )
        data_note = "数据完整"

        if actual_reason == "现场原因待补充" or actual_action == "处置结果待补充":
            data_note = "缺少完整现场闭环记录，不能作为成功治理结论，仅作为治理线索"

        lines.extend([
            f"## 案例 {index}：{row.get('event_type', '事件')} - {row.get('root_device', '')}",
            "",
            f"- 事件名称：{row.get('event_type', '事件')} - {row.get('root_device', '')}",
            f"- 等级：{row.get('event_level', '')}",
            f"- 根因设备：{row.get('root_device', '')}",
            f"- IP：{row.get('root_device_ip', '') or 'IP未配置'}",
            f"- 区域：{row.get('area', '')}",
            f"- 影响设备数：{affected_count} 台",
            f"- 原始告警数：{raw_alarm_count} 条",
            f"- 压缩效果：{compression_text}",
            f"- 发生时间：{row.get('start_time', '')}",
            f"- 恢复时间：{row.get('recover_time', '') or '未恢复'}",
            f"- 持续时间：{row.get('duration_text', '')}",
            f"- 判断依据：{row.get('probable_cause', '')}",
            f"- 建议措施：{row.get('recommended_action', '')}",
            f"- 实际原因：{actual_reason}",
            f"- 实际处置：{actual_action}",
            f"- 闭环状态：{row.get('handling_status') or row.get('status') or '未确认'}",
            f"- 数据完整性说明：{data_note}",
            "",
        ])

    return "\n".join(lines)


def data_quality_markdown(validation):
    lines = [
        "# 数据质量检查报告",
        "",
        f"- 状态：{validation.get('status', '')}",
        f"- 质量分：{validation.get('quality_score', 0)}",
        f"- 严重错误：{len(validation.get('errors', []))}",
        f"- 警告：{len(validation.get('warnings', []))}",
        f"- 排除记录：{len(validation.get('excluded_records', []))}",
        "",
    ]

    if validation.get("errors"):
        lines.extend(["## 严重错误", ""])
        lines.extend([f"- {item}" for item in validation.get("errors", [])])
        lines.append("")

    if validation.get("warnings"):
        lines.extend(["## 警告", ""])
        lines.extend([f"- {item}" for item in validation.get("warnings", [])])
        lines.append("")

    if validation.get("excluded_records"):
        lines.extend(["## 未纳入典型案例的记录", ""])
        lines.append(markdown_table(
            ["类型", "记录ID", "设备", "原因"],
            [
                [
                    item.get("record_type", ""),
                    item.get("record_id", ""),
                    item.get("device", ""),
                    item.get("reason", ""),
                ]
                for item in validation.get("excluded_records", [])
            ]
        ))
        lines.append("")

    lines.extend([
        "## 使用说明",
        "",
        "存在严重错误时不会生成新的正式成果包；存在警告时允许生成，但论文和申报材料应以本报告为准进行人工复核。",
        "",
    ])
    return "\n".join(lines)


def typical_defects_markdown(defects):
    selected = defects[:10]
    lines = ["# 典型重复缺陷案例", ""]

    if not selected:
        lines.append("本周期暂无重复缺陷。")
        return "\n".join(lines)

    for index, row in enumerate(selected, 1):
        lines.extend([
            f"## 案例 {index}：{row.get('device', '')}",
            "",
            f"- 区域：{row.get('area', '')}",
            f"- 故障类型：{row.get('fault_type', '')}",
            f"- 30天告警：{row.get('occurrence_count_30d', 0)} 次",
            f"- 累计离线：{row.get('total_duration_30d_text', '')}",
            f"- 健康分：{row.get('health_score', 0)}",
            f"- 优先级：{row.get('priority_level', '')}",
            f"- 建议：{row.get('recommended_action', '')}",
            "",
        ])

    return "\n".join(lines)


def manifest(
    analysis,
    device_count,
    files,
    data_quality=None,
    file_details=None,
    excluded_records_count=0
):
    nr = analysis.get("noise_reduction", {})
    dg = analysis.get("defect_governance", {})
    health = analysis.get("health", {})
    value = analysis.get("economic_management", {})
    runtime = analysis.get("runtime", {})
    metrics = analysis.get("result_metrics", {})
    period = metrics.get("period", {})
    data_quality = data_quality or {}
    quality_status = data_quality.get("status", "ok")
    quality_label = {
        "ok": "正常",
        "warning": "需关注",
        "failed": "失败",
    }.get(quality_status, quality_status)
    file_details = file_details or [
        {
            "name": item,
            "size": 0,
            "generate_time": analysis.get("generate_time", now_text()),
            "sha256": "",
        }
        for item in files
    ]

    return {
        "platform": "柔远作业区数字化运维平台",
        "version": "V4.0",
        "generate_time": analysis.get("generate_time", now_text()),
        "period": {
            "start_date": period.get("start_date", analysis.get("start_date", "")),
            "end_date": period.get("end_date", analysis.get("end_date", "")),
            "running_days": period.get("running_days", runtime.get("run_days", 0)),
        },
        "metrics": {
            "device_count": device_count,
            "raw_alarm_count": nr.get("raw_alarm_count", 0),
            "event_count": nr.get("event_count", 0),
            "compression_rate": nr.get("compression_rate", 0),
            "recurring_defect_count": dg.get("recurring_defect_count", 0),
            "high_risk_device_count": health.get("high_risk_device_count", 0),
            "confirmed_value_count": value.get("confirmed_value_count", 0),
            "confirmed_value_amount": value.get("confirmed_value_amount", 0),
        },
        "data_quality": {
            "status": quality_status,
            "status_label": quality_label,
            "score": data_quality.get("quality_score", 100),
            "warning_count": len(data_quality.get("warnings", [])),
            "error_count": len(data_quality.get("errors", [])),
            "event_snapshot": data_quality.get("event_snapshot", {}),
        },
        "files": file_details,
        "data_sources": [
            "alarm_history.csv",
            "devices.json",
            "event_history.json",
            "recurring_defects.json",
            "value_ledger.json",
            "value_config.json",
            "feishu_push_stats.json（如存在）",
        ],
        "excluded_records_count": excluded_records_count,
        # Legacy flat fields retained for older front-end/status readers.
        "start_date": analysis.get("start_date", ""),
        "end_date": analysis.get("end_date", ""),
        "running_days": runtime.get("run_days", 0),
        "device_count": device_count,
        "raw_alarm_count": nr.get("raw_alarm_count", 0),
        "event_count": nr.get("event_count", 0),
        "compression_rate": nr.get("compression_rate", 0),
        "recurring_defect_count": dg.get("recurring_defect_count", 0),
        "high_risk_device_count": health.get("high_risk_device_count", 0),
        "confirmed_value_count": value.get("confirmed_value_count", 0),
        "confirmed_value_amount": value.get("confirmed_value_amount", 0),
        "file_names": files,
    }


def json_text(value):
    return json.dumps(value, ensure_ascii=False, indent=2) + "\n"
