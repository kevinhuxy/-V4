# 柔远作业区数字化运维平台服务端运行说明

本目录用于部署到生产网服务器。请整体复制 `platform` 目录，不要把办公网飞书配置或 webhook 放入本目录。

## 首次运行

1. 安装 Python 3.10 或更高版本，并勾选 `Add Python to PATH`。
2. 在项目目录打开命令行，安装依赖：

```bat
pip install -r requirements.txt
```

3. 双击 `start.bat` 启动平台。

## 正常访问地址

平台页面必须通过后端地址打开：

```text
http://127.0.0.1:8000/
```

不要直接双击 `index.html`。直接打开本地 HTML 文件时，页面无法访问 `/devices`、`/analysis` 等后端接口，会出现没有数据的情况。

## 启动脚本会检查什么

`start.bat` 会依次检查：

- Python 是否可用
- `fastapi`、`uvicorn`、`ping3` 等依赖是否安装
- 8000 端口是否已被占用
- 后端 `/health` 接口是否正常

如果失败，请优先查看启动脚本提示和后端命令窗口中的报错。

## 常见问题

### 页面显示后端连接失败

说明浏览器页面打开了，但后端服务没有正常响应。请检查：

- 后端命令窗口是否有红色报错
- 8000 端口是否被其他程序占用
- 是否已经安装 `requirements.txt` 中的依赖

### 页面有设备但都是等待检测

后台 ping 检测需要一点时间。默认检测周期为 30 秒，连续失败 3 次后才判定离线。规则可以在 `rules_config.json` 中调整。

### 设备数据为空

确认项目目录下存在 `devices.json`。如果只有 `devices.csv`，请先运行：

```bat
python import_devices.py
```

## 移动端提醒与飞书推送说明

平台部署在生产网服务器时，不直接访问公网。V3.0 主平台只提供标准化推送数据接口，不负责发送飞书消息：

- `/push/pending`：待推送活跃报警接口
- `/push/recovered`：最近恢复通知接口
- `/push/maintenance`：每日维护清单摘要接口

真正的飞书发送由办公网电脑上 `feishu` 目录中的 `feishu_gateway.py` 完成。办公网电脑需要同时满足：

1. 能够访问生产网服务器平台地址，例如 `http://生产网服务器IP:8000/`。
2. 能够访问飞书自定义机器人 webhook。

飞书机器人的 webhook 和 secret 只保存在办公网电脑的本地配置文件中。不要把 webhook 或 secret 写入 `server.py`，也不要写入或显示在 `index.html` 中。

生产网服务器不得访问公网，也不建议使用公网端口映射、内网穿透、ngrok、frp 等方式暴露平台。办公网网关的配置和运行方法见项目根目录下的 `feishu/README_飞书推送网关说明.md`。

## V4.0 数字资产可靠性与运维价值引擎

V4.0 第一阶段新增独立分析模块，不修改 `alarm_history.csv`、`devices.json`、原告警生成逻辑和 `/period/*` 运行周期统计逻辑。

新增文件：

- `asset_engine.py`：事件压缩、重复缺陷、健康评分、优先级和价值台账计算模块。
- `asset_config.json`：事件窗口、重复缺陷阈值、健康评分扣分参数和优先级权重。
- `event_history.json`：告警压缩事件快照。
- `recurring_defects.json`：重复缺陷识别结果和治理状态。
- `value_config.json`：创效台账单价、保守系数和确认规则配置。
- `value_ledger.json`：创效数据台账。

新增接口：

- `/events`、`/events/stats`
- `/defects/recurring`、`/defects/stats`、`PUT /defects/{defect_id}`
- `/health/scores`、`/health/summary`
- `/priority/today`
- `/value/ledger`、`POST /value/ledger`、`PUT /value/ledger/{value_id}`
- `/value/summary`、`/value/export/csv`、`/value/export/md`

页面新增入口：

- 事件中心
- 重复缺陷治理
- 设备健康度
- 运维价值台账

写入 `recurring_defects.json`、`value_ledger.json` 等新增数据文件前，会在 `backups` 目录自动备份旧文件。创效金额只有填写 `confirmed_by` 和 `confirmed_time` 后才计入人工确认创效，未确认记录只作为暂估值展示。

回滚时可删除或移走 V4.0 新增文件，并将 `server.py`、`index.html` 恢复到升级前版本；原始告警历史和设备台账不需要回滚。

### V4.0 第二阶段管理功能

第二阶段将第一阶段的数据结果做成可管理页面，仍然不修改原始告警、设备台账、检测逻辑、告警生成逻辑、`/period/*` 原有统计口径和 `/push/*` 飞书推送接口。

新增或增强接口：

- 事件中心：`GET /events`、`GET /events/{event_id}`、`GET /events/stats`、`POST /events/{event_id}/ack`、`POST /events/{event_id}/assign`、`POST /events/{event_id}/status`、`POST /events/{event_id}/ignore`、`GET /events/export/csv`、`GET /events/export/md`
- 重复缺陷治理：`GET /defects/recurring`、`GET /defects/{defect_id}`、`GET /defects/stats`、`PUT /defects/{defect_id}`、`POST /defects/{defect_id}/status`、`POST /defects/{defect_id}/assign`、`POST /defects/{defect_id}/ignore`、`GET /defects/export/csv`、`GET /defects/export/md`
- 设备健康度：`GET /health/scores`、`GET /health/devices/{device_id}`、`GET /health/summary`、`GET /health/ranking`、`GET /health/trend`、`GET /health/export/csv`、`GET /health/export/md`
- 价值台账：`GET /value/ledger`、`GET /value/ledger/{value_id}`、`POST /value/ledger`、`PUT /value/ledger/{value_id}`、`POST /value/ledger/{value_id}/confirm`、`POST /value/ledger/{value_id}/reject`、`POST /value/ledger/{value_id}/cancel`、`GET /value/summary`、`GET /value/export/csv`、`GET /value/export/md`

页面入口在首页 `V4.0 可靠性与价值引擎` 卡片中，点击后进入独立弹窗：

- 事件中心支持筛选、查看详情、确认、派发、更新状态、忽略和导出。
- 重复缺陷治理支持筛选、查看重复模式、派发治理、状态流转、忽略和导出。
- 设备健康度支持按低分、故障次数和离线时长排序，查看扣分说明、关联事件和关联缺陷。
- 运维价值台账支持新增、确认、驳回、作废和导出。未确认记录只显示暂估值，不计入正式创效。

数据写入采用临时文件替换方式，写入前自动备份到 `backups` 目录，并保留最近 30 个备份文件。JSON 文件损坏时会使用空结构兜底，避免影响主平台启动。

### V4.0 第三阶段：价值分析、成果包和事件推送

第三阶段新增统一指标服务，价值分析页面、运行周期报告、飞书摘要和成果数据包共用同一套统计口径。

新增文件：

- `result_metrics_service.py`：统一计算告警降噪、重复缺陷、健康度、价值台账、成果文本和指标口径。
- `feishu_push_stats.json`：飞书网关统计模板，可由办公网电脑复制同名文件覆盖。
- `exports/`：成果数据包输出目录。

新增接口：

- 价值分析：`/value/analysis`、`/value/analysis/trend`、`/value/analysis/by-area`、`/value/analysis/by-device-type`、`/value/analysis/by-value-type`、`/value/analysis/top-contributors`、`/value/analysis/export/csv`、`/value/analysis/export/md`
- 飞书事件推送：`/push/events`、`/push/events/recovered`、`/push/value-summary`
- 成果总览：`/leadership/overview`
- 成果数据包：`POST /exports/result-package`、`GET /exports/result-package`、`GET /exports/result-package/status`、`GET /exports/result-package/list`、`GET /exports/result-package/download`

页面新增入口：

- `价值分析`：展示原始告警、有效事件、压缩率、重复缺陷、高风险设备、已确认创效和待确认估算。
- `成果总览`：面向汇报和验收，只展示核心成果指标，不展示后台配置和敏感信息。
- `成果数据包`：一键生成包含运行周期报告、事件明细、重复缺陷、健康评分、价值台账、论文文字、成果申报摘要、指标口径和 manifest 的 ZIP。

成果包默认生成到：

```text
platform/exports/V4.0成果数据包_YYYYMMDD_HHMMSS/
platform/exports/V4.0成果数据包_YYYYMMDD_HHMMSS.zip
```

成果包不包含飞书 webhook、secret、生产网密码或认证信息。`asset_config.json` 中 `exports` 配置项控制导出策略：

```json
{
  "export_full_ip": true,
  "mask_ip_in_leadership_view": true,
  "result_package_keep_count": 20,
  "max_active_event_hours": 720
}
```

飞书协同统计由办公网 `feishu/feishu_gateway.py` 生成 `feishu_push_stats.json`。生产网服务器只读取本地同名文件，不访问飞书公网。可人工复制或通过生产网允许的文件同步方式导入该文件。

### V4.0-Patch-03：成果包真实性校验

成果包生成前会执行数据质量校验：原始告警数不得小于事件数、压缩率必须在 0-100%、事件 ID 不得重复、同一来源报警不得归属多个活动事件、单设备支路事件和异常超长活动事件不会进入典型案例。存在严重错误时任务状态为 `failed`，不生成新的正式 ZIP；存在警告时允许生成，并在 `16_数据质量检查报告.md` 和 `manifest.json` 中标记。

### V4.0-Patch-02：事件级飞书推送降噪口径

- 父交换机、支路或区域事件只有在同一窗口内影响至少 2 台不同设备时才成立；单设备异常保留为单点事件。
- 同一个 `source_alarm_id + start_time` 只能归属一个事件，优先级为：根因事件、区域事件、上级支路事件、单点事件。
- 只有所有源报警均恢复后，事件才标记为 `已恢复`，恢复时间取最后一条源报警恢复时间。
- `/push/events` 只返回活动中、非误报、非归档、具备有效 `event_id` 且有根因设备或受影响设备的事件。
- `/push/events/recovered` 只返回指定时间窗口内已恢复事件，并按 `event_id + recover_time` 去重。
- `/push/value-summary` 继续读取统一指标服务，不包含 webhook、secret 或办公网机器人配置。

### V4.0-Patch-01：统一指标口径

`result_metrics_service.py` 提供统一指标入口 `build_result_metrics(...)`，价值分析页面、成果总览、运行周期报告、飞书价值摘要和成果数据包均优先使用该标准结构。

统一口径：

- 原始告警只统计周期内 `status == "发生"` 的记录，同一 `alarm_id` 只计一次。
- 有效事件按 `event_id` 去重；事件数大于原始告警数时，压缩率按 `0%` 展示，不返回负值。
- 告警压缩率 = `(原始告警数 - 有效事件数) / 原始告警数 * 100%`，保留 1 位小数。
- 健康评分只统计启用设备，等级为 `90-100 健康`、`75-89 关注`、`60-74 风险`、`0-59 高风险`。
- 正式创效金额只统计 `status == "已确认"` 且 `confirmed_by`、`confirmed_time` 均非空的台账记录。
- `feishu_push_stats.json` 缺失或字段缺失时按 0 处理，并在数据质量提示中说明。
- 日期筛选使用 `start_date=YYYY-MM-DD`、`end_date=YYYY-MM-DD`，包含开始日 00:00:00 和结束日 23:59:59；格式错误或开始日期晚于结束日期返回 400。

标准指标字段包括 `period`、`device`、`alarm`、`event`、`defect`、`health`、`value`、`feishu`、`data_quality` 和 `generate_time`。

### V4.0-RC4：状态完整性与故障波动分层

RC4 新增只读观察统计，不改变告警判定、离线连续失败次数、重复缺陷阈值和既有历史数据：

- 总览同时展示离线、疑似离线和未知/等待检测设备数。
- 事件中心侧栏徽标只读取 `active_event_count`，活动事件为 0 时不回退到原始活动告警数。
- 事件中心展示 `0-10分钟`、`10-30分钟`、`30分钟-2小时`、`2-24小时`、`24小时及以上`、`时长未知` 六层持续时间分布。
- 短时波动定义为观察窗口内已恢复、持续时间大于 0 且不超过 `short_recover_seconds` 的独立告警事件；该值只用于观察统计，不直接修改重复缺陷阈值。
- 7 天基线观察报表包含状态完整性、持续时间分层、短时波动 Top 设备和每日基线。

新增接口：

- `GET /observability/summary?days=7&top_limit=10`：返回 RC4 只读观察统计。
- `GET /observability/baseline/export?days=7`：下载 Markdown 基线观察报表。

RC4 在内存中根据 `alarm_history.csv` 重算观察事件，并合并 `event_history.json` 中的人工处置字段；统计过程不会写回上述文件。
