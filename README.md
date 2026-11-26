# 监测域名的 DNSSEC 交接与退旧审核

所有域使用 .test。凭据用代号，记录为已提供验证结果，时间为相对分钟。 资料均为本地合成记录。

以 Python 3.11.2 运行，无第三方依赖。`records/` 中的 `handover`、`dns_state`、`validation` 对应独立来源。每份材料是 JSON 对象数组，`id` 在同一来源内唯一。报告和观察的时间以各原始记录给出的字段为准。

```sh
python3 -m unittest -v
python3 records_view.py
```

资料入口列出来源、记录标识及条数。通过 `--source` 指定来源，`--offset` 和 `--limit` 限定读取的位置与数量。`--records` 可指定同样结构的其他资料目录。

## DNSSEC 交接审核

`audit.py` 在 `records_view` 的只读载入之上做逐域交叉证据审核，不发起任何外部解析/网络请求，也不回写 `records/`：

```sh
python3 audit.py --records records            # 完整 JSON 报告（时刻默认由记录时点推断，本批为 62）
python3 audit.py --records records --md       # 中文逐域核查报告（即 AUDIT.md）
python3 audit.py --records records --at 71     # 推演到第 71 分钟
python3 audit.py --records records --write audit_out
python3 -m unittest -v                        # 含 test_audit.py 的规则测试
```

审核规则要点：

- **计划与已发表分离**：`handover` 的 `phase=approved` 只是登记；必须另有上级区已发表的授权（`published_at`/`at ≤ as_of`）、维护方已发表的签署范围、观测点的有效确认，新链才算 `ready_to_complete`。
- **观察时刻只看 `observed`/`at`**：`received` 只是送达时刻。`cache_until`/`keep_until` 之内旧结论仍在缓存有效期——它同时意味着“退旧必须等待”和“回退旧链当前仍安全”；过期观察不能替代新鲜确认。
- **逐域独立**：`scope`/`zone` 决定影响面；`phase=unaffected` 的子区不产生任何变更、重开或派单动作。
- **事实不足**：按 `authority`/`parent`/`operator_new`/`observer` 写明缺哪一方确认；只建议等待、双链重叠或派单补证，不建议关闭 DNSSEC 验证。
- **更正与已执行退旧**：更正只重开其引用证据所属区域内“已签退未执行”的申请；`applied=true` 的退旧保留事实，只给退旧后逐组补查状态。
- **派单留痕**：同组当前信任链不一致时生成补证单，工单与办理记录保存当时使用的发行/观察 id 及完整快照。新一批资料可用 `audit.handle_ticket(ticket, sources, now)` 离线复核销单，快照追加在 `handling_log` 中。

`AUDIT.md` 是对当前 `records/` 的核查结论，`audit_out/audit-report.json` 与 `audit_out/tickets/` 是对应的机器报告和派单留痕（可随时删除并由上述命令重新生成）。
