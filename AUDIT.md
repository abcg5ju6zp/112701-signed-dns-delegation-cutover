# DNSSEC 交接与退旧逐域核查报告（离线合成资料）

- 资料目录：`records`
- 审核时刻 as_of：`62`（相对分钟；未显式指定时由记录时点推断）
- 模式：离线、只读分析；`external_resolution_performed = false`，未连接任何外部解析服务，未修改 `records/` 原始资料。
- 验证立场：保持 DNSSEC 验证开启=是，建议关闭验证=否。

## 一、结论摘要（交接负责人视图）

### 可以完成交接的域
- **river.example.test** —— 新链的登记、上级区发表、维护方签署、独立观察四类交叉证据齐备（决定码 `complete_new_handover_hold_old_retirement`）。

> 口径说明：这里的“可完成”指**新维护方/新链接管**已经交叉证实；若把“完成”定义为“含退旧的整单关闭”，则该域仍随下面的退旧项一起等待——两种口径下，旧资料此刻都不得退掉。

### 必须等待的事项
- **river.example.test / `retire-1`**：`wait_cache_window`，最早窗口边界 `70`。
  - 缺少【观测点】确认：观测点 ['view-b'] 仍在缓存有效期内信任 chain-old；上级区旧证明保留期限记录为 ['parent-old']。重叠窗口边界为 70，最早在 as_of>70 并取得新鲜复核后再办理 retire-1。

### 当前仍安全的回退
- **river.example.test** 回退到 `chain-old` 在 `70`（含）之前仍有交叉证据支撑；证据：`parent-old`, `parent-update`, `view-b`。

### 不参与 / 不受影响的子区
- **park.example.test**：保持现状，不进入本次任何调整，不发生回退。

## 二、逐域核查明细

### park.example.test  ·  `unaffected_keep_current`

- 参与方式：`unaffected`
- 登记 `keep-2`：— → —，状态 `unaffected`，负责方 `old`
- 交接核查状态：`unaffected`

- 建议动作：
  - 保持现状，不纳入本次调整，避免不参与子区回退。

### river.example.test  ·  `complete_new_handover_hold_old_retirement`

- 参与方式：`move`
- 登记 `move-1`：old → new，状态 `approved`，登记未具名负责方（建议补登，不影响技术证据判定）
- 交接核查状态：`ready_to_complete`

  | 交叉证据项 | 责任方 | 结论 | 证据记录 |
  | --- | --- | --- | --- |
  | registry_move_approved | 权威管理人（交接登记） | 满足 | `move-1` |
  | parent_authorization_published | 上级区 | 满足 | `parent-update` |
  | new_chain_served_and_signed | 新维护方 | 满足 | `new-served` |
  | independent_validation_of_new_chain | 观测点 | 满足 | `view-a` |

- 观测分组：
  - 组 `zone-default`：当前有效信任链 ['chain-new', 'chain-old']，**存在不同意见**
    - `view-a`：信任 `chain-new`，valid=True
    - `view-b`：信任 `chain-old`，valid=True，缓存有效至 70；发生于 49，送达于 62（按发生时刻判定）

- 退旧申请：
  - `retire-1`（旧链 `chain-old`）：生命周期 `planned`，决定 `must_wait` / `wait_cache_window`，等待边界 `70`
    - 待补【观测点】：观测点 ['view-b'] 仍在缓存有效期内信任 chain-old；上级区旧证明保留期限记录为 ['parent-old']。重叠窗口边界为 70，最早在 as_of>70 并取得新鲜复核后再办理 retire-1。

- 回退判断：`safe_now`，目标 `chain-old`，交叉证据有效期至 `70`（含）。回退 chain-old 当前仍安全，交叉证据有效期至 70（含），之后需上级区/观测点新证据才能继续主张可回退。

- 时间窗推演（边界 `70`，含边界当刻；当前 as_of=`62`）：
  - as_of ≤ 70：旧证明/旧缓存仍有效 → 退旧必须等待；回退旧链仍安全（至 70）。
  - as_of > 70 但缺少 70 之后的新链新鲜观察：仍不得退旧（窗口前/已过期观察不能替代），回退也不再有完整证据。
  - as_of > 70 且取得新链有效新观察：退旧单才可执行；此后旧链回退不再有证据。

- 建议动作：
  - 交叉证据闭环，可由交接负责人确认 river.example.test 交接完成（登记 move-1）。
  - retire-1：暂不执行退旧，维持旧证明与双链重叠至窗口结束并取得新鲜复核。
  - 派发补证单 ticket-obs-river.example.test-zone-default，并保存当时使用的发行/观察快照。
  - 全程保持 DNSSEC 验证开启；不要以关闭验证作为处置手段。

## 三、派单补证与办理留痕

### `ticket-obs-river.example.test-zone-default`  ·  observation_disagreement  ·  状态 `pending_fresh_evidence`
- 区域：**river.example.test**
- 观测组：`zone-default`；当前不同意见链：['chain-new', 'chain-old']
- 补证窗口：as_of > `70` 后重新观测
- 办理意见：不同信任链意见来自切换前观察且仍在缓存有效期，属于重叠期缓存滞后，不能据此判定新链签署失败；但旧意见不得被当作切换后的新鲜确认。
- 待补【观测点】：请在缓存窗口结束（as_of>70）由 zone-default 组各观测点重新探测 river.example.test，回报对新链的新鲜验证。
- 当时使用的发行/颁布记录：`parent-old`, `parent-update`, `new-served`
- 当时使用的观察记录：`view-a`, `view-b`
- 留痕：`audit_out/tickets/ticket-obs-river.example.test-zone-default.json`（含 1 次办理记录与完整证据快照）

### `ticket-recheck-river.example.test-retire-1`  ·  pre_retirement_reobservation  ·  状态 `pending_fresh_evidence`
- 区域：**river.example.test**
- 补证窗口：as_of > `70` 后重新观测
- 办理意见：旧缓存/证明仍在有效期，退旧条件不满足；派单等待窗口结束后的新鲜复核。
- 待补【观测点】：观测点 ['view-b'] 仍在缓存有效期内信任 chain-old；上级区旧证明保留期限记录为 ['parent-old']。重叠窗口边界为 70，最早在 as_of>70 并取得新鲜复核后再办理 retire-1。
- 当时使用的发行/颁布记录：`parent-old`, `parent-update`
- 当时使用的观察记录：`view-b`
- 留痕：`audit_out/tickets/ticket-recheck-river.example.test-retire-1.json`（含 1 次办理记录与完整证据快照）

## 四、本批未出现情形的处置规则

- **证据更正 / 重开**：引擎只把更正记录解析到其引用证据所属区域（本批更正记录 0 条）。已签退、未执行的退旧单遇更正时仅重开受影响区域，其他区域的签退结论保持不变。
- **已执行退旧**：本批已执行退旧单 0 张。若出现 `applied=true`，已执行事实原样保留、不回写记录，只给出 `executed_recheck_pending` / `executed_needs_fresh_recheck` / `executed_verified` 的逐组补查状态。
- **计划与已发表分离**：handover 的 `phase=approved` 仍属登记/计划；只有上级区 `published_at`/`at ≤ as_of` 的授权、维护方 `first_seen ≤ as_of` 的签署范围才算已发表证据。
- **观察时刻与缓存**：世界状态只按 `observed`/`at` 判断，`received` 仅是送达时刻；`cache_until`/`keep_until` 之内旧结论仍在生效，过期观察不得充当新鲜确认。
- **子区独立**：每个区域独立计算证据、等待边界、回退窗口与工单；`unaffected` 子区不产生任何变更动作。
- **验证立场**：关键事实不足时写明缺哪一方（权威管理人 / 上级区 / 新维护方 / 观测点）确认，建议等待、双链重叠或派单补证，绝不建议关闭 DNSSEC 验证。
- **跨批办理**：新一批本地资料送达后，可用 `audit.handle_ticket(ticket, sources, now)` 离线复核销单；每次办理使用的发行/观察 id 与完整记录快照追加进 `handling_log`，派单时的原始快照保留不覆盖。

## 五、复核方式

```sh
python3 -m unittest -v
python3 audit.py --records records            # JSON 报告
python3 audit.py --records records --md       # 本 Markdown
python3 audit.py --records records --write audit_out
```


