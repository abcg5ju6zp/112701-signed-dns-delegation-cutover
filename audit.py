"""DNSSEC 交接与退旧的离线交叉证据审核。

只读取 records_view.load_sources 载入的本地合成资料，不发起任何网络/DNS 请求。

核心概念（时间均为原始记录中的相对分钟）：

* 计划（handover 来源的 phase/scope）只是登记，不等于上级区或维护方已经发表；
* 上级区颁布的证明/授权、维护方实际签署范围、观测点结论必须分别核实并交叉；
* 观测的“发生时刻”只看 observed/at，received 只是送达时刻，不能用来判断它
  看到的是切换前还是切换后的世界；
* cache_until/keep_until 之前，旧结论/旧证明仍在缓存有效期内：它既是“退旧必须
  等待”的原因，也是“回退旧链当前仍安全”的证据；过期观察不能充当新鲜确认；
* 不同子区独立计算，unaffected 的子区不进入任何变更/重开/派单范围。

入口：
    run_audit(sources, now=...)   -> 可 JSON 序列化的完整报告 dict
    audit_directory(path, now=...)
    render_markdown(report)       -> 中文逐域核查报告
    write_artifacts(report, dir)  -> 报告 JSON + 派单/办理留痕
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from records_view import load_sources  # noqa: E402

# ---------------------------------------------------------------------------
# 常量与小工具
# ---------------------------------------------------------------------------

PARTY_LABELS = {
    "authority": "权威管理人（交接登记）",
    "parent": "上级区",
    "operator_new": "新维护方",
    "operator_old": "原维护方",
    "observer": "观测点",
}

# 明确的失败状态；没有 state 但给出 trusted 时按正向信任处理。
BAD_STATES = {"invalid", "bogus", "fail", "failed", "error", "expired", "bad"}

POINT_TIME_KEYS = (
    "as_of", "at", "observed", "published_at", "first_seen", "since",
    "received", "planned", "signed_off_at", "approved_at", "corrected_at",
    "applied_at", "executed_at", "decided_at", "handled_at",
)
HORIZON_KEYS = ("cache_until", "keep_until", "expires_at", "valid_until", "not_after")

SIGNED_OFF_STATUSES = {"signed_off", "signed-off", "signedoff", "signed", "approved_signoff"}
EXECUTED_STATUSES = {"applied", "executed", "done", "completed", "retired"}
APPROVED_PLAN_STATUSES = {"approved", "ready", "authorized", "in_progress", "active"}
DONE_PLAN_STATUSES = {"completed", "complete", "done", "handed_over"}


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str)]
    if isinstance(value, str):
        return [value]
    return []


def _first_present(record, keys):
    for key in keys:
        if key in record and record[key] is not None:
            return record[key]
    return None


def _norm_status(record):
    value = record.get("status", record.get("phase", ""))
    return str(value or "").strip().lower().replace(" ", "_")


def _truthy(record, *keys):
    return any(record.get(key) is True for key in keys)


def _zones_of(record):
    zones = []
    if isinstance(record.get("zone"), str):
        zones.append(record["zone"])
    for key in ("scope", "zones"):
        for item in _as_list(record.get(key)):
            if item not in zones:
                zones.append(item)
    return zones


def _slug(text):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", str(text)).strip("_")


def infer_now(sources):
    """从资料本身推断审核时刻：所有“时点”字段（不含 until 有效期）的最大值。"""
    explicit = None
    values = []
    for _source, record in _iter_records(sources):
        if record.get("id") in ("clock", "audit-clock", "batch-meta"):
            explicit = record.get("as_of", record.get("at"))
        for key in POINT_TIME_KEYS:
            value = record.get(key)
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                values.append(value)
    if explicit is not None:
        return explicit
    return max(values) if values else None


def _iter_records(sources):
    for source, rows in sorted(sources.items()):
        for record in rows:
            yield source, record


def _coerce_time(value):
    """资料约定为相对分钟（数值）；异常类型按“未给出时刻”处理而不是崩溃。"""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value
    return None


def _horizon(record):
    return _coerce_time(_first_present(record, HORIZON_KEYS))


def _within(now, horizon):
    """None 表示没有给出有效期边界；否则有效期至 horizon（含），now>horizon 为过期。"""
    horizon = _coerce_time(horizon)
    if horizon is None or now is None:
        return None
    return now <= horizon


# ---------------------------------------------------------------------------
# 记录分类与更正图
# ---------------------------------------------------------------------------

CORRECTION_KEYS = ("corrects", "correction_of", "supersedes", "replaces", "revision_of")


def _correction_refs(record):
    refs = []
    for key in CORRECTION_KEYS:
        refs.extend(_as_list(record.get(key)))
    kind = str(record.get("type", record.get("kind", ""))).lower()
    if "correct" in kind and isinstance(record.get("target"), str):
        refs.append(record["target"])
    return refs


def _build_index(sources):
    by_id = {}
    envelopes = []
    for source, record in _iter_records(sources):
        env = {
            "source": source,
            "id": record.get("id"),
            "record": record,
            "zones": _zones_of(record),
            "correction_refs": _correction_refs(record),
        }
        envelopes.append(env)
        if isinstance(record.get("id"), str):
            by_id.setdefault(record["id"], []).append(env)
    return envelopes, by_id


def _resolve_ref(ref, by_id):
    """解析更正引用；支持 'source:id'，id 在全来源唯一时可省略来源。"""
    if ":" in ref:
        source, ident = ref.split(":", 1)
        hits = [e for e in by_id.get(ident, []) if e["source"] == source]
        if hits:
            return hits[0]
    hits = by_id.get(ref, [])
    return hits[0] if len(hits) == 1 else (hits[0] if hits else None)


def _is_correction(record):
    kind = str(record.get("type", record.get("kind", ""))).lower()
    return bool(_correction_refs(record)) or "correct" in kind


def _is_retirement(record):
    kind = str(record.get("type", record.get("kind", ""))).lower()
    if "retire" in kind:
        return True
    return "old_chain" in record and any(
        key in record for key in
        ("planned", "applied", "executed", "status", "signed_off", "plan"))


def _is_observation(record):
    kind = str(record.get("type", record.get("kind", ""))).lower()
    return (
        "observed" in record or "trusted" in record
        or "observer" in record or "observation" in kind
    ) and not _is_retirement(record)


def _is_issuance(record):
    kind = str(record.get("type", record.get("kind", ""))).lower()
    return ("authorized_chains" in record or isinstance(record.get("published"), str)
            or "authorizes" in record or kind in {"parent", "issuance", "ds", "dnskey"})


def _is_serving(record):
    kind = str(record.get("type", record.get("kind", ""))).lower()
    return any(k in record for k in ("served", "signed_chains", "signing_scope", "signing")) \
        or kind in {"serving", "signing"}


def _chains_in(record):
    chains = []
    if isinstance(record.get("published"), str):
        chains.append(record["published"])
    for key in ("authorized_chains", "served", "signed_chains", "chains", "authorizes"):
        for chain in _as_list(record.get(key)):
            if chain not in chains:
                chains.append(chain)
    return chains


def _served_chains(record):
    for key in ("served", "signed_chains", "signing_scope"):
        value = record.get(key)
        chains = _as_list(value)
        if chains:
            return chains
    signing = record.get("signing")
    if isinstance(signing, dict):
        return _as_list(signing.get("chains"))
    if isinstance(record.get("signing"), list):
        return _as_list(record["signing"])
    return []


def _pub_time(record):
    return _coerce_time(_first_present(
        record, ("published_at", "at", "first_seen", "since")))


def _observation_view(record, now):
    horizon = _horizon(record)
    witnessed = _coerce_time(_first_present(
        record, ("observed", "observed_at", "at", "seen_at", "time", "timestamp")))
    state = str(_first_present(record, ("state", "result", "status")) or "").strip().lower()
    if state in {"valid", "ok", "success", "secure", "validated"} or "valid" in state \
            and state != "invalid":
        valid = True
    elif state in BAD_STATES or record.get("valid") is False \
            or record.get("validated") is False or record.get("ok") is False:
        valid = False
    elif record.get("valid") is True or record.get("validated") is True \
            or record.get("ok") is True:
        valid = True
    else:
        # 给出 trusted 代号即代表该观测点当前信任该链。
        valid = "trusted" in record or "chain" in record
    chain = record.get("trusted") or record.get("chain")
    if not chain and isinstance(record.get("trust"), str):
        chain = record["trust"]
    cache_state = _within(now, horizon)
    return {
        "chain": chain,
        "valid": valid,
        "witnessed_at": witnessed,
        "received_at": record.get("received"),
        # 已载入本批资料即可供审核；observed 晚于显式 as_of 的，属于尚未发生的观察。
        "available": witnessed is None or now is None or not isinstance(witnessed, (int, float))
        or witnessed <= now,
        "horizon": horizon,
        "cache_active": cache_state is True,
        "expired": cache_state is False,
        "no_horizon": horizon is None,
        "observer": record.get("observer") or record.get("view") or record.get("point"),
        "group": record.get("group") or record.get("observer_group") or record.get("view_group"),
    }


def resolve_chain(token, known_chains, alias_map=None):
    """把 from/to 的 old/new 角色代号解析成 chain-old/chain-new 实际链代号。"""
    if token is None:
        return None
    token = str(token)
    alias_map = alias_map or {}
    if token in known_chains:
        return token
    if token in alias_map and alias_map[token] in known_chains:
        return alias_map[token]
    role_alias = {
        "old": ("old", "legacy", "prev"),
        "new": ("new", "current", "next"),
    }
    for role, needles in role_alias.items():
        if token.lower() in needles:
            candidates = [c for c in known_chains
                          if any(n in str(c).lower() for n in needles)]
            if len(candidates) == 1:
                return candidates[0]
    candidates = [c for c in known_chains if token.lower() in str(c).lower()]
    if len(candidates) == 1:
        return candidates[0]
    return token  # 保留原样；后续检查会把“找不到证据”记为缺失确认


# ---------------------------------------------------------------------------
# 审核主流程
# ---------------------------------------------------------------------------

def run_audit(sources, now=None, records_dir=None):
    if now is None:
        now = infer_now(sources)
    envelopes, by_id = _build_index(sources)

    # 更正：被引用的旧证据视为被取代；更正记录自身参与审核。
    superseded_ids = set()
    corrections = []
    for env in envelopes:
        refs = env["correction_refs"]
        if not refs and not _is_correction(env["record"]):
            continue
        corr_time = _first_present(env["record"], ("corrected_at", "at", "published_at"))
        if now is not None and isinstance(corr_time, (int, float)) and corr_time > now:
            continue  # 更正尚未发表
        affected_zones = list(env["zones"])
        resolved_refs = []
        for ref in refs:
            target = _resolve_ref(ref, by_id)
            if target is not None:
                superseded_ids.add(target["id"])
                resolved_refs.append({"ref": ref, "resolved_id": target["id"],
                                      "source": target["source"]})
                for zone in target["zones"]:
                    if zone not in affected_zones:
                        affected_zones.append(zone)
            else:
                resolved_refs.append({"ref": ref, "resolved_id": None})
        corrections.append({
            "id": env["id"], "source": env["source"],
            "affected_zones": sorted(set(affected_zones)),
            "references": resolved_refs,
        })

    def is_superseded(env):
        return env["id"] in superseded_ids

    # 收集全部区域（并集，确定性排序）。
    zones = set()
    for env in envelopes:
        zones.update(env["zones"])
    zones = sorted(zones)

    known_chains_by_zone = {z: set() for z in zones}
    for env in envelopes:
        for chain in _chains_in(env["record"]):
            for zone in env["zones"]:
                known_chains_by_zone.setdefault(zone, set()).add(chain)

    domains = []
    for zone in zones:
        zenvs = [e for e in envelopes if zone in e["zones"]]
        known_chains = known_chains_by_zone.get(zone, set())
        domain = _audit_zone(
            zone, zenvs, now, known_chains, superseded_ids, corrections, by_id,
        )
        domains.append(domain)

    tickets = [t for d in domains for t in d.pop("_tickets", [])]

    report = _build_report(sources, now, records_dir, domains, tickets, corrections)
    return report


def _audit_zone(zone, zenvs, now, known_chains, superseded_ids, corrections, by_id):
    plans, issuances, servings, observations, retirements = [], [], [], [], []
    for env in zenvs:
        rec = env["record"]
        is_retirement = _is_retirement(rec)
        is_correction = _is_correction(rec)
        if is_retirement:
            retirements.append(env)
        elif _is_observation(rec):
            observations.append(env)
        if _is_issuance(rec):
            issuances.append(env)
        if _is_serving(rec):
            servings.append(env)
        # handover 登记 / 带 scope+phase 的记录一律视为计划项；
        # 但退旧单、更正单不是交接计划。
        if not is_retirement and not is_correction and (
                env["source"] == "handover" or ("phase" in rec and "scope" in rec)
                or ("scope" in rec and ("from" in rec or "to" in rec))):
            plans.append(env)

    active_issuances = [e for e in issuances if e["id"] not in superseded_ids]
    active_servings = [e for e in servings if e["id"] not in superseded_ids]
    active_obs = [e for e in observations if e["id"] not in superseded_ids]

    move_plans = [e for e in plans if "to" in e["record"] or "from" in e["record"]]
    keep_plans = [e for e in plans if e not in move_plans]
    unaffected = any(_norm_status(e["record"]) == "unaffected" for e in plans) \
        and not move_plans

    domain = {
        "zone": zone,
        "participation": "unaffected" if unaffected else (
            "move" if move_plans else "registered"),
        "plans": [_plan_brief(e) for e in plans],
        "evidence": {
            "issuances": [e["id"] for e in issuances],
            "serving": [e["id"] for e in servings],
            "observations": [e["id"] for e in observations],
            "retirements": [e["id"] for e in retirements],
            "superseded": [e["id"] for e in zenvs if e["id"] in superseded_ids],
        },
    }

    if unaffected and not move_plans:
        domain["decision"] = "unaffected_keep_current"
        domain["handover"] = {
            "status": "unaffected",
            "checks": [],
            "missing_confirmations": [],
            "note": "登记为不参与本次调整；不生成任何变更、退旧、重开或派单动作。",
        }
        domain["retirements"] = []
        domain["rollback"] = {
            "status": "not_assessed_no_change_planned",
            "note": "无变更即无回退需要；本地资料中也没有该域的状态批次，保持原负责方现状。",
        }
        domain["observation_groups"] = []
        domain["actions"] = ["保持现状，不纳入本次调整，避免不参与子区回退。"]
        domain["_tickets"] = []
        return domain

    # ---- 交接（新链）交叉证据 ---------------------------------------------
    handover = _assess_handover(
        zone, move_plans, active_issuances, active_servings, active_obs,
        now, known_chains,
    )
    domain["handover"] = handover

    # ---- 观测分组与不同意见 -----------------------------------------------
    groups = _observation_groups(active_obs, now)
    domain["observation_groups"] = groups
    tickets = _disagreement_tickets(zone, groups, active_issuances,
                                    active_servings, active_obs, now)

    # ---- 退旧申请 ----------------------------------------------------------
    corr_zone_ids = {c["id"] for c in corrections if zone in c["affected_zones"]}
    retirement_results = []
    for env in retirements:
        result = _assess_retirement(
            env, zone, now, known_chains, active_issuances, active_obs,
            handover, groups, corr_zone_ids,
        )
        retirement_results.append(result)
        if result.get("recheck_ticket"):
            tickets.append(result.pop("recheck_ticket"))
    domain["retirements"] = retirement_results

    # ---- 回退旧链当前是否安全 ---------------------------------------------
    domain["rollback"] = _assess_rollback(
        zone, retirement_results, active_issuances, active_obs, now, known_chains,
    )

    # ---- 建议动作（永远不包含关闭验证） -----------------------------------
    domain["_tickets"] = tickets
    domain["actions"] = _recommended_actions(domain)
    domain["decision"] = _domain_decision(domain)
    return domain


def _plan_brief(env):
    rec = env["record"]
    return {
        "id": env["id"],
        "source": env["source"],
        "phase": _norm_status(rec) or None,
        "from": rec.get("from"),
        "to": rec.get("to"),
        "operator": rec.get("operator") or rec.get("owner") or rec.get("responsible"),
        "planned_at": rec.get("planned_at") or rec.get("scheduled_at"),
    }


def _assess_handover(zone, move_plans, issuances, servings, observations,
                     now, known_chains):
    if not move_plans:
        return {
            "status": "no_move_plan",
            "checks": [],
            "missing_confirmations": [{
                "party": "authority",
                "message": "权威管理人未登记该区域的交接/授权变更计划。",
            }],
        }

    # 一个区域通常一个 move；若多个，全部检查并汇总到最弱状态。
    plan_summaries = []
    all_ready = True
    for penv in move_plans:
        rec = penv["record"]
        status = _norm_status(rec)
        target = resolve_chain(rec.get("to"), known_chains, rec.get("chain_aliases"))
        done = status in DONE_PLAN_STATUSES or _truthy(rec, "completed", "done")
        plan_ok = status in APPROVED_PLAN_STATUSES or done or status == "approved" \
            or _truthy(rec, "approved")
        if status in {"planned", "pending", "submitted", "requested", ""} and not plan_ok:
            plan_ok = False
        checks = []
        missing = []

        checks.append({
            "name": "registry_move_approved",
            "party": "authority",
            "ok": bool(plan_ok or done),
            "evidence_ids": [penv["id"]],
            "detail": f"交接登记 {penv['id']} 状态={status or '未注明'}，目标={target}",
        })
        if not (plan_ok or done):
            missing.append({"party": "authority",
                            "message": f"权威管理人尚未批准 {penv['id']}（当前 {status or '未注明'}）。"})

        # 上级区授权/证明必须“已发表”，计划时间晚于 now 不算。
        parent_hits = []
        parent_future = []
        for ienv in issuances:
            chains = _chains_in(ienv["record"])
            if target not in chains:
                continue
            ptime = _pub_time(ienv["record"])
            if ptime is not None and now is not None and ptime > now:
                parent_future.append((ienv, ptime))
            else:
                parent_hits.append(ienv)
        parent_ok = bool(parent_hits)
        checks.append({
            "name": "parent_authorization_published",
            "party": "parent",
            "ok": parent_ok,
            "evidence_ids": [e["id"] for e in parent_hits],
            "pending_ids": [e["id"] for e, _ in parent_future],
            "detail": "上级区已颁布包含目标链的授权/证明" if parent_ok
                      else "缺少已发表的上级区授权（仅有计划或尚未到发表时刻）",
        })
        if not parent_ok:
            if parent_future:
                when = sorted({t for _, t in parent_future})
                missing.append({"party": "parent",
                                "message": f"上级区授权记录 {[e['id'] for e,_ in parent_future]} "
                                           f"计划在 {when} 发表，当前 as_of={now} 尚未生效。"})
            else:
                missing.append({"party": "parent",
                                "message": f"缺少上级区颁布的、包含 {target} 的授权记录/DS 证明。"})

        # 新维护方实际签署/服务范围。
        serve_hits = []
        serve_future = []
        for senv in servings:
            chains = _served_chains(senv["record"]) or _chains_in(senv["record"])
            if target not in chains:
                continue
            since = _pub_time(senv["record"])
            if since is not None and now is not None and since > now:
                serve_future.append((senv, since))
            else:
                serve_hits.append(senv)
        serve_ok = bool(serve_hits)
        checks.append({
            "name": "new_chain_served_and_signed",
            "party": "operator_new",
            "ok": serve_ok,
            "evidence_ids": [e["id"] for e in serve_hits],
            "pending_ids": [e["id"] for e, _ in serve_future],
            "detail": "新维护方已发布目标链签署范围" if serve_ok
                      else "新维护方尚未发布目标链的签署/服务范围",
        })
        if not serve_ok:
            missing.append({"party": "operator_new",
                            "message": f"缺少新维护方对 {target} 的已发表签署范围确认。"})

        # 观测点对目标链的有效、未过期确认。
        obs_hits = []
        for oenv in observations:
            view = _observation_view(oenv["record"], now)
            if not view.get("available", True):
                continue
            if view["chain"] != target or not view["valid"]:
                continue
            if view["expired"]:
                continue
            obs_hits.append((oenv, view))
        obs_ok = bool(obs_hits)
        checks.append({
            "name": "independent_validation_of_new_chain",
            "party": "observer",
            "ok": obs_ok,
            "evidence_ids": [e["id"] for e, _ in obs_hits],
            "detail": "存在观测点对目标链的有效确认" if obs_ok
                      else "缺少观测点对目标链的新鲜有效确认（过期观察不能替代）",
        })
        if not obs_ok:
            missing.append({"party": "observer",
                            "message": f"缺少观测点对 {target} 的当前有效验证；过期观察不能充当确认。"})

        ready = all(c["ok"] for c in checks)
        all_ready = all_ready and (ready or done)
        plan_summaries.append({
            "plan_id": penv["id"], "target_chain": target,
            "already_completed": done, "ready": ready or done,
            "checks": checks, "missing_confirmations": missing,
        })

    missing = [m for p in plan_summaries for m in p["missing_confirmations"]]
    return {
        "status": "ready_to_complete" if all_ready else "waiting_confirmation",
        "plans": plan_summaries,
        # 便捷扁平视图，方便核查与测试：
        "checks": [c for p in plan_summaries for c in p["checks"]],
        "missing_confirmations": missing,
    }


def _observation_groups(observations, now):
    groups = {}
    for env in observations:
        view = _observation_view(env["record"], now)
        if not view.get("available", True):
            continue
        gname = view["group"] or f"zone-default"
        groups.setdefault(gname, []).append({"id": env["id"], "source": env["source"], **view})
    result = []
    for name, views in sorted(groups.items()):
        operative_chains = sorted({v["chain"] for v in views
                                   if not v["expired"] and v["valid"] and v["chain"]})
        result.append({
            "group": name,
            "operative_trusted_chains": operative_chains,
            "disagreement": len(operative_chains) > 1,
            "views": views,
        })
    return result


def _snapshot(ids, envelopes_by_id):
    """留下当时用过的完整发行/观察记录。"""
    items = []
    for ident in ids:
        env = envelopes_by_id.get(ident)
        if env is not None:
            items.append({"source": env["source"], "id": ident, "record": env["record"]})
    return items


def _disagreement_tickets(zone, groups, issuances, servings, observations, now):
    tickets = []
    by_id = {e["id"]: e for e in issuances + servings + observations}
    pub_ids = [e["id"] for e in issuances + servings]
    obs_ids = [e["id"] for e in observations]

    # 每条链最早的发表/签署时间，用于判断旧意见是否形成于切换事实出现之前。
    chain_first_seen = {}
    for e in issuances + servings:
        t = _pub_time(e["record"])
        if not isinstance(t, (int, float)):
            continue
        chains = set(_chains_in(e["record"])) | set(_served_chains(e["record"]))
        for chain in chains:
            chain_first_seen[chain] = min(t, chain_first_seen.get(chain, t))

    for group in groups:
        if not group["disagreement"]:
            continue
        gid = _slug(group["group"])
        horizons = [v["horizon"] for v in group["views"]
                    if v["chain"] and not v["expired"] and v["horizon"] is not None]
        wait_until = max(horizons) if horizons else None

        lag_explained = []
        disagreement_chains = set(group["operative_trusted_chains"])
        for view in group["views"]:
            if not (view["chain"] and view["cache_active"]
                    and isinstance(view["witnessed_at"], (int, float))):
                continue
            other_chains = disagreement_chains - {view["chain"]}
            thresholds = [chain_first_seen[c] for c in other_chains
                          if c in chain_first_seen]
            if thresholds and view["witnessed_at"] < min(thresholds):
                lag_explained.append(view["id"])

        ticket_id = f"ticket-obs-{_slug(zone)}-{gid}"
        needed = [{
            "party": "observer",
            "message": (
                f"请在缓存窗口结束"
                + (f"（as_of>{wait_until}）" if wait_until is not None else "后")
                + f"由 {group['group']} 组各观测点重新探测 {zone}，回报对新链的新鲜验证。"
            ),
        }]
        finding = (
            "不同信任链意见来自切换前观察且仍在缓存有效期，属于重叠期缓存滞后，"
            "不能据此判定新链签署失败；但旧意见不得被当作切换后的新鲜确认。"
            if lag_explained else
            "同组观测点对当前信任链意见不一致，需要补证后才能完成退旧。"
        )
        ticket_id = f"ticket-obs-{_slug(zone)}-{gid}"
        needed = [{
            "party": "observer",
            "message": (
                f"请在缓存窗口结束"
                + (f"（as_of>{wait_until}）" if wait_until is not None else "后")
                + f"由 {group['group']} 组各观测点重新探测 {zone}，回报对新链的新鲜验证。"
            ),
        }]
        finding = (
            "不同信任链意见来自切换前观察且仍在缓存有效期，属于重叠期缓存滞后，"
            "不能据此判定新链签署失败；但旧意见不得被当作切换后的新鲜确认。"
            if lag_explained else
            "同组观测点对当前信任链意见不一致，需要补证后才能完成退旧。"
        )
        triage_record = {
            "handled_at": now,
            "action": "triage_and_dispatch_reobservation",
            "disposition": "cache_lag_expected" if lag_explained else "genuine_disagreement",
            "finding": finding,
            "used_publication_ids": pub_ids,
            "used_observation_ids": obs_ids,
            "evidence_snapshot": {
                "publications": _snapshot(pub_ids, by_id),
                "observations": _snapshot(obs_ids, by_id),
            },
            "records_preserved": True,
            "external_lookup_performed": False,
        }
        ticket = {
            "id": ticket_id,
            "kind": "observation_disagreement",
            "zone": zone,
            "group": group["group"],
            "opened_at": now,
            "status": "pending_fresh_evidence",
            "operative_chains": group["operative_trusted_chains"],
            "cache_lag_explained_ids": lag_explained,
            "wait_until": wait_until,
            "needed_confirmations": needed,
            "used_publication_ids": pub_ids,
            "used_observation_ids": obs_ids,
            "evidence_snapshot": triage_record["evidence_snapshot"],
            "handling_log": [triage_record],
        }
        tickets.append(ticket)
    return tickets


def handle_ticket(ticket, sources, now=None):
    """用新一批本地资料离线办理已派出的补证单。

    不修改入参 ticket / sources；返回更新后的工单：新一次办理使用的发行与观察
    记录 id 及完整快照追加进 handling_log，派单时的旧快照原样保留。
    全程不发起外部查询；若新资料仍不足以销单，状态保持 pending_fresh_evidence
    并写明仍缺哪一方确认。sources 可以是 load_sources 产出的 dict，也可以是资料目录。
    """
    import copy
    if isinstance(sources, (str, Path)):
        sources = load_sources(Path(sources))
    updated = copy.deepcopy(ticket)
    report = run_audit(sources, now=now)
    as_of = report["as_of"]
    zone = updated.get("zone")
    domain = next((d for d in report["domains"] if d["zone"] == zone), None)

    flat, by_id = _build_index(sources)
    zone_envs = [e for e in flat if zone in e["zones"]]
    pub_ids = [e["id"] for e in zone_envs if _is_issuance(e["record"]) or _is_serving(e["record"])]
    obs_ids = [e["id"] for e in zone_envs if _is_observation(e["record"])]
    local_by_id = {e["id"]: e for e in zone_envs}

    entry = {
        "handled_at": as_of,
        "action": "offline_review_returned_evidence",
        "used_publication_ids": pub_ids,
        "used_observation_ids": obs_ids,
        "evidence_snapshot": {
            "publications": _snapshot(pub_ids, local_by_id),
            "observations": _snapshot(obs_ids, local_by_id),
        },
        "external_lookup_performed": False,
    }

    if updated.get("kind") == "observation_disagreement" and domain is not None:
        gname = updated.get("group")
        group = next((g for g in domain["observation_groups"] if g["group"] == gname), None)
        if group is not None and not group["disagreement"] \
                and len(group["operative_trusted_chains"]) == 1:
            updated["status"] = "resolved"
            entry["result"] = "agreement_reached"
            entry["finding"] = (
                f"该组当前一致信任 {group['operative_trusted_chains'][0]}，可销单；"
                "本次办理使用的发行/观察记录已留存。")
        else:
            chains = group["operative_trusted_chains"] if group else None
            updated["status"] = "pending_fresh_evidence"
            entry["result"] = "still_disagreeing_or_stale"
            entry["finding"] = f"该组仍未形成单一有效意见（当前 {chains}），继续等待观测点补证。"
    else:
        rid = updated.get("retirement_id")
        ret = next((r for r in (domain["retirements"] if domain else [])
                    if r["id"] == rid), None)
        if ret is not None and ret.get("decision") in {"may_execute", "executed_verified"}:
            updated["status"] = "resolved"
            entry["result"] = ret["decision"]
            entry["finding"] = f"{rid} 已满足条件：{ret.get('status')}。"
        else:
            updated["status"] = "pending_fresh_evidence"
            missing = ret.get("missing_confirmations", []) if ret else []
            entry["result"] = ret.get("status") if ret else "retirement_not_found"
            entry["finding"] = "仍不能销单：" + "；".join(m["message"] for m in missing)
            updated["needed_confirmations"] = missing

    updated.setdefault("handling_log", []).append(entry)
    updated["latest_handling"] = entry
    return updated


def _retirement_lifecycle(env, corr_ids):
    rec = env["record"]
    status = _norm_status(rec)
    applied = _truthy(rec, "applied", "executed") or status in EXECUTED_STATUSES
    signed_off = (_truthy(rec, "signed_off", "signed", "approved_signoff")
                  or status in SIGNED_OFF_STATUSES
                  or isinstance(rec.get("signoff"), dict))
    reopened = bool(corr_ids) and signed_off and not applied
    if applied:
        lifecycle = "executed"
    elif reopened:
        lifecycle = "reopened"
    elif signed_off:
        lifecycle = "signed_off"
    else:
        lifecycle = "planned"
    return lifecycle, applied, signed_off, reopened


def _assess_retirement(env, zone, now, known_chains, issuances, observations,
                       handover, groups, corr_ids):
    rec = env["record"]
    old_chain = resolve_chain(rec.get("old_chain") or rec.get("from"), known_chains)
    lifecycle, applied, signed_off, reopened = _retirement_lifecycle(env, corr_ids)

    result = {
        "id": env["id"],
        "zone": zone,
        "old_chain": old_chain,
        "planned_at": rec.get("planned"),
        "lifecycle": lifecycle,
        "applied": applied,
        "fact_preserved": applied or None,
        "correction_ids": sorted(corr_ids) if reopened else [],
    }

    # 已执行退旧：事实保留，只给须补查状态，不回写/撤销原记录。
    if applied:
        executed_at = _first_present(rec, ("applied_at", "executed_at", "at"))
        result["executed_at"] = executed_at
        post = _post_execution_checks(executed_at, groups, observations, old_chain, now)
        result.update(post)
        fresh = all(g.get("currently_fresh") for g in post["post_execution_checks"]) \
            and bool(post["post_execution_checks"])
        any_historical = any(g.get("ok") for g in post["post_execution_checks"])
        if fresh:
            result["decision"] = "executed_verified"
        elif any_historical:
            result["decision"] = "executed_needs_fresh_recheck"
        else:
            result["decision"] = "executed_recheck_pending"
        result["recommended_action"] = (
            "保留已执行退旧的事实，不回滚工单；按补查清单取得各观测点退旧后的新链确认。"
        )
        return result

    # 仍在信任旧链且缓存有效的观测 -> 当前仍阻止退旧；所有给出的缓存边界
    # （含已过期的）都用于确定“需要多新的复核”。
    blocking_views = []
    cache_horizons = []
    indefinite_views = []
    for oenv in observations:
        view = _observation_view(oenv["record"], now)
        if not view.get("available", True):
            continue
        if view["chain"] != old_chain or not view["valid"]:
            continue
        if view["horizon"] is not None:
            cache_horizons.append(view["horizon"])
        if view["expired"]:
            continue
        if view["cache_active"]:
            blocking_views.append(oenv["id"])
        elif view["no_horizon"]:
            # 没有有效期字段却在当前给出旧信任：视为当前分歧，需重新确认。
            indefinite_views.append(oenv["id"])
            blocking_views.append(oenv["id"])

    # 上级区旧证明的保留期限同样约束最早退旧时刻；无论此刻是否已经过期，
    # 已发表记录给出的 keep_until 都是窗口边界的一部分。
    parent_horizons = []
    parent_ids = []
    horizon_parent_ids = []
    for ienv in issuances:
        if old_chain not in _chains_in(ienv["record"]):
            continue
        ptime = _pub_time(ienv["record"])
        if ptime is not None and now is not None and ptime > now:
            continue
        parent_ids.append(ienv["id"])
        horizon = _horizon(ienv["record"])
        if horizon is not None:
            parent_horizons.append(horizon)
            horizon_parent_ids.append(ienv["id"])

    finite = cache_horizons + parent_horizons
    window_boundary = max(finite) if finite else None
    # 仍在窗口内（now <= boundary）时必须等待；boundary 含当天/当分钟。
    in_window = (now is not None and window_boundary is not None
                 and now <= window_boundary)

    new_ready = handover.get("status") == "ready_to_complete"
    missing = []
    if not new_ready:
        missing.extend(handover.get("missing_confirmations", []))

    if in_window and (blocking_views or parent_horizons):
        status = "wait_cache_window"
        missing.append({
            "party": "observer",
            "message": f"观测点 {blocking_views} 仍在缓存有效期内信任 {old_chain}；"
                       f"上级区旧证明保留期限记录为 {horizon_parent_ids or '（未注明）'}。"
                       f"重叠窗口边界为 {window_boundary}，最早在 as_of>{window_boundary} "
                       f"并取得新鲜复核后再办理 {env['id']}。",
            "evidence_ids": blocking_views + parent_ids,
        })
        decision = "must_wait"
    elif indefinite_views:
        status = "wait_current_disagreement"
        window_boundary = None
        missing.append({
            "party": "observer",
            "message": f"观测点 {indefinite_views} 当前仍信任 {old_chain} 且未给缓存到期时刻，"
                       "必须先重新观测确认，不能退旧。",
            "evidence_ids": indefinite_views,
        })
        decision = "must_wait"
    else:
        # 缓存窗口已过（或本就没有旧缓存）：必须有窗口结束之后的新鲜新链观察，
        # 不能用窗口前/已过期的观察替代。
        post_obs = []
        target_chain = None
        for plan in handover.get("plans", []):
            target_chain = plan.get("target_chain")
        for oenv in observations:
            view = _observation_view(oenv["record"], now)
            if not view.get("available", True):
                continue
            if not view["valid"]:
                continue
            if view["expired"]:
                continue
            if target_chain and view["chain"] != target_chain:
                continue
            witnessed = view["witnessed_at"]
            if window_boundary is not None and isinstance(witnessed, (int, float)) \
                    and witnessed <= window_boundary:
                continue
            post_obs.append(oenv["id"])
        if window_boundary is not None and not post_obs:
            status = "wait_fresh_reobservation"
            missing.append({
                "party": "observer",
                "message": (f"旧缓存/证明窗口已结束（边界 {window_boundary}），但缺少边界之后"
                            "对新链的新鲜观察确认；窗口前或已过期的观察不能替代。"),
            })
            decision = "must_wait"
        elif not new_ready:
            status = "wait_new_chain_evidence"
            decision = "must_wait"
        else:
            status = "clear_to_retire"
            decision = "may_execute"

    result.update({
        "decision": decision,
        "status": status,
        "wait_until": window_boundary,
        "blocking_observation_ids": sorted(set(blocking_views)),
        "parent_evidence_ids": parent_ids,
        "missing_confirmations": missing,
    })
    if reopened:
        result["reopen_note"] = (
            f"签退后的证据出现新更正 {sorted(corr_ids)}，仅重开本区域 {zone} 的退旧申请 "
            f"{env['id']}，其他区域的签退结论不受影响。"
        )
    if decision == "must_wait" and status in {"wait_cache_window", "wait_fresh_reobservation",
                                             "wait_current_disagreement"}:
        ticket_pub_ids = list(parent_ids)
        ticket_obs_ids = sorted(set(blocking_views))
        ticket_by_id = {e["id"]: e for e in issuances + observations}
        recheck_record = {
            "handled_at": now,
            "action": "open_reobservation_request",
            "disposition": status,
            "finding": {
                "wait_cache_window": "旧缓存/证明仍在有效期，退旧条件不满足；派单等待窗口结束后的新鲜复核。",
                "wait_fresh_reobservation": "窗口虽已结束，但缺少边界之后的新鲜新链观察；派单补证。",
                "wait_current_disagreement": "仍有观测点当前信任旧链且无到期边界；派单重新观测。",
            }.get(status, "退旧条件暂不满足，派单补证。"),
            "used_publication_ids": ticket_pub_ids,
            "used_observation_ids": ticket_obs_ids,
            "evidence_snapshot": {
                "publications": _snapshot(ticket_pub_ids, ticket_by_id),
                "observations": _snapshot(ticket_obs_ids, ticket_by_id),
            },
            "external_lookup_performed": False,
        }
        result["recheck_ticket"] = {
            "id": f"ticket-recheck-{_slug(zone)}-{_slug(env['id'])}",
            "kind": "post_retirement_recheck" if applied else "pre_retirement_reobservation",
            "zone": zone,
            "retirement_id": env["id"],
            "opened_at": now,
            "status": "pending_fresh_evidence",
            "wait_until": window_boundary,
            "needed_confirmations": missing,
            "used_publication_ids": ticket_pub_ids,
            "used_observation_ids": ticket_obs_ids,
            "evidence_snapshot": recheck_record["evidence_snapshot"],
            "handling_log": [recheck_record],
            "external_lookup_performed": False,
        }
    result["recommended_action"] = (
        "暂不执行退旧，维持旧证明与双链重叠至窗口结束并取得新鲜复核。"
        if decision == "must_wait" else
        "交叉证据已闭环，可由交接负责人执行退旧。"
    )
    return result


def _post_execution_checks(executed_at, groups, observations, old_chain, now):
    """已执行退旧：逐组检查执行后是否已有新链有效观察，以及该复核当前是否仍新鲜。"""
    missing = []
    group_status = []
    if not groups:
        missing.append({
            "party": "observer",
            "message": f"退旧已于 {executed_at} 执行，但本地资料没有任何观测记录；"
                       "必须补查各观测点对接替链的验证状态。",
        })
    for group in groups:
        post_views, stale_post_views = [], []
        for view in group["views"]:
            if not view["valid"]:
                continue
            witnessed = view["witnessed_at"]
            if executed_at is not None and isinstance(witnessed, (int, float)) \
                    and isinstance(executed_at, (int, float)) and witnessed < executed_at:
                continue
            if view["chain"] == old_chain:
                continue
            if view["expired"]:
                stale_post_views.append(view["id"])
            else:
                post_views.append(view["id"])
        confirmed_at_execution = bool(post_views or stale_post_views)
        currently_fresh = bool(post_views)
        ok = confirmed_at_execution
        group_status.append({
            "group": group["group"],
            "ok": ok,
            "currently_fresh": currently_fresh,
            "post_execution_new_chain_ids": post_views,
            "expired_post_execution_ids": stale_post_views,
        })
        if not confirmed_at_execution:
            missing.append({
                "party": "observer",
                "message": f"观测组 {group['group']} 缺少退旧执行时刻 {executed_at} 之后"
                           "对接替链的有效复核，须立即补查。",
            })
        elif not currently_fresh:
            missing.append({
                "party": "observer",
                "message": f"观测组 {group['group']} 虽有退旧后复核 {stale_post_views}，"
                           "但该观察/缓存此刻已过期，须再次补查当前状态。",
            })
    return {"post_execution_checks": group_status, "missing_confirmations": missing}


def _assess_rollback(zone, retirements, issuances, observations, now, known_chains):
    """旧链回退当前是否仍有交叉证据支撑；supported_until 取各证据有限有效期的最小值。"""
    candidates = sorted({r.get("old_chain") for r in retirements if r.get("old_chain")}
                        | {c for c in known_chains if "old" in str(c).lower()})
    outcomes = []
    for old_chain in candidates:
        parent_ids, parent_horizons = [], []
        for ienv in issuances:
            if old_chain not in _chains_in(ienv["record"]):
                continue
            ptime = _pub_time(ienv["record"])
            if ptime is not None and now is not None and ptime > now:
                continue
            horizon = _horizon(ienv["record"])
            if horizon is not None and _within(now, horizon) is False:
                continue
            parent_ids.append(ienv["id"])
            if horizon is not None:
                parent_horizons.append(horizon)

        obs_ids, obs_horizons = [], []
        for oenv in observations:
            view = _observation_view(oenv["record"], now)
            if not view.get("available", True):
                continue
            if view["chain"] != old_chain or not view["valid"]:
                continue
            if view["expired"]:
                continue
            obs_ids.append(oenv["id"])
            if view["horizon"] is not None:
                obs_horizons.append(view["horizon"])

        retired = any(r.get("applied") and r.get("old_chain") == old_chain
                      for r in retirements)
        finite = parent_horizons + obs_horizons
        supported_until = min(finite) if finite else None
        safe = bool(parent_ids and obs_ids) and not retired
        outcomes.append({
            "to_chain": old_chain,
            "safe_now": safe,
            "blocked_by_executed_retirement": retired,
            "supported_until": supported_until if safe else None,
            "parent_evidence_ids": parent_ids,
            "observation_ids": obs_ids,
            "status": ("safe_with_overlap_window" if safe else
                       "unavailable_old_chain_retired" if retired else
                       "not_evidenced"),
            "note": (f"回退 {old_chain} 当前仍安全，交叉证据有效期至 {supported_until}（含），"
                     "之后需上级区/观测点新证据才能继续主张可回退。" if safe else None),
        })
    if not outcomes:
        return {"status": "not_assessed", "options": []}
    safe_opts = [o for o in outcomes if o["safe_now"]]
    primary = safe_opts[0] if safe_opts else outcomes[0]
    result = dict(primary)
    result["options"] = outcomes
    result["status"] = ("safe_now" if safe_opts else
                        "old_chain_retired" if any(o["blocked_by_executed_retirement"]
                                                   for o in outcomes)
                        else "not_evidenced")
    return result


def _recommended_actions(domain):
    actions = []
    h = domain["handover"]
    if h.get("status") == "ready_to_complete":
        ids = [c["evidence_ids"] for p in h.get("plans", []) for c in p["checks"]
               if c["name"] == "registry_move_approved"]
        flat = [i for group in ids for i in group]
        actions.append(f"交叉证据闭环，可由交接负责人确认 {domain['zone']} 交接完成"
                       + (f"（登记 {flat[0]}）。" if flat else "。"))
    elif h.get("status") == "waiting_confirmation":
        actions.append("交接尚不能确认完成："
                       + "；".join(m["message"] for m in h["missing_confirmations"]))

    for r in domain.get("retirements", []):
        actions.append(f"{r['id']}：{r['recommended_action']}")

    if any(g["disagreement"] for g in domain.get("observation_groups", [])):
        t = next((t for t in domain.get("_tickets", [])
                  if t["kind"] == "observation_disagreement"), None)
        if t:
            actions.append(f"派发补证单 {t['id']}，并保存当时使用的发行/观察快照。")
    if not actions:
        actions.append("无需动作。")
    actions.append("全程保持 DNSSEC 验证开启；不要以关闭验证作为处置手段。")
    return actions


def _domain_decision(domain):
    h = domain["handover"].get("status")
    rets = domain.get("retirements", [])
    if h == "ready_to_complete" and any(r.get("decision") == "must_wait" for r in rets):
        return "complete_new_handover_hold_old_retirement"
    if h == "ready_to_complete" and all(r.get("decision") == "may_execute" for r in rets) and rets:
        return "complete_handover_and_retire_old"
    if h == "waiting_confirmation":
        return "wait_for_cross_evidence"
    return h or "review"


def _build_report(sources, now, records_dir, domains, tickets, corrections):
    ready, waiting, rollback_safe, unaffected, executed = [], [], [], [], []
    for d in domains:
        z = d["zone"]
        if d["participation"] == "unaffected":
            unaffected.append(z)
            continue
        if d["handover"].get("status") == "ready_to_complete":
            ready.append({
                "zone": z,
                "decision": d["decision"],
                "plans": [p.get("plan_id") for p in d["handover"].get("plans", [])],
            })
        elif d["handover"].get("status") in {"waiting_confirmation", "no_move_plan"}:
            waiting.append({
                "zone": z,
                "subject": "handover",
                "status": d["handover"].get("status"),
                "wait_until": None,
                "missing_confirmations": d["handover"].get("missing_confirmations", []),
            })
        for r in d.get("retirements", []):
            if r.get("decision") == "must_wait":
                waiting.append({
                    "zone": z, "subject": r["id"], "status": r.get("status"),
                    "wait_until": r.get("wait_until"),
                    "missing_confirmations": r.get("missing_confirmations", []),
                })
            if r.get("lifecycle") == "executed":
                executed.append({"zone": z, "id": r["id"], "decision": r.get("decision")})
        rb = d.get("rollback", {})
        if rb.get("status") == "safe_now" or rb.get("safe_now"):
            rollback_safe.append({
                "zone": z, "to": rb.get("to_chain"),
                "until": rb.get("supported_until"),
                "evidence_ids": (rb.get("parent_evidence_ids", [])
                                 + rb.get("observation_ids", [])),
            })
        elif any(o.get("safe_now") for o in rb.get("options", [])):
            opt = next(o for o in rb["options"] if o["safe_now"])
            rollback_safe.append({
                "zone": z, "to": opt["to_chain"], "until": opt["supported_until"],
                "evidence_ids": opt["parent_evidence_ids"] + opt["observation_ids"],
            })

    return {
        "report": "dnssec-handover-audit",
        "language": "zh-CN",
        "records_dir": str(records_dir) if records_dir is not None else None,
        "as_of": now,
        "mode": "offline_read_only",
        "external_resolution_performed": False,
        "sources": {name: len(rows) for name, rows in sorted(sources.items())},
        "validation_policy": {
            "keep_dnssec_validation_enabled": True,
            "disable_validation_recommended": False,
            "guidance": "证据不足时等待相关方确认或派单补证，并维持双链重叠；"
                        "不得建议关闭验证。",
        },
        "summary": {
            "ready_to_complete": ready,
            "waiting": waiting,
            "rollback_safe": rollback_safe,
            "unaffected": unaffected,
            "executed_retirements": executed,
            "open_tickets": len([t for t in tickets if t.get("status")
                                 and t["status"].startswith("pending")]),
            "corrections": corrections,
        },
        "domains": domains,
        "tickets": tickets,
    }


# ---------------------------------------------------------------------------
# 产物写出与 Markdown 渲染
# ---------------------------------------------------------------------------

def write_artifacts(report, outdir):
    out = Path(outdir)
    tickets_dir = out / "tickets"
    tickets_dir.mkdir(parents=True, exist_ok=True)
    report_path = out / "audit-report.json"
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                           encoding="utf-8")
    ledger = []
    for ticket in report.get("tickets", []):
        path = tickets_dir / f"{ticket['id']}.json"
        path.write_text(json.dumps(ticket, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
        ledger.append({"id": ticket["id"], "kind": ticket["kind"], "zone": ticket["zone"],
                       "status": ticket["status"], "file": str(path.relative_to(out))})
    (out / "ticket-ledger.json").write_text(
        json.dumps(ledger, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {"report": str(report_path), "tickets": [item["file"] for item in ledger]}


def render_markdown(report):
    lines = []
    add = lines.append
    add("# DNSSEC 交接与退旧逐域核查报告（离线合成资料）")
    add("")
    add(f"- 资料目录：`{report['records_dir']}`")
    add(f"- 审核时刻 as_of：`{report['as_of']}`（相对分钟；未显式指定时由记录时点推断）")
    add("- 模式：离线、只读分析；`external_resolution_performed = false`，"
        "未连接任何外部解析服务，未修改 `records/` 原始资料。")
    vp = report["validation_policy"]
    add(f"- 验证立场：保持 DNSSEC 验证开启=是，"
        f"建议关闭验证={'是' if vp['disable_validation_recommended'] else '否'}。")
    add("")

    s = report["summary"]
    add("## 一、结论摘要（交接负责人视图）")
    add("")
    add("### 可以完成交接的域")
    if s["ready_to_complete"]:
        for item in s["ready_to_complete"]:
            add(f"- **{item['zone']}** —— 新链的登记、上级区发表、维护方签署、"
                f"独立观察四类交叉证据齐备（决定码 `{item['decision']}`）。")
    else:
        add("- （无）")
    add("")
    add("> 口径说明：这里的“可完成”指**新维护方/新链接管**已经交叉证实；"
        "若把“完成”定义为“含退旧的整单关闭”，则该域仍随下面的退旧项一起等待——"
        "两种口径下，旧资料此刻都不得退掉。")
    add("")
    add("### 必须等待的事项")
    if s["waiting"]:
        for item in s["waiting"]:
            until = f"，最早窗口边界 `{item['wait_until']}`" if item["wait_until"] is not None else ""
            add(f"- **{item['zone']} / `{item['subject']}`**：`{item['status']}`{until}。")
            for m in item["missing_confirmations"]:
                add(f"  - 缺少【{PARTY_LABELS.get(m['party'], m['party'])}】确认：{m['message']}")
    else:
        add("- （无）")
    add("")
    add("### 当前仍安全的回退")
    if s["rollback_safe"]:
        for item in s["rollback_safe"]:
            until = f"`{item['until']}`（含）之前" if item["until"] is not None else "有效期未注明"
            add(f"- **{item['zone']}** 回退到 `{item['to']}` 在 {until}仍有交叉证据支撑；"
                f"证据：{', '.join('`'+i+'`' for i in item['evidence_ids'])}。")
    else:
        add("- （无已证实安全的回退路径）")
    add("")
    add("### 不参与 / 不受影响的子区")
    if s["unaffected"]:
        for z in s["unaffected"]:
            add(f"- **{z}**：保持现状，不进入本次任何调整，不发生回退。")
    else:
        add("- （无）")
    add("")
    if s["executed_retirements"]:
        add("### 已执行退旧（事实保留，须补查）")
        for item in s["executed_retirements"]:
            add(f"- **{item['zone']} / `{item['id']}`**：`{item['decision']}`；原执行事实保留，"
                "不得当作未发生，按域内补查清单跟进。")
        add("")
    if s["corrections"]:
        add("### 证据更正与重开范围")
        for c in s["corrections"]:
            add(f"- 更正 `{c['id']}` 仅影响 {', '.join('**'+z+'**' for z in c['affected_zones'])}；"
                "仅重开这些区域内已签退未执行的申请。")
        add("")

    add("## 二、逐域核查明细")
    for d in report["domains"]:
        add("")
        add(f"### {d['zone']}  ·  `{d['decision']}`")
        add("")
        add(f"- 参与方式：`{d['participation']}`")
        if d["plans"]:
            for p in d["plans"]:
                who = f"，负责方 `{p['operator']}`" if p["operator"] else "，登记未具名负责方（建议补登，不影响技术证据判定）"
                add(f"- 登记 `{p['id']}`：{p['from'] or '—'} → {p['to'] or '—'}，"
                    f"状态 `{p['phase']}`{who}")
        h = d["handover"]
        add(f"- 交接核查状态：`{h.get('status')}`")
        if h.get("checks"):
            add("")
            add("  | 交叉证据项 | 责任方 | 结论 | 证据记录 |")
            add("  | --- | --- | --- | --- |")
            for c in h["checks"]:
                ids = ", ".join(f"`{i}`" for i in c.get("evidence_ids", [])) or "—"
                mark = "满足" if c["ok"] else "缺失/未发表"
                add(f"  | {c['name']} | {PARTY_LABELS.get(c['party'], c['party'])} "
                    f"| {mark} | {ids} |")
        for m in h.get("missing_confirmations", []):
            add(f"  - 待补【{PARTY_LABELS.get(m['party'], m['party'])}】：{m['message']}")

        if d.get("observation_groups"):
            add("")
            add("- 观测分组：")
            for g in d["observation_groups"]:
                flag = "，**存在不同意见**" if g["disagreement"] else ""
                add(f"  - 组 `{g['group']}`：当前有效信任链 "
                    f"{g['operative_trusted_chains'] or '（无未过期正向意见）'}{flag}")
                for v in g["views"]:
                    tags = []
                    if v["cache_active"]:
                        tags.append(f"缓存有效至 {v['horizon']}")
                    if v["expired"]:
                        tags.append("观察/缓存已过期")
                    if v["received_at"] is not None and v["witnessed_at"] != v["received_at"]:
                        tags.append(f"发生于 {v['witnessed_at']}，送达于 {v['received_at']}"
                                    "（按发生时刻判定）")
                    add(f"    - `{v['id']}`：信任 `{v['chain']}`，valid={v['valid']}"
                        + (f"，{'；'.join(tags)}" if tags else ""))

        if d.get("retirements"):
            add("")
            add("- 退旧申请：")
            for r in d["retirements"]:
                add(f"  - `{r['id']}`（旧链 `{r['old_chain']}`）：生命周期 `{r['lifecycle']}`，"
                    f"决定 `{r['decision']}` / `{r.get('status', '—')}`"
                    + (f"，等待边界 `{r['wait_until']}`" if r.get("wait_until") is not None else ""))
                if r.get("reopen_note"):
                    add(f"    - {r['reopen_note']}")
                if r.get("fact_preserved"):
                    add("    - 已执行事实保留在原始资料中，审核不回写、不撤销。")
                for m in r.get("missing_confirmations", []):
                    add(f"    - 待补【{PARTY_LABELS.get(m['party'], m['party'])}】：{m['message']}")
                for pc in r.get("post_execution_checks", []):
                    add(f"    - 补查组 `{pc['group']}`："
                        + ("已取得退旧后新链确认 "
                           + ", ".join(f"`{i}`" for i in pc["post_execution_new_chain_ids"])
                           if pc["ok"] else "**尚未取得**退旧后新链确认"))

        rb = d.get("rollback", {})
        if rb.get("status") not in (None, "not_assessed_no_change_planned"):
            add("")
            if rb.get("safe_now"):
                add(f"- 回退判断：`safe_now`，目标 `{rb.get('to_chain')}`，"
                    f"交叉证据有效期至 `{rb.get('supported_until')}`（含）。{rb.get('note') or ''}")
            else:
                add(f"- 回退判断：`{rb.get('status')}` —— 当前没有完整交叉证据支持安全回退。")

        boundaries = [r.get("wait_until") for r in d.get("retirements", [])
                      if r.get("wait_until") is not None and r.get("decision") == "must_wait"]
        if boundaries:
            b = max(boundaries)
            add("")
            add(f"- 时间窗推演（边界 `{b}`，含边界当刻；当前 as_of=`{report['as_of']}`）：")
            add(f"  - as_of ≤ {b}：旧证明/旧缓存仍有效 → 退旧必须等待；回退旧链仍安全（至 {b}）。")
            add(f"  - as_of > {b} 但缺少 {b} 之后的新链新鲜观察：仍不得退旧"
                "（窗口前/已过期观察不能替代），回退也不再有完整证据。")
            add(f"  - as_of > {b} 且取得新链有效新观察：退旧单才可执行；此后旧链回退不再有证据。")

        add("")
        add("- 建议动作：")
        for a in d.get("actions", []):
            add(f"  - {a}")

    add("")
    add("## 三、派单补证与办理留痕")
    if report.get("tickets"):
        for t in report["tickets"]:
            add("")
            add(f"### `{t['id']}`  ·  {t['kind']}  ·  状态 `{t['status']}`")
            add(f"- 区域：**{t['zone']}**")
            if t.get("group"):
                add(f"- 观测组：`{t['group']}`；当前不同意见链：{t['operative_chains']}")
            if t.get("wait_until") is not None:
                add(f"- 补证窗口：as_of > `{t['wait_until']}` 后重新观测")
            handling0 = t.get("handling_log", [{}])[0]
            if handling0.get("finding"):
                add(f"- 办理意见：{handling0['finding']}")
            if t.get("needed_confirmations"):
                for m in t["needed_confirmations"]:
                    add(f"- 待补【{PARTY_LABELS.get(m.get('party'), m.get('party'))}】："
                        f"{m.get('message', '')}")
            pub_ids = t.get("used_publication_ids", [])
            obs_ids = t.get("used_observation_ids", [])
            if pub_ids:
                add("- 当时使用的发行/颁布记录："
                    + ", ".join(f"`{i}`" for i in pub_ids))
            if obs_ids:
                add("- 当时使用的观察记录："
                    + ", ".join(f"`{i}`" for i in obs_ids))
            add(f"- 留痕：`audit_out/tickets/{t['id']}.json`"
                + (f"（含 {len(t.get('handling_log', []))} 次办理记录与完整证据快照）"
                   if t.get("handling_log") else ""))
    else:
        add("")
        add("本批状态没有需要派单的同组分歧。")
    add("")
    add("## 四、本批未出现情形的处置规则")
    add("")
    corrections = report["summary"].get("corrections", [])
    executed = report["summary"].get("executed_retirements", [])
    add(f"- **证据更正 / 重开**：引擎只把更正记录解析到其引用证据所属区域"
        f"（本批更正记录 {len(corrections)} 条）。已签退、未执行的退旧单遇更正时仅重开"
        "受影响区域，其他区域的签退结论保持不变。")
    add(f"- **已执行退旧**：本批已执行退旧单 {len(executed)} 张。若出现 `applied=true`，"
        "已执行事实原样保留、不回写记录，只给出 `executed_recheck_pending` / "
        "`executed_needs_fresh_recheck` / `executed_verified` 的逐组补查状态。")
    add("- **计划与已发表分离**：handover 的 `phase=approved` 仍属登记/计划；"
        "只有上级区 `published_at`/`at ≤ as_of` 的授权、维护方 `first_seen ≤ as_of` "
        "的签署范围才算已发表证据。")
    add("- **观察时刻与缓存**：世界状态只按 `observed`/`at` 判断，`received` 仅是送达时刻；"
        "`cache_until`/`keep_until` 之内旧结论仍在生效，过期观察不得充当新鲜确认。")
    add("- **子区独立**：每个区域独立计算证据、等待边界、回退窗口与工单；"
        "`unaffected` 子区不产生任何变更动作。")
    add("- **验证立场**：关键事实不足时写明缺哪一方（权威管理人 / 上级区 / 新维护方 / "
        "观测点）确认，建议等待、双链重叠或派单补证，绝不建议关闭 DNSSEC 验证。")
    add("- **跨批办理**：新一批本地资料送达后，可用 `audit.handle_ticket(ticket, sources, now)` "
        "离线复核销单；每次办理使用的发行/观察 id 与完整记录快照追加进 `handling_log`，"
        "派单时的原始快照保留不覆盖。")
    add("")
    add("## 五、复核方式")
    add("")
    add("```sh")
    add("python3 -m unittest -v")
    add("python3 audit.py --records records            # JSON 报告")
    add("python3 audit.py --records records --md       # 本 Markdown")
    add("python3 audit.py --records records --write audit_out")
    add("```")
    add("")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# 目录入口与 CLI
# ---------------------------------------------------------------------------

def audit_directory(directory, now=None):
    sources = load_sources(Path(directory))
    return run_audit(sources, now=now, records_dir=Path(directory))


def audit_handover(sources=None, *, directory=None, now=None):
    """领域自然入口：可传 load_sources 的 dict，或用 directory 指定资料目录。"""
    if directory is not None:
        return audit_directory(directory, now=now)
    if isinstance(sources, (str, Path)):
        return audit_directory(sources, now=now)
    if sources is None:
        sources = load_sources(Path(__file__).with_name("records"))
    return run_audit(sources, now=now)


# 常见命名别名，便于作为库入口调用。
build_report = run_audit
generate_report = run_audit
evaluate = run_audit


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--records", type=Path, default=Path(__file__).with_name("records"),
                        help="与 records_view 相同结构的资料目录")
    parser.add_argument("--at", type=int, default=None,
                        help="审核时刻（相对分钟）；缺省由记录时点推断")
    parser.add_argument("--md", action="store_true", help="输出中文 Markdown 报告")
    parser.add_argument("--write", type=Path, default=None,
                        help="把 audit-report.json 与派单留痕写入该新目录（不触碰 records）")
    args = parser.parse_args(argv)
    report = audit_directory(args.records, now=args.at)
    if args.write is not None:
        write_artifacts(report, args.write)
    if args.md:
        print(render_markdown(report))
    else:
        print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
