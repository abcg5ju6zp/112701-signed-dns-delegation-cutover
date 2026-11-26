"""DNSSEC 交接审核规则测试，包含实际登记材料与合成变体。"""
import copy
import json
from pathlib import Path
import tempfile
import unittest

import audit
from records_view import load_sources

ROOT = Path(__file__).parent
RECORDS = ROOT / "records"


def actual_sources():
    return load_sources(RECORDS)


def actual_report(now=None):
    return audit.run_audit(actual_sources(), now=now, records_dir=RECORDS)


def write_fixture(directory, sources):
    directory = Path(directory)
    for name, rows in sources.items():
        (directory / f"{name}.json").write_text(
            json.dumps(rows, ensure_ascii=False), encoding="utf-8")


def base_sources():
    return copy.deepcopy(actual_sources())


def report_in_tmp(sources, now=None):
    with tempfile.TemporaryDirectory() as directory:
        write_fixture(directory, sources)
        return audit.audit_directory(directory, now=now)


def domain(report, zone):
    return next(d for d in report["domains"] if d["zone"] == zone)


def only_record(sources, source, ident):
    return next(r for r in sources[source] if r["id"] == ident)


class ActualRecordsTests(unittest.TestCase):
    def setUp(self):
        self.report = actual_report()

    def test_clock_inferred_from_latest_fact_not_horizon(self):
        # 62 来自 view-b.received（资料送达），大于所有 observed/published/planned，
        # 但小于 keep_until/cache_until=70。
        self.assertEqual(self.report["as_of"], 62)

    def test_new_chain_handover_is_ready_to_complete(self):
        summary = self.report["summary"]
        self.assertEqual([i["zone"] for i in summary["ready_to_complete"]],
                         ["river.example.test"])
        d = domain(self.report, "river.example.test")
        self.assertEqual(d["handover"]["status"], "ready_to_complete")
        check_names = {c["name"]: c for c in d["handover"]["checks"]}
        self.assertTrue(all(c["ok"] for c in check_names.values()))
        self.assertEqual(check_names["parent_authorization_published"]["evidence_ids"],
                         ["parent-update"])
        self.assertEqual(check_names["new_chain_served_and_signed"]["evidence_ids"],
                         ["new-served"])
        self.assertEqual(
            check_names["independent_validation_of_new_chain"]["evidence_ids"], ["view-a"])

    def test_plan_approval_is_not_treated_as_publication(self):
        # move-1 即使 approved，也不能单独满足上级区发表检查。
        sources = base_sources()
        sources["dns_state"] = [r for r in sources["dns_state"]
                                if r["id"] != "parent-update"]
        report = audit.run_audit(sources, now=62)
        h = domain(report, "river.example.test")["handover"]
        self.assertEqual(h["status"], "waiting_confirmation")
        parties = {m["party"] for m in h["missing_confirmations"]}
        self.assertIn("parent", parties)

    def test_retirement_must_wait_for_cache_window(self):
        d = domain(self.report, "river.example.test")
        ret = d["retirements"][0]
        self.assertEqual(ret["id"], "retire-1")
        self.assertEqual(ret["lifecycle"], "planned")
        self.assertFalse(ret["applied"])
        self.assertEqual(ret["decision"], "must_wait")
        self.assertEqual(ret["status"], "wait_cache_window")
        self.assertEqual(ret["wait_until"], 70)
        self.assertEqual(ret["blocking_observation_ids"], ["view-b"])

    def test_observed_time_not_received_time_drives_world_view(self):
        group = domain(self.report, "river.example.test")["observation_groups"][0]
        view_b = next(v for v in group["views"] if v["id"] == "view-b")
        self.assertEqual(view_b["witnessed_at"], 49)
        self.assertEqual(view_b["received_at"], 62)
        self.assertTrue(view_b["cache_active"])
        self.assertFalse(view_b["expired"])

    def test_rollback_to_old_remains_safe_until_70(self):
        rb = self.report["summary"]["rollback_safe"]
        self.assertEqual(len(rb), 1)
        self.assertEqual(rb[0]["zone"], "river.example.test")
        self.assertEqual(rb[0]["to"], "chain-old")
        self.assertEqual(rb[0]["until"], 70)
        self.assertIn("view-b", rb[0]["evidence_ids"])
        self.assertIn("parent-old", rb[0]["evidence_ids"])

    def test_after_window_without_fresh_observation_still_waits(self):
        report = actual_report(now=71)
        d = domain(report, "river.example.test")
        ret = d["retirements"][0]
        self.assertEqual(ret["status"], "wait_fresh_reobservation")
        self.assertEqual(ret["wait_until"], 70)
        self.assertEqual(ret["decision"], "must_wait")
        # view-b 缓存过期后，旧链回退不再有完整证据。
        self.assertFalse(d["rollback"]["safe_now"])
        self.assertEqual(d["rollback"]["status"], "not_evidenced")

    def test_fresh_post_window_observation_clears_retirement(self):
        sources = base_sources()
        sources["validation"].append({
            "id": "view-c", "zone": "river.example.test", "observed": 72,
            "trusted": "chain-new", "state": "valid"})
        report = audit.run_audit(sources, now=73)
        ret = domain(report, "river.example.test")["retirements"][0]
        self.assertEqual(ret["decision"], "may_execute")
        self.assertEqual(ret["status"], "clear_to_retire")

    def test_unaffected_subzone_is_isolated(self):
        self.assertEqual(self.report["summary"]["unaffected"], ["park.example.test"])
        park = domain(self.report, "park.example.test")
        self.assertEqual(park["decision"], "unaffected_keep_current")
        self.assertEqual(park["retirements"], [])
        self.assertEqual(park["observation_groups"], [])
        self.assertFalse([t for t in self.report["tickets"]
                          if t["zone"] == "park.example.test"])
        # 全园报告中除 park 自己的不受影响说明外，不应出现针对它的动作/等待项。
        self.assertEqual([w for w in self.report["summary"]["waiting"]
                          if w["zone"] == "park.example.test"], [])

    def test_disagreement_ticket_carries_evidence_snapshot(self):
        tickets = [t for t in self.report["tickets"]
                   if t["kind"] == "observation_disagreement"]
        self.assertEqual(len(tickets), 1)
        ticket = tickets[0]
        self.assertEqual(ticket["zone"], "river.example.test")
        self.assertEqual(ticket["status"], "pending_fresh_evidence")
        self.assertEqual(set(ticket["used_publication_ids"]),
                         {"parent-old", "parent-update", "new-served"})
        self.assertEqual(set(ticket["used_observation_ids"]), {"view-a", "view-b"})
        pub_snapshot_ids = {r["id"] for r in
                            ticket["evidence_snapshot"]["publications"]}
        obs_snapshot_ids = {r["id"] for r in
                            ticket["evidence_snapshot"]["observations"]}
        self.assertEqual(pub_snapshot_ids,
                         {"parent-old", "parent-update", "new-served"})
        self.assertEqual(obs_snapshot_ids, {"view-a", "view-b"})
        self.assertEqual(len(ticket["handling_log"]), 1)
        self.assertFalse(ticket["handling_log"][0]["external_lookup_performed"])
        self.assertIn("view-b", ticket["cache_lag_explained_ids"])

    def test_no_disable_validation_advice(self):
        self.assertTrue(
            self.report["validation_policy"]["keep_dnssec_validation_enabled"])
        self.assertFalse(
            self.report["validation_policy"]["disable_validation_recommended"])
        blob = json.dumps(self.report, ensure_ascii=False)
        # 任何建议动作都不得把“关闭验证”作为方案。
        for d in self.report["domains"]:
            for action in d["actions"]:
                self.assertNotIn("建议关闭", action)
                self.assertNotIn("disable validation", action.lower())
        self.assertIn("不要以关闭验证", blob)

    def test_report_is_json_serializable_and_offline_flagged(self):
        text = json.dumps(self.report, ensure_ascii=False)
        self.assertIn("offline_read_only", text)
        self.assertFalse(self.report["external_resolution_performed"])


class MissingConfirmationTests(unittest.TestCase):
    def test_future_parent_publication_names_parent_party(self):
        sources = base_sources()
        only_record(sources, "dns_state", "parent-update")["published_at"] = 80
        report = audit.run_audit(sources, now=62)
        h = domain(report, "river.example.test")["handover"]
        self.assertEqual(h["status"], "waiting_confirmation")
        missing = {(m["party"]) for m in h["missing_confirmations"]}
        self.assertIn("parent", missing)

    def test_missing_every_external_party_named(self):
        sources = {
            "handover": [{"id": "m", "scope": ["z.test"], "from": "old",
                          "to": "new", "phase": "approved"}],
            "dns_state": [],
            "validation": [],
        }
        report = audit.run_audit(sources, now=10)
        h = domain(report, "z.test")["handover"]
        parties = {m["party"] for m in h["missing_confirmations"]}
        self.assertEqual(parties, {"parent", "operator_new", "observer"})

    def test_unapproved_plan_names_authority(self):
        sources = {
            "handover": [{"id": "m", "scope": ["z.test"], "from": "old",
                          "to": "new", "phase": "planned"}],
            "dns_state": [{
                "id": "p", "zone": "z.test",
                "authorized_chains": ["chain-new"], "published_at": 1}],
            "validation": [
                {"id": "s", "zone": "z.test", "served": ["chain-new"], "first_seen": 1},
                {"id": "v", "zone": "z.test", "observed": 2,
                 "trusted": "chain-new", "state": "valid"}],
        }
        # 注意：served 记录放在 validation 来源也应按字段识别。
        report = audit.run_audit(sources, now=3)
        h = domain(report, "z.test")["handover"]
        self.assertFalse(next(c for c in h["checks"]
                              if c["name"] == "registry_move_approved")["ok"])
        self.assertIn("authority", {m["party"] for m in h["missing_confirmations"]})


class CorrectionAndLifecycleTests(unittest.TestCase):
    def _two_zone_sources(self):
        sources = base_sources()
        # 第二个区域 beta：同样具备新链闭环与一张已签退退旧单。
        sources["handover"].append({
            "id": "move-beta", "scope": ["beta.example.test"],
            "from": "old", "to": "new", "phase": "approved"})
        sources["dns_state"].extend([
            {"id": "beta-parent", "zone": "beta.example.test",
             "authorized_chains": ["chain-old", "chain-new"], "published_at": 5},
            {"id": "beta-served", "zone": "beta.example.test",
             "served": ["chain-new"], "first_seen": 4},
        ])
        sources["validation"].extend([
            {"id": "beta-view", "zone": "beta.example.test", "observed": 8,
             "trusted": "chain-new", "state": "valid"},
            {"id": "retire-beta", "zone": "beta.example.test",
             "old_chain": "chain-old", "planned": 9, "applied": False,
             "signed_off": True},
        ])
        only_record(sources, "validation", "retire-1")["signed_off"] = True
        return sources

    def test_correction_reopens_only_affected_zone(self):
        sources = self._two_zone_sources()
        sources["validation"].append({
            "id": "corr-river", "zone": "river.example.test",
            "corrects": "view-a", "at": 64,
            "replacement": "view-a2"})
        report = audit.run_audit(sources, now=65)
        river_ret = domain(report, "river.example.test")["retirements"][0]
        beta_ret = next(r for r in domain(report, "beta.example.test")["retirements"]
                         if r["id"] == "retire-beta")
        self.assertEqual(river_ret["lifecycle"], "reopened")
        self.assertEqual(river_ret["correction_ids"], ["corr-river"])
        self.assertEqual(beta_ret["lifecycle"], "signed_off")
        self.assertEqual(beta_ret["correction_ids"], [])
        affected = report["summary"]["corrections"][0]["affected_zones"]
        self.assertEqual(affected, ["river.example.test"])

    def test_executed_retirement_fact_preserved_and_recheck_pending(self):
        sources = base_sources()
        ret = only_record(sources, "validation", "retire-1")
        ret["applied"] = True
        ret["applied_at"] = 61
        report = audit.run_audit(sources, now=65)
        result = domain(report, "river.example.test")["retirements"][0]
        self.assertEqual(result["lifecycle"], "executed")
        self.assertTrue(result["applied"])
        self.assertTrue(result["fact_preserved"])
        self.assertEqual(result["decision"], "executed_recheck_pending")
        self.assertTrue(result["missing_confirmations"])
        # 原始资料没有被引擎改写。
        self.assertIs(ret["applied"], True)

    def test_executed_retirement_verified_with_fresh_post_check(self):
        sources = base_sources()
        ret = only_record(sources, "validation", "retire-1")
        ret["applied"] = True
        ret["applied_at"] = 61
        sources["validation"].append({
            "id": "view-post", "zone": "river.example.test", "observed": 64,
            "trusted": "chain-new", "state": "valid"})
        report = audit.run_audit(sources, now=65)
        result = domain(report, "river.example.test")["retirements"][0]
        self.assertEqual(result["decision"], "executed_verified")
        groups = result["post_execution_checks"]
        self.assertTrue(groups[0]["currently_fresh"])

    def test_expired_post_check_needs_another_recheck(self):
        sources = base_sources()
        ret = only_record(sources, "validation", "retire-1")
        ret["applied"] = True
        ret["applied_at"] = 61
        sources["validation"].append({
            "id": "view-post", "zone": "river.example.test", "observed": 64,
            "cache_until": 68, "trusted": "chain-new", "state": "valid"})
        report = audit.run_audit(sources, now=75)
        result = domain(report, "river.example.test")["retirements"][0]
        self.assertEqual(result["decision"], "executed_needs_fresh_recheck")


class TicketHandlingTests(unittest.TestCase):
    def test_handle_ticket_resolves_with_returned_evidence_and_keeps_snapshots(self):
        report = actual_report()
        ticket = next(t for t in report["tickets"]
                      if t["kind"] == "observation_disagreement")
        sources = base_sources()
        # 缓存窗口后，view-b 重新观测并改信新链。
        sources["validation"].append({
            "id": "view-b2", "zone": "river.example.test",
            "group": "zone-default", "observed": 72,
            "trusted": "chain-new", "state": "valid"})
        handled = audit.handle_ticket(ticket, sources, now=73)
        self.assertEqual(handled["status"], "resolved")
        self.assertEqual(len(handled["handling_log"]), 2)
        first_ids = set(handled["handling_log"][0]["used_observation_ids"])
        second = handled["handling_log"][1]
        self.assertEqual(first_ids, {"view-a", "view-b"})
        self.assertIn("view-b2", second["used_observation_ids"])
        # 派单时的旧快照仍原样保留。
        self.assertEqual(
            {r["id"] for r in handled["evidence_snapshot"]["observations"]},
            {"view-a", "view-b"})
        self.assertFalse(second["external_lookup_performed"])
        # 入参工单未被修改。
        self.assertEqual(ticket["status"], "pending_fresh_evidence")

    def test_handle_ticket_stays_pending_without_new_confirmation(self):
        report = actual_report()
        ticket = next(t for t in report["tickets"]
                      if t["kind"] == "observation_disagreement")
        handled = audit.handle_ticket(ticket, base_sources(), now=65)
        self.assertEqual(handled["status"], "pending_fresh_evidence")
        self.assertIn("仍未形成单一有效意见", handled["latest_handling"]["finding"])


class ArtifactAndDirectoryTests(unittest.TestCase):
    def test_audit_directory_and_artifacts(self):
        with tempfile.TemporaryDirectory() as src_dir, \
                tempfile.TemporaryDirectory() as out_dir:
            write_fixture(src_dir, base_sources())
            report = audit.audit_directory(src_dir)
            self.assertEqual(report["as_of"], 62)
            paths = audit.write_artifacts(report, out_dir)
            self.assertTrue(Path(paths["report"]).exists())
            for ticket_file in paths["tickets"]:
                self.assertTrue((Path(out_dir) / ticket_file).exists())
            ledger = json.loads((Path(out_dir) / "ticket-ledger.json").read_text())
            self.assertEqual(len(ledger), len(report["tickets"]))

    def test_markdown_contains_key_decisions(self):
        md = audit.render_markdown(actual_report())
        for phrase in ("river.example.test", "park.example.test", "chain-new",
                       "chain-old", "70", "必须等待", "回退", "保持 DNSSEC 验证开启",
                       "ticket-obs-river.example.test-zone-default"):
            self.assertIn(phrase, md)


    def test_analysis_never_modifies_source_records(self):
        before = {p.name: p.read_bytes() for p in RECORDS.glob("*.json")}
        with tempfile.TemporaryDirectory() as out_dir:
            report = actual_report()
            audit.write_artifacts(report, out_dir)
        after = {p.name: p.read_bytes() for p in RECORDS.glob("*.json")}
        self.assertEqual(before, after)

    def test_genuine_group_split_without_cache_lag(self):
        sources = {
            "handover": [{"id": "m", "scope": ["split.test"], "from": "old",
                          "to": "new", "phase": "approved"}],
            "dns_state": [
                {"id": "p", "zone": "split.test",
                 "authorized_chains": ["chain-old", "chain-new"], "published_at": 1},
                {"id": "s", "zone": "split.test", "served": ["chain-new"],
                 "first_seen": 1},
            ],
            "validation": [
                {"id": "v1", "group": "g1", "zone": "split.test", "observed": 5,
                 "trusted": "chain-new", "state": "valid"},
                {"id": "v2", "group": "g1", "zone": "split.test", "observed": 6,
                 "trusted": "chain-old", "state": "valid"},
            ],
        }
        report = report_in_tmp(sources, now=7)
        ticket = next(t for t in report["tickets"]
                      if t["kind"] == "observation_disagreement")
        self.assertEqual(ticket["cache_lag_explained_ids"], [])
        self.assertIsNone(ticket["wait_until"])
        ret = domain(report, "split.test")["retirements"]
        self.assertEqual(ret, [])  # 没有退旧单时只派分歧单，不虚构退旧动作


if __name__ == "__main__":
    unittest.main()
