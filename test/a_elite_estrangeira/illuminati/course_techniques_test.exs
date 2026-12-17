defmodule AEliteEstrangeira.Illuminati.CourseTechniquesTest do
  use ExUnit.Case, async: true
  alias AEliteEstrangeira.Illuminati.{Aggregate, AttackChain, Baseline, Coverage, CrossCheck, Dedupe, DnsIntel, Enrich, Event, Evidence, Exfiltration, Flow, FrequencyScore, HostScore, HttpIntel, Hunt, Incident, Injection, IocStore, LateralMovement, LogIntegrity, LogPipeline, Lolbin, Multiline, PhaseScore, PivotGraph, ScanDetect, SpillQueue, Stack, Whitelist}

  test "canonical timestamp and pipeline drop reasons" do
    assert Event.normalize_ts(0) == "1970-01-01T00:00:00Z"
    result = LogPipeline.run(["ok", "", "healthcheck"], drop: ["healthcheck"])
    assert length(result.kept) == 1
    assert result.dropped == %{empty: 1, rule: 1}
  end

  test "multiline and dedupe" do
    assert Multiline.join(["2026-01-01 start", "  trace", "2026-01-01 next"]) |> length() == 2
    assert [%{repeat_count: 3}] = Dedupe.collapse(["a", "a", "a"])
  end

  test "enrichment and frequency" do
    assert Enrich.classify_ip("192.168.1.1") == :private
    assert Enrich.parse_syslog_pri("<134>msg") == %{facility: 16, severity: 6}
    assert Enrich.registered_part("a.b.example.com") == "example.com"
    assert FrequencyScore.score("theinternational") > FrequencyScore.score("xqzjkwvbnm")
  end

  test "aggregation top tail repetition" do
    events = [%{ts: 1, k: "a"}, %{ts: 2, k: "a"}, %{ts: 3, k: "b"}]
    assert Aggregate.top_keys(events, & &1.k, 1) == [{"a", 2}]
    assert Aggregate.long_tail(events, & &1.k) == [{"b", 1}]
    assert Aggregate.repetition([0, 10, 20], 3, 60).triggered
  end

  test "spill queue drains in order" do
    dir = Path.join(System.tmp_dir!(), "spill-#{:erlang.unique_integer([:positive])}")
    SpillQueue.enqueue(dir, "one")
    assert SpillQueue.drain(dir, & &1) == ["one"]
    File.rm_rf!(dir)
  end

  test "flow derived coalesce classify exfil scan" do
    flow = %{proto: :tcp, src: "a", sport: 1, dst: "b", dport: 443, bytes: 1000, packets: 10, duration_ms: 1000}
    assert Flow.derived(flow).bpp == 100.0
    assert [%{bytes: 2000}] = Flow.coalesce([flow, flow])
    assert Flow.classify(%{flow | duration_ms: 7_200_000}) == [:long_https]
    assert Exfiltration.score(%{bytes_out: 20_000_000, bytes_in: 100}).suspect
    assert Exfiltration.staging?([%{kind: :archive_created}, %{kind: :archive_deleted}, %{kind: :upload}])
    flows = for p <- 1..25, do: %{src: "s", dst: "d", dport: p}
    assert [%{suspect: true}] = ScanDetect.scan(flows)
  end

  test "dns http pivot chain" do
    assert DnsIntel.fast_flux?(%{ttl: 60, answers: 20})
    assert DnsIntel.tunnel_score(%{qtype: "TXT", name: String.duplicate("a", 120), proto: :tcp}) == 100
    assert DnsIntel.rebinding?(["8.8.8.8", "192.168.1.1"])
    assert :connect_tunnel in HttpIntel.check(%{method: "CONNECT", status: 200, bytes: 1, host: "x", dport: 22})
    assert PivotGraph.build([{"a", "b"}, {"a", "c"}])["a"].fan_out == 2
    assert AttackChain.match([%{kind: :scan}, %{kind: :login}], [:scan, :login]).complete
  end

  test "endpoint checks" do
    assert Lolbin.check("winword.exe", "powershell.exe") == {:flag, :wrong_parent}
    assert Injection.score(%{dst: "lsass.exe", src_path: "C:/Temp/x", access: :all}) == 100
    assert LateralMovement.stages([%{kind: :logon_type3}, %{kind: :special_logon}, %{kind: :executed}]).suspect
    assert Stack.rare([%{value_hash: "v", host_hash: "h1"}]) == [{"v", 1}]
    assert IocStore.match([%{value_hash: "v", expires_at: 10}], "v", 5)
    refute IocStore.match([%{value_hash: "v", expires_at: 10}], "v", 15)
    assert Hunt.evaluate(%{min_evidence: 2}, 2) == :supported
    assert HostScore.score(%{valid_logon_abuse: 3}).tag == :green
    assert Incident.transition(%{scope: %{}, stage: :identification}, :containment) == {:error, :no_scope}

    assert Incident.stages() == [
             :preparation,
             :identification,
             :containment,
             :eradication,
             :reporting,
             :recovery,
             :remediation,
             :lessons
           ]

    assert Incident.transition(%{scope: %{host: "h"}, stage: :preparation}, :recovery) ==
             {:error, {:stage_skipped, :identification}}

    contained = %{
      scope: %{host: "h"},
      stage: :identification,
      severity: :high,
      area_secured: true,
      forensic_backup_sealed: true,
      evidence_copy_separate: true,
      volatile_capture_decided: true,
      isolation_decision: :host_off_network,
      credential_rotation_planned: true,
      technical_report_current: true,
      management_notified: true
    }

    assert {:ok, %{stage: :containment}} = Incident.transition(contained, :containment)

    assert {:error, {:gate_blocked, :containment, gaps}} =
             Incident.transition(%{contained | forensic_backup_sealed: false}, :containment)

    assert :forensic_backup_sealed in gaps

    recovering = %{
      scope: %{host: "h"},
      stage: :reporting,
      eradication_complete: true,
      restore_source_known_good: true,
      integrity_diff_clean: true,
      owner_approved_return: true,
      recurrence_monitoring: true,
      functionality_validated: true,
      formal_report_ready: true
    }

    assert {:ok, %{stage: :recovery}} = Incident.transition(recovering, :recovery)

    assert {:error, {:gate_blocked, :recovery, recovery_gaps}} =
             Incident.transition(%{recovering | owner_approved_return: false}, :recovery)

    assert :owner_approved_return in recovery_gaps

    closing = %{
      scope: %{host: "h"},
      stage: :remediation,
      report_reviewed: true,
      dissent_recorded: true,
      recommendations_sent: true,
      follow_up_scheduled: true,
      preparation_updates: [:detect_faster]
    }

    assert {:ok, %{stage: :lessons}} = Incident.transition(closing, :lessons)

    assert {:error, {:gate_blocked, :lessons, lesson_gaps}} =
             Incident.transition(%{closing | preparation_updates: []}, :lessons)

    assert :preparation_updates_absent in lesson_gaps
    assert Evidence.verify("x", Evidence.seal("x"))
    assert LogIntegrity.scan([%{record_id: 1, event_id: 1, ts: 1}, %{record_id: 4, event_id: 1102, ts: 2}]).cleared
    assert Whitelist.check("SCM Event Consumer", ["SCM Event Log Consumer"]) == :similar
    assert Baseline.diff([%{name_hash: "a", path_hash: "p1"}], [%{name_hash: "a", path_hash: "p2"}]).known_changed == ["a"]
    assert Coverage.collapsed?(10, 100)
    assert CrossCheck.blind_spots([%{process_hash: "p", source: :a}]) == ["p"]
    assert PhaseScore.score(:lateral, true) == 10
  end
end
