defmodule AEliteEstrangeira.Illuminati.Lolbin do
  @moduledoc "Expected parent and child pairs for legitimate tools."
  @expected %{"wsmprovhost.exe" => ["svchost.exe"], "powershell.exe" => ["explorer.exe", "cmd.exe"]}
  @watch ~w(cmd.exe rar.exe at.exe schtasks.exe psexec.exe wmic.exe net.exe reg.exe sc.exe mofcomp.exe scrcons.exe)

  def check(parent, child) do
    cond do
      child in ["mofcomp.exe", "scrcons.exe"] -> {:flag, :wmi_persistence}
      Map.has_key?(@expected, child) and parent not in @expected[child] -> {:flag, :wrong_parent}
      child in @watch -> {:watch, :legitimate_tool}
      true -> :ok
    end
  end
end

defmodule AEliteEstrangeira.Illuminati.Injection do
  @moduledoc "Remote thread and process access scoring."
  @targets ~w(lsass.exe csrss.exe winlogon.exe services.exe)
  def score(%{dst: dst, src_path: path, access: access}) do
    (if dst in @targets, do: 50, else: 0) +
    (if String.contains?(String.downcase(path), "temp"), do: 30, else: 0) +
    (if access == :all, do: 20, else: 0)
  end
end

defmodule AEliteEstrangeira.Illuminati.ImageLoad do
  @moduledoc "Unsigned or untrusted library load signals."
  @phantom ~w(fxsst.dll)
  def suspect?(%{signed: signed, path: path, name: name}) do
    not signed or name in @phantom or
      not String.contains?(String.downcase(path), "system32")
  end
end

defmodule AEliteEstrangeira.Illuminati.LogonAnalysis do
  @moduledoc "Logon bursts, explicit credentials and remote spawn linkage."
  def brute_force?(failures, minutes), do: failures >= 10 and minutes <= 5
  def remote_spawn?(events) do
    kinds = Enum.map(events, & &1.kind)
    :logon_type3 in kinds and :process_created in kinds and
      Enum.find_index(kinds, &(&1 == :logon_type3)) < Enum.find_index(kinds, &(&1 == :process_created))
  end
end

defmodule AEliteEstrangeira.Illuminati.LateralMovement do
  @moduledoc "Lateral sequence stages and fan out."
  @stages [:logon_type3, :special_logon, :binary_copied, :executed, :persistence]
  def stages(events) do
    present = Enum.filter(@stages, &(&1 in Enum.map(events, fn e -> e.kind end)))
    %{matched: length(present), suspect: length(present) >= 3}
  end
  def fan_out?(destinations), do: length(Enum.uniq(destinations)) >= 5
end

defmodule AEliteEstrangeira.Illuminati.Stack do
  @moduledoc "Cross host stacking: rare values rise to the top."
  def rare(observations, max_hosts \\ 3) do
    observations
    |> Enum.group_by(& &1.value_hash, & &1.host_hash)
    |> Enum.map(fn {value, hosts} -> {value, hosts |> Enum.uniq() |> length()} end)
    |> Enum.filter(fn {_, count} -> count <= max_hosts end)
    |> Enum.sort_by(fn {_, count} -> count end)
  end
end

defmodule AEliteEstrangeira.Illuminati.IocStore do
  @moduledoc "Indicator lifecycle with expiry; old intel never alerts."
  def active?(ioc, now), do: ioc.expires_at > now
  def match(iocs, value_hash, now) do
    Enum.any?(iocs, &(&1.value_hash == value_hash and active?(&1, now)))
  end
end

defmodule AEliteEstrangeira.Illuminati.Hunt do
  @moduledoc "Testable hypothesis with a three stage funnel."
  def evaluate(hypothesis, evidence_count) do
    cond do
      evidence_count >= hypothesis.min_evidence -> :supported
      evidence_count == 0 -> :refuted
      true -> :inconclusive
    end
  end
end

defmodule AEliteEstrangeira.Illuminati.HostScore do
  @moduledoc "Host ranking with red, blue and green trails."
  def score(signals) do
    total = Enum.sum(Map.values(signals))
    tag =
      cond do
        Map.get(signals, :active_malware, 0) > 0 -> :red
        Map.get(signals, :persistence, 0) > 0 -> :blue
        Map.get(signals, :valid_logon_abuse, 0) > 0 -> :green
        true -> :none
      end
    %{score: total, tag: tag}
  end
end

defmodule AEliteEstrangeira.Illuminati.Incident do
  @moduledoc "Eight stage incident state with named gates; no containment without scope."
  @stages [
    :preparation,
    :identification,
    :containment,
    :eradication,
    :reporting,
    :recovery,
    :remediation,
    :lessons
  ]

  def stages, do: @stages

  def transition(incident, :containment) do
    scope = Map.get(incident, :scope)

    if scope == %{} or is_nil(scope) do
      {:error, :no_scope}
    else
      advance(incident, :containment)
    end
  end

  def transition(incident, stage) when stage in @stages, do: advance(incident, stage)
  def transition(_incident, _stage), do: {:error, :unknown_stage}

  def gate(incident, stage) do
    []
    |> require(incident, stage, :containment, [
      :area_secured,
      :forensic_backup_sealed,
      :evidence_copy_separate,
      :volatile_capture_decided,
      :credential_rotation_planned,
      :technical_report_current
    ])
    |> require(incident, stage, :eradication, [
      :cause_identified,
      :vector_closed,
      :neighbor_scan_completed,
      :vulnerability_scan_completed
    ])
    |> require(incident, stage, :reporting, [
      :technical_report_current,
      :management_report_current
    ])
    |> require(incident, stage, :recovery, [
      :eradication_complete,
      :restore_source_known_good,
      :integrity_diff_clean,
      :owner_approved_return,
      :recurrence_monitoring,
      :functionality_validated,
      :formal_report_ready
    ])
    |> require(incident, stage, :remediation, [
      :short_term_remediation_done,
      :long_term_remediation_planned,
      :root_cause_addressed
    ])
    |> require(incident, stage, :lessons, [
      :report_reviewed,
      :recommendations_sent,
      :follow_up_scheduled
    ])
    |> add_gap(
      stage == :containment and
        Map.get(incident, :isolation_decision, :undecided) == :undecided,
      :isolation_undecided
    )
    |> add_gap(
      stage == :containment and Map.get(incident, :severity, :medium) in [:high, :critical] and
        not Map.get(incident, :management_notified, false),
      :management_not_notified
    )
    |> add_gap(
      stage == :lessons and
        not (Map.get(incident, :consensus_reached, false) or
               Map.get(incident, :dissent_recorded, false)),
      :consensus_and_dissent_absent
    )
    |> add_gap(
      stage == :lessons and Map.get(incident, :preparation_updates, []) == [],
      :preparation_updates_absent
    )
  end

  defp advance(incident, stage) do
    current = Map.get(incident, :stage, :preparation)
    current_index = Enum.find_index(@stages, &(&1 == current))
    target_index = Enum.find_index(@stages, &(&1 == stage))

    cond do
      is_nil(current_index) ->
        {:error, :unknown_stage}

      target_index > current_index + 1 ->
        {:error, {:stage_skipped, Enum.at(@stages, current_index + 1)}}

      target_index < current_index ->
        {:error, {:stage_reversed, current}}

      true ->
        case gate(incident, stage) do
          [] -> {:ok, Map.put(incident, :stage, stage)}
          gaps -> {:error, {:gate_blocked, stage, gaps}}
        end
    end
  end

  defp require(gaps, incident, stage, stage, fields) do
    gaps ++ Enum.reject(fields, &Map.get(incident, &1, false))
  end

  defp require(gaps, _incident, _stage, _target, _fields), do: gaps

  defp add_gap(gaps, true, gap), do: gaps ++ [gap]
  defp add_gap(gaps, false, _gap), do: gaps
end

defmodule AEliteEstrangeira.Illuminati.Evidence do
  @moduledoc "Sealed evidence with hash and verification."
  def seal(payload) do
    %{sha256: :crypto.hash(:sha256, payload) |> Base.encode16(case: :lower),
      sealed_at: DateTime.utc_now() |> DateTime.to_iso8601()}
  end
  def verify(payload, %{sha256: sha}), do: seal(payload).sha256 == sha
end

defmodule AEliteEstrangeira.Illuminati.LogIntegrity do
  @moduledoc "Cleared logs, record gaps and clock jumps are evidence."
  def scan(records) do
    ids = Enum.map(records, & &1.record_id)
    %{
      cleared: Enum.any?(records, &(&1.event_id in [1102, 104])),
      gaps: Enum.zip(ids, tl(ids)) |> Enum.count(fn {a, b} -> b > a + 1 end),
      out_of_order: Enum.zip(records, tl(records)) |> Enum.count(fn {a, b} -> b.ts < a.ts end)
    }
  end
end

defmodule AEliteEstrangeira.Illuminati.Whitelist do
  @moduledoc "Audited whitelist; similar names are never silently dropped."
  def check(value, allowed) do
    cond do
      value in allowed -> :allow
      Enum.any?(allowed, &(distance(value, &1) <= 4)) -> :similar
      true -> :deny
    end
  end
  defp distance(a, b) do
    # Bounded Levenshtein for short names.
    la = String.graphemes(a); lb = String.graphemes(b)
    rows = Enum.reduce(Enum.with_index(la, 1), [Enum.to_list(0..length(lb))], fn {ca, i}, [prev | _] = acc ->
      row = Enum.reduce(Enum.with_index(lb, 1), [i], fn {cb, j}, [left | _] = row_acc ->
        cost = if ca == cb, do: 0, else: 1
        [min(min(left + 1, Enum.at(prev, j) + 1), Enum.at(prev, j - 1) + cost) | row_acc]
      end) |> Enum.reverse()
      [row | acc]
    end)
    rows |> hd() |> List.last()
  end
end

defmodule AEliteEstrangeira.Illuminati.Baseline do
  @moduledoc "Inventory diff: unknown mode and known changed mode."
  def diff(baseline, current) do
    base = Map.new(baseline, &{&1.name_hash, &1.path_hash})
    Enum.reduce(current, %{unknown: [], known_changed: []}, fn item, acc ->
      cond do
        not Map.has_key?(base, item.name_hash) -> %{acc | unknown: [item.name_hash | acc.unknown]}
        base[item.name_hash] != item.path_hash -> %{acc | known_changed: [item.name_hash | acc.known_changed]}
        true -> acc
      end
    end)
  end
end

defmodule AEliteEstrangeira.Illuminati.Coverage do
  @moduledoc "Collection rate collapse is loss of visibility."
  def collapsed?(current, median), do: median > 0 and current / median < 0.2
  def volatility_rank(name) do
    cond do
      String.contains?(name, "prefetch") -> 1
      String.contains?(name, "dns") -> 2
      String.contains?(name, "arp") -> 3
      true -> 9
    end
  end
end

defmodule AEliteEstrangeira.Illuminati.CrossCheck do
  @moduledoc "Independent sources that disagree reveal blind spots."
  def blind_spots(executions) do
    executions
    |> Enum.group_by(& &1.process_hash, & &1.source)
    |> Enum.filter(fn {_, sources} -> length(Enum.uniq(sources)) < 2 end)
    |> Enum.map(fn {hash, _} -> hash end)
  end
end

defmodule AEliteEstrangeira.Illuminati.PhaseScore do
  @moduledoc "Attack phase weights with rarity multiplier."
  @weights %{recon: 1, exec: 3, persistence: 4, lateral: 5, exfiltration: 5}
  def score(phase, rare?), do: Map.get(@weights, phase, 0) * if(rare?, do: 2, else: 1)
end

