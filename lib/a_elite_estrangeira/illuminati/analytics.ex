defmodule AEliteEstrangeira.Illuminati.Analytics do
  @moduledoc """
  Redacted analytics summary wiring SIEM, network and endpoint signals
  into products. Counts, scores, severity and hashes only.
  """

  alias AEliteEstrangeira.Illuminati.RiskAssessment

  alias AEliteEstrangeira.Illuminati.{
    Aggregate,
    Event,
    Evidence,
    FrequencyScore,
    HostScore,
    Hunt,
    PhaseScore
  }

  @signal_keys ~w(active_malware persistence valid_logon_abuse dns_tunnel scan exfiltration injection lateral)a
  @max_signal 10_000

  def alert_summary(alert) when is_map(alert) do
    signals = clamp_signals(Map.get(alert, :signals) || Map.get(alert, "signals") || %{})
    host = HostScore.score(signals)
    token = Map.get(alert, :token_hash) || Map.get(alert, "token_hash") || ""

    %{
      detected_at_utc: Event.normalize_ts(Map.get(alert, :detected_at) || Map.get(alert, "detected_at")),
      token_frequency_score: if(is_binary(token), do: Float.round(FrequencyScore.score(token), 2), else: 0.0),
      signal_total: Enum.sum(Map.values(signals)),
      signals: signals,
      host_score: host.score,
      host_tag: to_string(host.tag),
      phase_score: PhaseScore.score(phase_for(Map.get(alert, :type) || Map.get(alert, "type")), host.tag == :red),
      risk: risk_for(alert, signals, host),
      evidence_sha256: Evidence.seal(inspect({signals, host.score})).sha256
    }
  end

  def detection_summary(detection) when is_list(detection) do
    top = Aggregate.top_keys(detection, & &1.type, 5)
    tail = Aggregate.long_tail(detection, & &1.type, 1)
    critical = Enum.count(detection, &(&1.severity == "critical"))
    signals = %{active_malware: critical, persistence: Enum.count(detection, &(&1.severity == "high"))}
    host = HostScore.score(signals)

    %{
      types: length(detection),
      top_types: Enum.map(top, fn {type, count} -> %{type: type, count: count} end),
      long_tail_types: length(tail),
      critical_types: critical,
      host_score: host.score,
      host_tag: to_string(host.tag),
      evidence_sha256: Evidence.seal(inspect({top, critical})).sha256
    }
  end

  def mission_summary(checkpoints, cycles, retries) do
    evidence = max(checkpoints, 0) + max(cycles, 0)
    hunt = Hunt.evaluate(%{min_evidence: 1}, evidence)
    host = HostScore.score(%{valid_logon_abuse: max(retries, 0)})

    %{
      checkpoints: checkpoints,
      cycles: cycles,
      retries: retries,
      hunt_stage: to_string(hunt),
      host_score: host.score,
      host_tag: to_string(host.tag)
    }
  end

  defp risk_for(alert, signals, host) do
    total = Enum.sum(Map.values(signals))
    type = Map.get(alert, :type) || Map.get(alert, "type")

    request = %{
      vulnerability_applicable: total > 0,
      threat_capability: min(host.score, 10),
      motivation: 5,
      exploitability: min(total, 10),
      system_impact: impact_for(type),
      data_impact: impact_for(type),
      critical: host.tag == :red
    }

    case RiskAssessment.evaluate(request) do
      {:ok, risk} ->
        %{
          score: risk.risk_score,
          band: to_string(risk.band),
          likelihood: risk.likelihood,
          impact: risk.impact
        }

      _ ->
        %{score: 0.0, band: "not_applicable", likelihood: 0.0, impact: 0.0}
    end
  end

  defp impact_for(type) when type in ["cookies", "passwords", :cookies, :passwords], do: 10
  defp impact_for(type) when type in ["autofill", "google_accounts"], do: 8
  defp impact_for(type) when type in ["information", "domain_detect"], do: 5
  defp impact_for(_type), do: 3
  defp clamp_signals(signals) when is_map(signals) do
    Map.new(@signal_keys, fn key ->
      value = Map.get(signals, key) || Map.get(signals, Atom.to_string(key)) || 0
      {key, value |> to_count() |> min(@max_signal)}
    end)
  end

  defp clamp_signals(_), do: clamp_signals(%{})

  defp to_count(value) when is_integer(value) and value > 0, do: value
  defp to_count(value) when is_float(value) and value > 0, do: trunc(value)
  defp to_count(_), do: 0

  defp phase_for(type) when type in ["cookies", "passwords", :cookies, :passwords], do: :exec
  defp phase_for(_), do: :recon
end
