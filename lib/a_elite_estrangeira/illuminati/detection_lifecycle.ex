defmodule AEliteEstrangeira.Illuminati.DetectionLifecycle do
  @moduledoc """
  Single source for detection severity, SLA, pre-decided action and the
  alert lifecycle vocabulary.

  The monitoring screen, the SIEM dispatcher and the session alert API
  all read this module, so a severity or SLA change lands in one place.

  Vocabulary: `state` is the canonical lifecycle value (`observed` to
  `monitored_for_recurrence`). `status` is a derived, coarser value kept
  for external consumers that already read `PENDING_REVOCATION`; it is
  computed from `state` and never stored as a second source of truth.
  Legacy inputs that carry only `status` are normalized back to `state`.
  """

  @states [
    "observed",
    "validated",
    "correlated",
    "notified",
    "revocation_requested",
    "revoked",
    "swept",
    "eradicated",
    "monitored_for_recurrence"
  ]

  @severities %{
    "cookies" => %{severity: "critical", sla: "15 min", action: "revoke session"},
    "passwords" => %{severity: "critical", sla: "15 min", action: "force reset"},
    "autofill" => %{severity: "high", sla: "1 h", action: "notify owner"},
    "google_accounts" => %{severity: "high", sla: "1 h", action: "notify owner"},
    "information" => %{severity: "medium", sla: "4 h", action: "record"},
    "domain_detect" => %{severity: "medium", sla: "4 h", action: "record"}
  }

  @default %{severity: "low", sla: "24 h", action: "record"}

  @sla_by_severity %{
    "critical" => "15 min",
    "high" => "1 h",
    "medium" => "4 h",
    "low" => "24 h"
  }

  def states, do: @states

  def initial_state, do: "observed"

  @doc "Severity, SLA and pre-decided action for a detection type."
  def for_type(type) do
    Map.get(@severities, normalize_type(type), @default)
  end

  def sla_for(severity), do: Map.get(@sla_by_severity, to_string(severity), "24 h")

  @doc "Canonical type key: display names and API keys converge."
  def normalize_type(type) do
    type
    |> to_string()
    |> String.downcase()
    |> String.replace(~r/[^a-z0-9]+/, "_")
    |> String.trim("_")
  end

  def next_state(state) do
    case Enum.find_index(@states, &(&1 == state)) do
      nil -> state
      index -> Enum.at(@states, index + 1, state)
    end
  end

  @doc "Derived external status for a canonical state."
  def status_for(state) when state in ["revoked", "swept"], do: "REVOKED"

  def status_for(state) when state in ["eradicated", "monitored_for_recurrence"],
    do: "CLOSED"

  def status_for(_state), do: "PENDING_REVOCATION"

  @doc "Normalize a state or legacy status value to the canonical state."
  def normalize_state(value) do
    case to_string(value || "") do
      state when state in @states -> state
      "PENDING_REVOCATION" -> "observed"
      "REVOKED" -> "revoked"
      "CLOSED" -> "monitored_for_recurrence"
      _ -> "observed"
    end
  end

  @doc """
  Advance a detection row one lifecycle step, recording the transition
  timestamp. Rows saved before transitions existed are upgraded in place.
  """
  def transition(row, now \\ DateTime.utc_now()) do
    at = DateTime.to_iso8601(now)
    state = next_state(normalize_state(Map.get(row, :state)))
    transitions = Map.get(row, :transitions) || []

    row
    |> Map.put(:state, state)
    |> Map.put(:status, status_for(state))
    |> Map.put(:transitions, transitions ++ [%{state: state, at: at}])
    |> Map.put(:updated_at, at)
    |> Map.put_new(:owner, "unassigned")
    |> Map.put_new(:acknowledged_at, nil)
  end

  @doc "Acknowledge a detection row without changing its lifecycle state."
  def acknowledge(row, now \\ DateTime.utc_now()) do
    at = DateTime.to_iso8601(now)

    row
    |> Map.put(:acknowledged_at, Map.get(row, :acknowledged_at) || at)
    |> Map.put(:updated_at, at)
    |> Map.put_new(:owner, "unassigned")
    |> Map.put_new(:transitions, [])
  end
end
