defmodule AEliteEstrangeira.Illuminati.DetectionLifecycleTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Illuminati.{DetectionLifecycle, SiemDispatcher}

  test "severity, SLA and action come from one table for screen and dispatcher" do
    for {type, severity, sla, action} <- [
          {"Cookies", "critical", "15 min", "revoke session"},
          {"cookies", "critical", "15 min", "revoke session"},
          {"Passwords", "critical", "15 min", "force reset"},
          {"Autofill", "high", "1 h", "notify owner"},
          {"Google accounts", "high", "1 h", "notify owner"},
          {"google_accounts", "high", "1 h", "notify owner"},
          {"Information", "medium", "4 h", "record"},
          {"Domain detect", "medium", "4 h", "record"},
          {"Other log", "low", "24 h", "record"}
        ] do
      assert DetectionLifecycle.for_type(type) == %{
               severity: severity,
               sla: sla,
               action: action
             }

      payload = SiemDispatcher.payload(%{type: type})
      assert payload.severity == severity
      assert payload.sla == sla
      assert payload.action == action
    end
  end

  test "lifecycle walks observed to monitored_for_recurrence and stops" do
    states =
      Enum.scan(1..10, DetectionLifecycle.initial_state(), fn _, state ->
        DetectionLifecycle.next_state(state)
      end)

    assert states == tl(DetectionLifecycle.states()) ++
             ["monitored_for_recurrence", "monitored_for_recurrence"]
  end

  test "status is derived from state and legacy status normalizes back" do
    assert DetectionLifecycle.status_for("observed") == "PENDING_REVOCATION"
    assert DetectionLifecycle.status_for("revocation_requested") == "PENDING_REVOCATION"
    assert DetectionLifecycle.status_for("revoked") == "REVOKED"
    assert DetectionLifecycle.status_for("monitored_for_recurrence") == "CLOSED"
    assert DetectionLifecycle.normalize_state("PENDING_REVOCATION") == "observed"
    assert DetectionLifecycle.normalize_state("REVOKED") == "revoked"
    assert DetectionLifecycle.normalize_state(nil) == "observed"

    payload = SiemDispatcher.payload(%{type: "cookies", status: "REVOKED"})
    assert payload.state == "revoked"
    assert payload.status == "REVOKED"
  end

  test "transition and acknowledge record timestamps, owner and history" do
    now = ~U[2026-12-16 12:00:00Z]
    row = %{type: "Cookies", state: "observed", transitions: [%{state: "observed", at: "t0"}]}

    acked = DetectionLifecycle.acknowledge(row, now)
    assert acked.acknowledged_at == "2026-12-16T12:00:00Z"
    assert acked.owner == "unassigned"
    assert acked.state == "observed"

    advanced = DetectionLifecycle.transition(acked, now)
    assert advanced.state == "validated"
    assert advanced.status == "PENDING_REVOCATION"
    assert advanced.updated_at == "2026-12-16T12:00:00Z"
    assert List.last(advanced.transitions) == %{state: "validated", at: "2026-12-16T12:00:00Z"}

    legacy = DetectionLifecycle.transition(%{type: "Cookies", state: "observed"}, now)
    assert legacy.transitions == [%{state: "validated", at: "2026-12-16T12:00:00Z"}]
  end
end
