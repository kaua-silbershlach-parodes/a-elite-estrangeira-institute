defmodule AEliteEstrangeira.Illuminati.AnalyticsTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Illuminati.{Analytics, SiemDispatcher}

  test "alert summary clamps signals and stays redacted" do
    summary =
      Analytics.alert_summary(%{
        type: "cookies",
        token_hash: "abcdef0123456789",
        signals: %{"active_malware" => 2, "scan" => 999_999, "bogus" => 5}
      })

    assert summary.host_tag == "red"
    assert summary.risk.band in ["high", "critical"]
    assert summary.risk.impact == 10.0
    assert summary.signals.active_malware == 2
    assert summary.signals.scan == 10_000
    assert summary.evidence_sha256 =~ ~r/^[a-f0-9]{64}$/
  end

  test "dispatcher payload carries analytics" do
    payload = SiemDispatcher.payload(%{type: "cookies", signals: %{injection: 1}})
    assert payload.analytics.host_tag == "none"
    assert payload.analytics.signal_total == 1
    assert payload.value == "[REDACTED_PRIVACY_BY_DESIGN]"
  end

  test "detection and mission summaries" do
    detection =
      Analytics.detection_summary([
        %{type: "Cookies", severity: "critical"},
        %{type: "Information", severity: "medium"}
      ])

    assert detection.critical_types == 1
    assert detection.host_tag == "red"
    assert Analytics.mission_summary(2, 3, 0).hunt_stage == "supported"
  end
end
