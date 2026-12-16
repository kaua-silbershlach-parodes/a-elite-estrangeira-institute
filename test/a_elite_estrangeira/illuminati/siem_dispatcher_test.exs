defmodule AEliteEstrangeira.Illuminati.SiemDispatcherTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Illuminati.SiemDispatcher

  test "payload carries severity, language summary and redaction" do
    payload = SiemDispatcher.payload(%{type: "cookies", language_code: "pt"})

    assert payload.severity == "critical"
    assert payload.action == "revoke session"
    assert payload.language_code == "pt"
    assert payload.language_tier == "safe"
    assert payload.value == "[REDACTED_PRIVACY_BY_DESIGN]"
  end

  test "unknown type and language fall back" do
    payload = SiemDispatcher.payload(%{type: "other", language_code: "xx"})
    assert payload.severity == "low"
    assert payload.language_code == nil
  end
end
