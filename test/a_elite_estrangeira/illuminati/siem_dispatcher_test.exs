defmodule AEliteEstrangeira.Illuminati.SiemDispatcherTest do
  use ExUnit.Case, async: false

  alias AEliteEstrangeira.Illuminati.SiemDispatcher

  setup do
    previous = Application.get_env(:a_elite_estrangeira, :island_mode)

    on_exit(fn ->
      if previous == nil do
        Application.delete_env(:a_elite_estrangeira, :island_mode)
      else
        Application.put_env(:a_elite_estrangeira, :island_mode, previous)
      end
    end)

    :ok
  end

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

  test "payload masks owner, hashes, transitions and counts" do
    payload =
      SiemDispatcher.payload(%{
        type: "Cookies raw value",
        owner: "operator@example.test",
        token_hash: "raw-token-value",
        files: -1,
        lines: 99_000_000,
        acknowledged_at: "not-a-time",
        transitions: [%{state: "validated", at: "2026-12-16T12:00:00Z", note: "raw"}, "raw"]
      })

    assert payload.type == "cookies_raw_value"
    assert payload.owner == "assigned"
    assert payload.owner_hash =~ ~r/^[0-9a-f]{64}$/
    assert payload.token_hash =~ ~r/^[0-9a-f]{64}$/
    assert payload.files == 0
    assert payload.lines == 10_000_000
    assert payload.acknowledged_at == nil

    assert payload.transitions == [
             %{state: "validated", at: "2026-12-16T12:00:00Z"},
             %{state: "observed", at: nil}
           ]

    refute inspect(payload) =~ "operator@example.test"
    refute inspect(payload) =~ "raw-token-value"
  end

  test "destination stays in segment and on protected transport" do
    Application.put_env(:a_elite_estrangeira, :island_mode, true)
    assert SiemDispatcher.valid_url?("https://localhost:8443/alerts")
    assert SiemDispatcher.valid_url?("http://127.0.0.1:8080/alerts")
    refute SiemDispatcher.valid_url?("https://example.test/alerts")
    refute SiemDispatcher.valid_url?("http://localhost:8080/alerts#fragment")
    refute SiemDispatcher.valid_url?("https://user:pass@localhost/alerts")

    Application.put_env(:a_elite_estrangeira, :island_mode, false)
    assert SiemDispatcher.valid_url?("https://example.test/alerts")
    refute SiemDispatcher.valid_url?("http://example.test/alerts")
  end

  test "remote dispatch without authentication is refused" do
    previous = Application.get_env(:a_elite_estrangeira, SiemDispatcher)

    on_exit(fn ->
      if previous == nil do
        Application.delete_env(:a_elite_estrangeira, SiemDispatcher)
      else
        Application.put_env(:a_elite_estrangeira, SiemDispatcher, previous)
      end
    end)

    Application.put_env(:a_elite_estrangeira, :island_mode, false)

    Application.put_env(:a_elite_estrangeira, SiemDispatcher,
      url: "https://example.test/alerts",
      token: ""
    )

    assert {:error, :not_configured} = SiemDispatcher.dispatch(%{type: "cookies"})
  end
end
