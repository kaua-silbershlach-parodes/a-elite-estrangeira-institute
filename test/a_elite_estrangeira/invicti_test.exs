defmodule AEliteEstrangeira.InvictiTest do
  use ExUnit.Case, async: false

  import ExUnit.CaptureLog

  alias AEliteEstrangeira.Invicti

  setup do
    old_key = Application.get_env(:a_elite_estrangeira, :invicti_api_key)
    old_saved_at = Application.get_env(:a_elite_estrangeira, :invicti_key_saved_at)
    old_failures = Application.get_env(:a_elite_estrangeira, :invicti_circuit_failures)
    old_open_until = Application.get_env(:a_elite_estrangeira, :invicti_circuit_open_until)
    old_island = Application.get_env(:a_elite_estrangeira, :island_mode)
    old_fps = Application.get_env(:a_elite_estrangeira, :invicti_cert_fingerprints)

    Application.put_env(:a_elite_estrangeira, :island_mode, true)
    Application.delete_env(:a_elite_estrangeira, :invicti_cert_fingerprints)

    on_exit(fn ->
      if old_key == nil,
        do: Application.delete_env(:a_elite_estrangeira, :invicti_api_key),
        else: Application.put_env(:a_elite_estrangeira, :invicti_api_key, old_key)

      if old_saved_at == nil,
        do: Application.delete_env(:a_elite_estrangeira, :invicti_key_saved_at),
        else:
          Application.put_env(:a_elite_estrangeira, :invicti_key_saved_at, old_saved_at)

      if old_failures == nil,
        do: Application.delete_env(:a_elite_estrangeira, :invicti_circuit_failures),
        else:
          Application.put_env(:a_elite_estrangeira, :invicti_circuit_failures, old_failures)

      if old_open_until == nil,
        do: Application.delete_env(:a_elite_estrangeira, :invicti_circuit_open_until),
        else:
          Application.put_env(
            :a_elite_estrangeira,
            :invicti_circuit_open_until,
            old_open_until
          )

      if old_island == nil,
        do: Application.delete_env(:a_elite_estrangeira, :island_mode),
        else: Application.put_env(:a_elite_estrangeira, :island_mode, old_island)

      if old_fps == nil,
        do: Application.delete_env(:a_elite_estrangeira, :invicti_cert_fingerprints),
        else:
          Application.put_env(:a_elite_estrangeira, :invicti_cert_fingerprints, old_fps)
    end)

    :ok
  end

  test "three consecutive transport failures open the circuit" do
    Application.delete_env(:a_elite_estrangeira, :invicti_circuit_failures)
    Application.delete_env(:a_elite_estrangeira, :invicti_circuit_open_until)

    for _ <- 1..3 do
      assert {:error, "API request failed"} =
               Invicti.list_targets("key", "http://127.0.0.1:0/api/v1")
    end

    open_until = Application.get_env(:a_elite_estrangeira, :invicti_circuit_open_until, 0)
    assert open_until > System.system_time(:second)

    assert {:error, "API request failed"} =
             Invicti.list_targets("key", "http://127.0.0.1:0/api/v1")
  end

  test "valid_url? accepts localhost and loopback" do
    assert Invicti.valid_url?("https://localhost:3443/api/v1")
    assert Invicti.valid_url?("http://127.0.0.1:3443/api/v1")
  end

  test "valid_url? rejects external hosts" do
    refute Invicti.valid_url?("https://attacker.example.com/api/v1")
    refute Invicti.valid_url?("http://169.254.169.254/latest/meta-data/")
    refute Invicti.valid_url?("not-a-url")
  end

  test "island_mode? is true by default" do
    Application.delete_env(:a_elite_estrangeira, :island_mode)
    assert Invicti.island_mode?()
    Application.put_env(:a_elite_estrangeira, :island_mode, true)
  end

  test "valid_url? accepts external hosts when island mode is off" do
    Application.put_env(:a_elite_estrangeira, :island_mode, false)
    assert Invicti.valid_url?("https://attacker.example.com/api/v1")
    assert Invicti.valid_url?("http://169.254.169.254/latest/meta-data/")
    assert Invicti.valid_url?("https://localhost:3443/api/v1")
  end

  test "valid_url? still rejects bad schemes and bad URLs when island mode is off" do
    Application.put_env(:a_elite_estrangeira, :island_mode, false)
    refute Invicti.valid_url?("ftp://attacker.example.com/api/v1")
    refute Invicti.valid_url?("not-a-url")
    refute Invicti.valid_url?("https://")
  end

  test "accepted_fingerprints defaults to the current fingerprint" do
    assert Invicti.accepted_fingerprints() == [
             "45a08cc96eee93324295f56ba5d2ae75ae729d43d94f4ecb4ff458d35188465a"
           ]
  end

  test "fingerprint_accepted? accepts the current fingerprint" do
    assert Invicti.fingerprint_accepted?(
             "45a08cc96eee93324295f56ba5d2ae75ae729d43d94f4ecb4ff458d35188465a"
           )
  end

  test "fingerprint_accepted? accepts an uppercase fingerprint" do
    assert Invicti.fingerprint_accepted?(
             "45A08CC96EEE93324295F56BA5D2AE75AE729D43D94F4ECB4FF458D35188465A"
           )
  end

  test "fingerprint rotation accepts old and new fingerprints" do
    new_fp = String.duplicate("ab", 32)

    Application.put_env(:a_elite_estrangeira, :invicti_cert_fingerprints, [
      "45a08cc96eee93324295f56ba5d2ae75ae729d43d94f4ecb4ff458d35188465a",
      new_fp
    ])

    assert Invicti.fingerprint_accepted?(
             "45a08cc96eee93324295f56ba5d2ae75ae729d43d94f4ecb4ff458d35188465a"
           )

    assert Invicti.fingerprint_accepted?(new_fp)
    refute Invicti.fingerprint_accepted?(String.duplicate("cd", 32))
  end

  test "fingerprint_accepted? rejects a fingerprint not in the list" do
    refute Invicti.fingerprint_accepted?(String.duplicate("cd", 32))
    refute Invicti.fingerprint_accepted?(nil)
    refute Invicti.fingerprint_accepted?(123)
  end

  test "get_key returns an empty string when no key is stored" do
    Invicti.clear_key()
    assert Invicti.get_key() == ""
  end

  test "get_key returns a fresh key and clear_key removes it" do
    Invicti.put_key("test-key")
    assert Invicti.get_key() == "test-key"
    Invicti.clear_key()
    assert Invicti.get_key() == ""
  end

  test "get_key expires a key older than 30 minutes" do
    Invicti.put_key("test-key")

    Application.put_env(
      :a_elite_estrangeira,
      :invicti_key_saved_at,
      System.system_time(:second) - 31 * 60
    )

    assert Invicti.get_key() == ""
  end

  test "list_targets rejects a non-localhost base URL" do
    assert {:error, "Invalid API URL"} =
             Invicti.list_targets("key", "http://169.254.169.254/latest/meta-data/")
  end

  test "list_targets rejects an external host" do
    assert {:error, "Invalid API URL"} =
             Invicti.list_targets("key", "https://attacker.example.com/api/v1")
  end

  test "get_scan rejects a non-UUID scan ID" do
    assert {:error, "Invalid scan ID"} =
             Invicti.get_scan("key", "../../targets", "https://localhost:3443/api/v1")
  end

  test "stop_scan rejects a non-UUID scan ID" do
    assert {:error, "Invalid scan ID"} =
             Invicti.stop_scan("key", "not-a-uuid", "https://localhost:3443/api/v1")
  end

  test "get_scan rejects a non-localhost base URL before the scan ID" do
    assert {:error, "Invalid API URL"} =
             Invicti.get_scan(
               "key",
               "6ddefdda-8e0e-4c74-8688-bcf8e87254e1",
               "https://attacker.example.com/api/v1"
             )
  end

  test "list_targets returns a generic error without leaking the failure" do
    assert {:error, "API request failed"} =
             Invicti.list_targets("key", "http://127.0.0.1:0/api/v1")
  end

  test "list_targets returns :unauthorized for a 401 response" do
    {:ok, port, listen, pid} = AEliteEstrangeira.TestHttpServer.start(401)

    try do
      Application.delete_env(:a_elite_estrangeira, :invicti_circuit_failures)
      Application.delete_env(:a_elite_estrangeira, :invicti_circuit_open_until)

      assert {:error, :unauthorized} =
               Invicti.list_targets("key", "http://127.0.0.1:#{port}/api/v1")
    after
      AEliteEstrangeira.TestHttpServer.stop(listen, pid)
    end
  end

  test "list_scans drops a scan whose current_session status is not a string" do
    body =
      Jason.encode!(%{
        "scans" => [
          %{
            "scan_id" => "6ddefdda-8e0e-4c74-8688-bcf8e87254e1",
            "status" => "completed",
            "target_id" => "11111111-1111-1111-1111-111111111111",
            "current_session" => %{"status" => %{"weird" => true}}
          },
          %{
            "scan_id" => "6ddefdda-8e0e-4c74-8688-bcf8e87254e2",
            "status" => "completed",
            "target_id" => "11111111-1111-1111-1111-111111111111",
            "current_session" => %{"status" => "processing"}
          }
        ]
      })

    {:ok, port, listen, pid} = AEliteEstrangeira.TestHttpServer.start(200, body)

    try do
      Application.delete_env(:a_elite_estrangeira, :invicti_circuit_failures)
      Application.delete_env(:a_elite_estrangeira, :invicti_circuit_open_until)

      assert {:ok, scans} = Invicti.list_scans("key", "http://127.0.0.1:#{port}/api/v1")
      assert length(scans) == 1
      assert hd(scans)["scan_id"] == "6ddefdda-8e0e-4c74-8688-bcf8e87254e2"
    after
      AEliteEstrangeira.TestHttpServer.stop(listen, pid)
    end
  end

  test "get_scan returns a well-formed scan" do
    body =
      Jason.encode!(%{
        "scan_id" => "6ddefdda-8e0e-4c74-8688-bcf8e87254e1",
        "status" => "completed",
        "target_id" => "11111111-1111-1111-1111-111111111111",
        "current_session" => %{"status" => "processing"}
      })

    {:ok, port, listen, pid} = AEliteEstrangeira.TestHttpServer.start(200, body)

    try do
      Application.delete_env(:a_elite_estrangeira, :invicti_circuit_failures)
      Application.delete_env(:a_elite_estrangeira, :invicti_circuit_open_until)

      assert {:ok, scan} =
               Invicti.get_scan(
                 "key",
                 "6ddefdda-8e0e-4c74-8688-bcf8e87254e1",
                 "http://127.0.0.1:#{port}/api/v1"
               )

      assert scan["scan_id"] == "6ddefdda-8e0e-4c74-8688-bcf8e87254e1"
    after
      AEliteEstrangeira.TestHttpServer.stop(listen, pid)
    end
  end

  test "get_scan rejects a scan whose current_session status is not a string" do
    body =
      Jason.encode!(%{
        "scan_id" => "6ddefdda-8e0e-4c74-8688-bcf8e87254e1",
        "status" => "completed",
        "target_id" => "11111111-1111-1111-1111-111111111111",
        "current_session" => %{"status" => %{"weird" => true}}
      })

    {:ok, port, listen, pid} = AEliteEstrangeira.TestHttpServer.start(200, body)

    try do
      Application.delete_env(:a_elite_estrangeira, :invicti_circuit_failures)
      Application.delete_env(:a_elite_estrangeira, :invicti_circuit_open_until)

      assert {:error, "API request failed"} =
               Invicti.get_scan(
                 "key",
                 "6ddefdda-8e0e-4c74-8688-bcf8e87254e1",
                 "http://127.0.0.1:#{port}/api/v1"
               )
    after
      AEliteEstrangeira.TestHttpServer.stop(listen, pid)
    end
  end

  test "error_message maps :unauthorized to the generic message" do
    assert Invicti.error_message(:unauthorized) == "API request failed"
    assert Invicti.error_message("API request failed") == "API request failed"
  end

  test "list_targets caps a large API error body in the log" do
    body = Jason.encode!(%{"error" => String.duplicate("a", 1000)})

    {:ok, port, listen, pid} = AEliteEstrangeira.TestHttpServer.start(500, body)

    try do
      Application.delete_env(:a_elite_estrangeira, :invicti_circuit_failures)
      Application.delete_env(:a_elite_estrangeira, :invicti_circuit_open_until)

      log =
        capture_log(fn ->
          assert {:error, "API request failed"} =
                   Invicti.list_targets("key", "http://127.0.0.1:#{port}/api/v1")
        end)

      assert log =~ "invicti api http_error status=500 body="
      assert log =~ String.duplicate("a", 100)
      refute log =~ String.duplicate("a", 300)
    after
      AEliteEstrangeira.TestHttpServer.stop(listen, pid)
    end
  end

  test "create_scan caps a large invalid scan id in the log" do
    body = Jason.encode!(%{"scan_id" => String.duplicate("b", 1000)})

    {:ok, port, listen, pid} = AEliteEstrangeira.TestHttpServer.start(200, body)

    try do
      Application.delete_env(:a_elite_estrangeira, :invicti_circuit_failures)
      Application.delete_env(:a_elite_estrangeira, :invicti_circuit_open_until)

      log =
        capture_log(fn ->
          assert {:error, "API request failed"} =
                   Invicti.create_scan(
                     "key",
                     "11111111-1111-1111-1111-111111111111",
                     "http://127.0.0.1:#{port}/api/v1"
                   )
        end)

      assert log =~ "invicti api invalid scan_id="
      assert log =~ String.duplicate("b", 100)
      refute log =~ String.duplicate("b", 300)
    after
      AEliteEstrangeira.TestHttpServer.stop(listen, pid)
    end
  end
end
