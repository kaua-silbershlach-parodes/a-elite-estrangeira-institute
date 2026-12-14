defmodule AEliteEstrangeiraWeb.IlluminatiInvictiScannerLiveTest do
  use AEliteEstrangeiraWeb.ConnCase, async: false

  import ExUnit.CaptureLog
  import Phoenix.LiveViewTest

  require Logger

  alias AEliteEstrangeira.Alerts
  alias AEliteEstrangeira.Invicti

  setup do
    old_key = Application.get_env(:a_elite_estrangeira, :invicti_api_key)
    old_url = Application.get_env(:a_elite_estrangeira, :invicti_api_url)
    old_saved_at = Application.get_env(:a_elite_estrangeira, :invicti_key_saved_at)
    old_failed = Application.get_env(:a_elite_estrangeira, :invicti_failed_connects)
    old_lockout = Application.get_env(:a_elite_estrangeira, :invicti_lockout_until)
    old_circuit_failures = Application.get_env(:a_elite_estrangeira, :invicti_circuit_failures)
    old_circuit_open = Application.get_env(:a_elite_estrangeira, :invicti_circuit_open_until)

    on_exit(fn ->
      if old_key == nil,
        do: Application.delete_env(:a_elite_estrangeira, :invicti_api_key),
        else: Application.put_env(:a_elite_estrangeira, :invicti_api_key, old_key)

      if old_url == nil,
        do: Application.delete_env(:a_elite_estrangeira, :invicti_api_url),
        else: Application.put_env(:a_elite_estrangeira, :invicti_api_url, old_url)

      if old_saved_at == nil,
        do: Application.delete_env(:a_elite_estrangeira, :invicti_key_saved_at),
        else:
          Application.put_env(:a_elite_estrangeira, :invicti_key_saved_at, old_saved_at)

      if old_failed == nil,
        do: Application.delete_env(:a_elite_estrangeira, :invicti_failed_connects),
        else: Application.put_env(:a_elite_estrangeira, :invicti_failed_connects, old_failed)

      if old_lockout == nil,
        do: Application.delete_env(:a_elite_estrangeira, :invicti_lockout_until),
        else: Application.put_env(:a_elite_estrangeira, :invicti_lockout_until, old_lockout)

      if old_circuit_failures == nil,
        do: Application.delete_env(:a_elite_estrangeira, :invicti_circuit_failures),
        else:
          Application.put_env(
            :a_elite_estrangeira,
            :invicti_circuit_failures,
            old_circuit_failures
          )

      if old_circuit_open == nil,
        do: Application.delete_env(:a_elite_estrangeira, :invicti_circuit_open_until),
        else:
          Application.put_env(
            :a_elite_estrangeira,
            :invicti_circuit_open_until,
            old_circuit_open
          )
    end)

    :ok
  end

  setup do
    old_level = Logger.level()
    Logger.configure(level: :info)
    Alerts.reset()
    on_exit(fn -> Logger.configure(level: old_level) end)
    :ok
  end

  test "a rejected connect logs only the host, never the full URL", %{conn: conn} do
    log =
      capture_log(fn ->
        {:ok, view, _html} = live(conn, ~p"/illuminati-invicti-scanner")

        view
        |> form("form",
          api_url: "https://operator:s3cret-pw@attacker.example.com/api/v1",
          api_key: "key"
        )
        |> render_submit()

        assert has_element?(view, "p", "Error: Invalid API URL")
        Process.sleep(50)
      end)

    refute log =~ "s3cret-pw"
    refute log =~ "operator:s3cret-pw"
    assert log =~ "audit category=connect type=rejected event=attacker.example.com result=denied"
  end

  test "GET /illuminati-invicti-scanner renders the connect form", %{conn: conn} do
    {:ok, _view, html} = live(conn, ~p"/illuminati-invicti-scanner")
    assert html =~ "Illuminati Invicti Scanner"
    assert html =~ "api_url"
    assert html =~ "api_key"
    assert html =~ "Connect"
  end

  test "the saved key is never rendered in the page", %{conn: conn} do
    Invicti.put_key("secret-key-value")
    Application.put_env(:a_elite_estrangeira, :invicti_api_url, "http://127.0.0.1:0/api/v1")
    {:ok, _view, html} = live(conn, ~p"/illuminati-invicti-scanner")
    refute html =~ "secret-key-value"
  end

  test "an expired key does not auto-connect", %{conn: conn} do
    Invicti.put_key("secret-key-value")

    Application.put_env(
      :a_elite_estrangeira,
      :invicti_key_saved_at,
      System.system_time(:second) - 31 * 60
    )

    Application.put_env(:a_elite_estrangeira, :invicti_api_url, "http://127.0.0.1:0/api/v1")
    {:ok, _view, html} = live(conn, ~p"/illuminati-invicti-scanner")
    assert html =~ "Connect"
    refute html =~ "Connected"
    assert Invicti.get_key() == ""
  end

  test "connect rejects a non-localhost API URL", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/illuminati-invicti-scanner")

    view
    |> form("form", api_url: "http://169.254.169.254/latest/meta-data/", api_key: "key")
    |> render_submit()

    assert has_element?(view, "p", "Error: Invalid API URL")
  end

  test "connect rejects an API URL without a localhost host", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/illuminati-invicti-scanner")

    view
    |> form("form", api_url: "https://attacker.example.com/api/v1", api_key: "key")
    |> render_submit()

    assert has_element?(view, "p", "Error: Invalid API URL")
  end

  test "five failed connects lock out the next attempt", %{conn: conn} do
    {:ok, port, listen, pid} = AEliteEstrangeira.TestHttpServer.start(401)

    try do
      Application.delete_env(:a_elite_estrangeira, :invicti_circuit_failures)
      Application.delete_env(:a_elite_estrangeira, :invicti_circuit_open_until)
      Application.delete_env(:a_elite_estrangeira, :invicti_failed_connects)
      Application.delete_env(:a_elite_estrangeira, :invicti_lockout_until)

      Application.put_env(
        :a_elite_estrangeira,
        :invicti_api_url,
        "http://127.0.0.1:#{port}/api/v1"
      )

      {:ok, view, _html} = live(conn, ~p"/illuminati-invicti-scanner")

      for _ <- 1..5 do
        view
        |> form("form", api_url: "http://127.0.0.1:#{port}/api/v1", api_key: "bad-key")
        |> render_submit()
      end

      view
      |> form("form", api_url: "http://127.0.0.1:#{port}/api/v1", api_key: "bad-key")
      |> render_submit()

      assert has_element?(view, "p", "Error: Too many failed attempts. Try again later.")
    after
      AEliteEstrangeira.TestHttpServer.stop(listen, pid)
    end
  end

  test "transport failures do not lock out the next attempt", %{conn: conn} do
    Application.delete_env(:a_elite_estrangeira, :invicti_circuit_failures)
    Application.delete_env(:a_elite_estrangeira, :invicti_circuit_open_until)
    Application.delete_env(:a_elite_estrangeira, :invicti_failed_connects)
    Application.delete_env(:a_elite_estrangeira, :invicti_lockout_until)

    Application.put_env(:a_elite_estrangeira, :invicti_api_url, "http://127.0.0.1:0/api/v1")
    {:ok, view, _html} = live(conn, ~p"/illuminati-invicti-scanner")

    for _ <- 1..5 do
      view
      |> form("form", api_url: "http://127.0.0.1:0/api/v1", api_key: "bad-key")
      |> render_submit()
    end

    view
    |> form("form", api_url: "http://127.0.0.1:0/api/v1", api_key: "bad-key")
    |> render_submit()

    refute has_element?(view, "p", "Error: Too many failed attempts. Try again later.")
  end
end
