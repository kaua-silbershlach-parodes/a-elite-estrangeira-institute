defmodule AEliteEstrangeiraWeb.IlluminatiInvictiBrowserLiveTest do
  use AEliteEstrangeiraWeb.ConnCase, async: false

  import Phoenix.LiveViewTest

  setup do
    old_key = Application.get_env(:a_elite_estrangeira, :invicti_api_key)
    old_url = Application.get_env(:a_elite_estrangeira, :invicti_api_url)
    Application.put_env(:a_elite_estrangeira, :invicti_api_key, "test-key")
    Application.put_env(:a_elite_estrangeira, :invicti_api_url, "http://127.0.0.1:0/api/v1")

    on_exit(fn ->
      if old_key == nil,
        do: Application.delete_env(:a_elite_estrangeira, :invicti_api_key),
        else: Application.put_env(:a_elite_estrangeira, :invicti_api_key, old_key)

      if old_url == nil,
        do: Application.delete_env(:a_elite_estrangeira, :invicti_api_url),
        else: Application.put_env(:a_elite_estrangeira, :invicti_api_url, old_url)
    end)

    :ok
  end

  test "GET /illuminati-invicti-browser renders the page", %{conn: conn} do
    Application.put_env(:a_elite_estrangeira, :invicti_api_key, "")
    {:ok, _view, html} = live(conn, ~p"/illuminati-invicti-browser")
    assert html =~ "Illuminati Invicti Browser"
    assert html =~ "Connect first"
  end

  test "load_url normalizes the URL and pushes open_browser", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/illuminati-invicti-browser")
    render_submit(view, "load_url", %{"url" => "localhost:666"})
    assert_push_event(view, "open_browser", %{url: "https://localhost:666"})
  end

  test "load_url uses localhost for an empty URL", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/illuminati-invicti-browser")
    render_submit(view, "load_url", %{"url" => ""})
    assert_push_event(view, "open_browser", %{url: "https://localhost:666"})
  end

  test "load_url rejects an external URL that is not a target", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/illuminati-invicti-browser")
    html = render_submit(view, "load_url", %{"url" => "https://attacker.example.com"})
    assert html =~ "Invalid URL"
    refute_push_event(view, "open_browser", %{})
  end

  test "load_url rejects an invalid URL", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/illuminati-invicti-browser")
    html = render_submit(view, "load_url", %{"url" => "http://"})
    assert html =~ "Invalid URL"
    refute_push_event(view, "open_browser", %{})
  end

  test "load_url rejects a URL with embedded credentials", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/illuminati-invicti-browser")
    html = render_submit(view, "load_url", %{"url" => "https://operator:s3cret-pw@localhost:666"})
    assert html =~ "Invalid URL"
    refute_push_event(view, "open_browser", %{})
  end
end
