defmodule AEliteEstrangeiraWeb.IntelligenceWritingEngineLiveTest do
  use AEliteEstrangeiraWeb.ConnCase, async: true

  import Phoenix.LiveViewTest

  test "GET /intelligence-writing-engine renders the page", %{conn: conn} do
    {:ok, _view, html} = live(conn, ~p"/intelligence-writing-engine")
    assert html =~ "Intelligence Writing Engine"
  end
end
