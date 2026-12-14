defmodule AEliteEstrangeiraWeb.IlluminatiWritingEngineLiveTest do
  use AEliteEstrangeiraWeb.ConnCase, async: true

  import Phoenix.LiveViewTest

  test "GET /illuminati-writing-engine renders the page", %{conn: conn} do
    {:ok, _view, html} = live(conn, ~p"/illuminati-writing-engine")
    assert html =~ "Illuminati Writing Engine"
  end
end
