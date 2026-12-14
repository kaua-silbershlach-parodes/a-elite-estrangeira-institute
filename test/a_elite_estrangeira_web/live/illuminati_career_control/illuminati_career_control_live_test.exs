defmodule AEliteEstrangeiraWeb.IlluminatiCareerControlLiveTest do
  use AEliteEstrangeiraWeb.ConnCase, async: true

  import Phoenix.LiveViewTest

  test "GET /illuminati-career-control renders the page", %{conn: conn} do
    {:ok, _view, html} = live(conn, ~p"/illuminati-career-control")
    assert html =~ "Illuminati Career Control"
  end
end
