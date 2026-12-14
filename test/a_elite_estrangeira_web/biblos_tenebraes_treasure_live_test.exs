defmodule AEliteEstrangeiraWeb.BiblosTenebraesTreasureLiveTest do
  use AEliteEstrangeiraWeb.ConnCase, async: true

  import Phoenix.LiveViewTest

  test "GET /biblos-tenebraes-treasure renders the page", %{conn: conn} do
    {:ok, _view, html} = live(conn, ~p"/biblos-tenebraes-treasure")
    assert html =~ "Biblos Tenebraes Treasure"
  end
end
