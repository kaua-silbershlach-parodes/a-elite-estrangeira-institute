defmodule AEliteEstrangeiraWeb.OrdoElitisExtranaeOEELiveTest do
  use AEliteEstrangeiraWeb.ConnCase, async: true

  import Phoenix.LiveViewTest

  test "GET /ordo-elitis-extranae-o-e-e renders the page", %{conn: conn} do
    {:ok, _view, html} = live(conn, ~p"/ordo-elitis-extranae-o-e-e")
    assert html =~ "Ordo Elitis Extranae O E E"
  end
end
