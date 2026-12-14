defmodule AEliteEstrangeiraWeb.OrdoElitisExtranaeOEELiveTest do
  use AEliteEstrangeiraWeb.ConnCase, async: true

  import Phoenix.LiveViewTest

  test "GET /ordo_elitis_extranae_o_e_e renders the page", %{conn: conn} do
    {:ok, _view, html} = live(conn, ~p"/ordo_elitis_extranae_o_e_e")
    assert html =~ "Ordo Elitis Extranae O E E"
  end
end
