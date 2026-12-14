defmodule AEliteEstrangeiraWeb.PageControllerTest do
  use AEliteEstrangeiraWeb.ConnCase

  import Phoenix.LiveViewTest

  test "GET / renders the home page", %{conn: conn} do
    {:ok, _view, html} = live(conn, ~p"/")
    assert html =~ "A Elite Estrangeira"
  end
end
