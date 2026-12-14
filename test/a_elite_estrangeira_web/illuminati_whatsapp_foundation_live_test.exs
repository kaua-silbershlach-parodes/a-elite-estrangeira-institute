defmodule AEliteEstrangeiraWeb.IlluminatiWhatsAppFoundationLiveTest do
  use AEliteEstrangeiraWeb.ConnCase, async: true

  import Phoenix.LiveViewTest

  test "GET /illuminati-whatsapp-foundation renders the page", %{conn: conn} do
    {:ok, _view, html} = live(conn, ~p"/illuminati-whatsapp-foundation")
    assert html =~ "Illuminati WhatsApp Foundation"
  end
end
