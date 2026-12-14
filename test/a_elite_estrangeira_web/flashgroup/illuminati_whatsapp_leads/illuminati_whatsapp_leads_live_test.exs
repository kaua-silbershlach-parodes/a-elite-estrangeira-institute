defmodule AEliteEstrangeiraWeb.IlluminatiWhatsAppLeadsLiveTest do
  use AEliteEstrangeiraWeb.ConnCase, async: true

  import Phoenix.LiveViewTest

  test "GET /illuminati-whatsapp-leads renders the page", %{conn: conn} do
    {:ok, _view, html} = live(conn, ~p"/illuminati-whatsapp-leads")
    assert html =~ "Illuminati WhatsApp Leads"
  end
end
