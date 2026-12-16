defmodule AEliteEstrangeiraWeb.PageController do
  @moduledoc false

  use AEliteEstrangeiraWeb, :live_view

  embed_templates "page_html/*"

  def mount(_params, _session, socket) do
    {:ok, assign(socket, account_menu_open: false)}
  end

  def handle_event("toggle_account_menu", _params, socket) do
    {:noreply, assign(socket, account_menu_open: not socket.assigns.account_menu_open)}
  end

  def render(assigns) do
    home(assigns)
  end
end