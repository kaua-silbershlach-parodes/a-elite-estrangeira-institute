defmodule AEliteEstrangeiraWeb.PageController do
  @moduledoc false

  use AEliteEstrangeiraWeb, :live_view

  embed_templates "page_html/*"

  def mount(params, session, socket) do
    language =
      AEliteEstrangeiraWeb.Plugs.EliteSiteI18n.language(
        params["lang"] || session["elite_language"]
      )

    {:ok,
     assign(socket,
       account_menu_open: false,
       language_open: false,
       elite_language: language
     )}
  end

  def handle_event("toggle_account_menu", _params, socket) do
    {:noreply, assign(socket, account_menu_open: not socket.assigns.account_menu_open)}
  end

  def handle_event("toggle_language_card", _params, socket) do
    {:noreply, assign(socket, language_open: not socket.assigns.language_open)}
  end

  def handle_event("select_language", %{"code" => code}, socket) do
    language = AEliteEstrangeiraWeb.Plugs.EliteSiteI18n.language(code)
    {:noreply, redirect(socket, to: "/?lang=" <> language)}
  end

  def render(assigns) do
    home(assigns)
  end
end
