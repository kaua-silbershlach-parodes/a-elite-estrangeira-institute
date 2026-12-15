defmodule AEliteEstrangeiraWeb.PageController do
  @moduledoc false

  use AEliteEstrangeiraWeb, :live_view

  embed_templates "page_html/*"

  def mount(_params, _session, socket) do
    {:ok, socket, layout: false}
  end

  def render(assigns) do
    home(assigns)
  end
end
