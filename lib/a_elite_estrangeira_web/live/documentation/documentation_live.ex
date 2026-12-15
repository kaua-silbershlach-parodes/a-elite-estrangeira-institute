defmodule AEliteEstrangeiraWeb.DocumentationLive do
  use AEliteEstrangeiraWeb, :live_view
  def mount(_params,_session,socket), do: {:ok, socket}
  def render(assigns), do: ~H"""
  <main></main>
  """
end
