defmodule AEliteEstrangeiraWeb.CompaniesLive do
  use AEliteEstrangeiraWeb, :live_view
  def mount(_p,_s,socket), do: {:ok, socket, layout: false}
  def render(assigns), do: ~H"""
  <main></main>
  """
end
