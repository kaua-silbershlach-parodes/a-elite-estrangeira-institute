defmodule AEliteEstrangeiraWeb.PricingLive do
  @moduledoc """
  Pricing screen rendered by LiveView.

  First SPA screen moved to the server: the route is a real Phoenix
  route and the feature search runs through IlluminatiSitePricingSearch
  instead of illuminati-site-pricing-search.js. The comparison content itself
  still comes from the original page source, so the scope renders
  empty until that content is wired in.
  """

  use AEliteEstrangeiraWeb, :live_view

  alias AEliteEstrangeiraWeb.IlluminatiSitePricingSearch

  def mount(_params, _session, socket) do
    {:ok, assign(socket, query: "", classified: IlluminatiSitePricingSearch.classify([]))}
  end

  def handle_event("pricing_search", %{"q" => query}, socket) do
    {:noreply, assign(socket, query: query)}
  end

  def render(assigns) do
    ~H"""
    <main class={IlluminatiSitePricingSearch.scope_class()}>
      <form phx-change="pricing_search">
        <input
          type="search"
          name="q"
          value={@query}
          placeholder={IlluminatiSitePricingSearch.input_placeholder_prefix()}
        />
      </form>
      <%= if @query != "" and not IlluminatiSitePricingSearch.filter(@classified, @query).any_group do %>
        <div class={IlluminatiSitePricingSearch.no_results_class()}>
          <div class={IlluminatiSitePricingSearch.no_results_message_class()}>
            {IlluminatiSitePricingSearch.no_results_message(@query)}
          </div>
        </div>
      <% end %>
    </main>
    """
  end
end
