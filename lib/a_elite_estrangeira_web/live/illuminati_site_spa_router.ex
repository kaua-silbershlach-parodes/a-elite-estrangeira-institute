defmodule AEliteEstrangeiraWeb.IlluminatiSiteSpaRouter do
  @moduledoc """
  SPA navigation state machine owned by the server.

  Converted from illuminati-site-spa-router.js. The script keeps the URL at "/"
  and stores the current route id in history.state.eliteRoute, swaps
  the home region for fetched route content or a full-page frame, and
  tags account anchors so login/signup open without a page load.

  This module owns the same decisions as data and pure functions: which
  route a target resolves to, what history state a transition writes,
  and which account view or signup type an anchor opens. DOM swapping,
  frame warming, CSS loading and highlight pinning remain browser
  behavior until the shell renders routes from the server.
  """

  alias AEliteEstrangeiraWeb.IlluminatiSiteRouteState

  @history_key "eliteRoute"
  @account_class "elite-account-spa-active"
  @root_path "/"
  @signup_tipos ["pessoal", "crianca", "empresa"]

  def history_key, do: @history_key
  def account_class, do: @account_class
  def root_path, do: @root_path
  def signup_tipos, do: @signup_tipos

  @doc "Initial router state: home route, no account view."
  def initial_state, do: %{current: "home", account_view: nil, signup_tipo: nil}

  @doc "Resolves a data-elite-target path to its route, or nil."
  def resolve_target(path), do: IlluminatiSiteRouteState.by_path(path)

  @doc "How a route renders: :home, :account, :frame, :content or :shell."
  def render_mode(%{id: "home"}), do: :home
  def render_mode(%{content: "account"}), do: :account
  def render_mode(%{full_page: _}), do: :frame
  def render_mode(%{content_url: _}), do: :content
  def render_mode(%{}), do: :shell

  @doc "History state written on a route transition; URL stays at root."
  def history_state(state, route_id) do
    Map.put(state, @history_key, route_id)
  end

  @doc "Route id restored from history state on popstate, defaulting home."
  def route_from_history(state) when is_map(state) do
    case Map.get(state, @history_key) do
      id when is_binary(id) -> if IlluminatiSiteRouteState.by_id(id), do: id, else: "home"
      _ -> "home"
    end
  end

  def route_from_history(_state), do: "home"

  @doc """
  Account anchor classification, mirroring the script tagging:
  /login and /signup open account views; a valid tipo parameter opens
  signup with that type preselected.
  """
  def account_anchor("/login"), do: {:view, "login"}
  def account_anchor("/signup"), do: {:view, "signup"}

  def account_anchor(path) when is_binary(path) do
    uri = URI.parse(path)

    with "/signup" <- uri.path,
         %{"tipo" => tipo} <- URI.decode_query(uri.query || ""),
         true <- tipo in @signup_tipos do
      {:tipo, tipo}
    else
      _ -> nil
    end
  end

  def account_anchor(_path), do: nil

  @doc "Unload guard is armed only while an account view is active."
  def unload_guard?(%{account_view: view}), do: view in ["login", "signup"]
end
