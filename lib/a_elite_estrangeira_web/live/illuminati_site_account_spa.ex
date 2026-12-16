defmodule AEliteEstrangeiraWeb.IlluminatiSiteAccountSpa do
  @moduledoc """
  Account view shell state owned by the server.

  Converted from illuminati-site-account-spa.js. The script fetches the login and
  signup templates same-origin, renders them inside a shadow host over
  the home page, keeps the URL at "/" with the view in
  history.state.eliteAccountView, and syncs the host theme from the
  elite-academy-theme preference. A language card in the same file
  stores the chosen code under elite-account-language.

  This module owns the view table, storage keys and transition rules.
  Shadow DOM rendering, template fetching/caching, focus and scroll
  restoration remain browser behavior until account pages render from
  the server.
  """

  @host_id "elite-account-spa-host"
  @state_key "eliteAccountView"
  @active_class "elite-account-spa-active"
  @theme_key "elite-academy-theme"
  @language_key "elite-account-language"
  @views %{"login" => "/login.html", "signup" => "/signup.html"}
  @fetch_headers %{"Accept" => "text/html", "X-Elite-View" => "spa"}

  def host_id, do: @host_id
  def state_key, do: @state_key
  def active_class, do: @active_class
  def theme_key, do: @theme_key
  def language_key, do: @language_key
  def views, do: @views
  def fetch_headers, do: @fetch_headers

  @doc "Template URL for an account view, or nil for home/unknown."
  def template_url(view), do: Map.get(@views, view)

  @doc "Valid transition targets: home plus the account views."
  def valid_view?(view), do: view == "home" or Map.has_key?(@views, view)

  @doc "Initial shell state."
  def initial_state, do: %{current: "home", generation: 0, home_scroll: 0}

  @doc """
  Transition rule from the script: unknown views and no-op transitions
  are ignored; opening a view bumps the generation so stale template
  loads are discarded; closing returns home and also bumps it.
  """
  def transition(%{current: current} = state, view) do
    cond do
      not valid_view?(view) -> state
      current == view -> state
      true -> %{state | current: view, generation: state.generation + 1}
    end
  end

  @doc "A template load may render only if its generation is still current."
  def renderable?(%{current: current, generation: generation}, view, load_generation) do
    current == view and generation == load_generation
  end

  @doc "Theme resolution: stored preference, system via media query, else light."
  def resolve_theme(preference, system_dark?) do
    case preference do
      "dark" -> "dark"
      "light" -> "light"
      "system" -> if system_dark?, do: "dark", else: "light"
      _ -> "light"
    end
  end

  @doc "In-shell link routing: account links switch view, root links go home."
  def shell_link("/login"), do: {:view, "login"}
  def shell_link("/signup"), do: {:view, "signup"}
  def shell_link("/"), do: {:view, "home"}
  def shell_link("#home"), do: {:view, "home"}
  def shell_link(_href), do: nil
end
