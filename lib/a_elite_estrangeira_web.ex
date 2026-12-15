defmodule AEliteEstrangeiraWeb do
  @moduledoc false

  defmacro __using__(which)
           when which in [
                  :router,
                  :channel,
                  :controller,
                  :live_view,
                  :live_component,
                  :html,
                  :verified_routes
                ] do
    apply(__MODULE__, which, [])
  end

  defmacro __using__(which) do
    raise ArgumentError,
      "unknown AEliteEstrangeiraWeb usage #{inspect(which)}, expected one of: :router, :channel, :controller, :live_view, :live_component, :html, :verified_routes"
  end

  def static_paths, do: ~w(assets fonts images src footer navigation yESTcHKUyuk1b3x5fdUBKg.ico robots.txt audio-experience-elite-sound.js sound-toggle.js NxQEvVh8bqucGd42ozMQGhytaLTtH1X9Yb6dn79RdeQxFTsB-MXJDoJeQktip_osioPDESqps608yqhvlrvVJw.css enterprise.html pricing.html sales.html login.html signup.html index.html)

  def router do
    quote do
      use Phoenix.Router, helpers: false

      import Plug.Conn
      import Phoenix.Controller
      import Phoenix.LiveView.Router
    end
  end

  def channel do
    quote do
      use Phoenix.Channel
    end
  end

  def controller do
    quote do
      use Phoenix.Controller, formats: [:html, :json]

      import Plug.Conn

      unquote(verified_routes())
    end
  end

  def live_view do
    quote do
      use Phoenix.LiveView

      unquote(html_helpers())
    end
  end

  def live_component do
    quote do
      use Phoenix.LiveComponent

      unquote(html_helpers())
    end
  end

  def html do
    quote do
      use Phoenix.Component

      import Phoenix.Controller,
        only: [get_csrf_token: 0, view_module: 1, view_template: 1]

      unquote(html_helpers())
    end
  end

  defp html_helpers do
    quote do
      import Phoenix.HTML

      alias Phoenix.LiveView.JS

      unquote(verified_routes())
    end
  end

  def verified_routes do
    quote do
      use Phoenix.VerifiedRoutes,
        endpoint: AEliteEstrangeiraWeb.Endpoint,
        router: AEliteEstrangeiraWeb.Router,
        statics: AEliteEstrangeiraWeb.static_paths()
    end
  end
end
