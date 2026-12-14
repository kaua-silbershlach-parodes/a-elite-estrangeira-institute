defmodule AEliteEstrangeiraWeb.Router do
  use AEliteEstrangeiraWeb, :router

  pipeline :browser do
    plug :accepts, ["html"]
    plug :fetch_session
    plug :fetch_live_flash
    plug :protect_from_forgery
  end

  pipeline :api do
    plug :accepts, ["json"]
  end

  scope "/", AEliteEstrangeiraWeb do
    pipe_through :browser
  end

  scope "/api", AEliteEstrangeiraWeb do
    pipe_through :api
  end
end
