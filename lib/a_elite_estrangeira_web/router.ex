defmodule AEliteEstrangeiraWeb.Router do
  use AEliteEstrangeiraWeb, :router

  pipeline :browser do
    plug :accepts, ["html"]
    plug :fetch_session
    plug :fetch_live_flash
    plug :put_root_layout, html: {AEliteEstrangeiraWeb.Layouts, :root}
    plug :protect_from_forgery
  end

  pipeline :api do
    plug :accepts, ["json"]
  end

  scope "/", AEliteEstrangeiraWeb do
    pipe_through :browser

    live "/", PageController
    live "/illuminati-dwb-monitoring", IlluminatiDwbMonitoringLive
    live "/illuminati-invicti-scanner", IlluminatiInvictiScannerLive
    live "/illuminati-invicti-browser", IlluminatiInvictiBrowserLive
    live "/illuminati-writing-engine", IlluminatiWritingEngineLive
    live "/illuminati-whatsapp-leads", IlluminatiWhatsAppLeadsLive
    live "/illuminati-career-control", IlluminatiCareerControlLive
    live "/illuminati-mission-control", IlluminatiMissionControlLive
    live "/documentation", DocumentationLive
    live "/pricing", PricingLive
    live "/companies", EnterpriseLive
    live "/contact/sales", SalesLive
    get "/:page", SiteController, :page
  end

  scope "/", AEliteEstrangeiraWeb do
    get "/elite-js/:file", SiteController, :script
  end

  scope "/api", AEliteEstrangeiraWeb do
    pipe_through :api
    get "/navigation", SiteController, :navigation
    get "/session", SiteController, :session
    get "/v1/institute/state", Api.V1.InstituteStateController, :show
    post "/v1/session-alerts", Api.V1.SessionAlertController, :create
  end
end

