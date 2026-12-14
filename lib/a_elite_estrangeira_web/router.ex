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
    live "/illuminati-dark-web-monitoring", IlluminatiDarkWebMonitoringLive
    live "/illuminati-invicti-scanner", IlluminatiInvictiScannerLive
    live "/illuminati-invicti-browser", IlluminatiInvictiBrowserLive
    live "/intelligence-writing-engine", IntelligenceWritingEngineLive
    live "/biblos-tenebraes-treasure", BiblosTenebraesTreasureLive
    live "/illuminati-whatsapp-foundation", IlluminatiWhatsAppFoundationLive
    live "/specialai-collaboration-solutions", SpecialAICollaborationSolutionsLive
  end

  scope "/api", AEliteEstrangeiraWeb do
    pipe_through :api
  end
end
