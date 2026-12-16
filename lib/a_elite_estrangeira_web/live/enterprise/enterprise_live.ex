defmodule AEliteEstrangeiraWeb.EnterpriseLive do
  @moduledoc """
  Enterprise screen rendered by LiveView.

  The form guard that illuminati-site-enterprise-form.js applied in the browser
  is now the LiveView submit event through IlluminatiSiteEnterpriseForm:
  submission is held on the server and never reaches the URL.
  """

  use AEliteEstrangeiraWeb, :live_view

  alias AEliteEstrangeiraWeb.IlluminatiSiteEnterpriseForm

  def mount(_params, _session, socket), do: {:ok, socket}

  def handle_event("enterprise_form_guard", params, socket) do
    IlluminatiSiteEnterpriseForm.handle_submit(params, socket)
  end

  def render(assigns) do
    ~H"""
    <main class={IlluminatiSiteEnterpriseForm.scope_class()}>
      <form {IlluminatiSiteEnterpriseForm.form_attrs()}></form>
    </main>
    """
  end
end
