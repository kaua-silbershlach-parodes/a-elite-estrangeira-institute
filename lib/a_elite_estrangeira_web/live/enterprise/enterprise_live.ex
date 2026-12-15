defmodule AEliteEstrangeiraWeb.EnterpriseLive do
  @moduledoc """
  Enterprise screen rendered by LiveView.

  The form guard that elite-enterprise-form.js applied in the browser
  is now the LiveView submit event through EliteEnterpriseForm:
  submission is held on the server and never reaches the URL.
  """

  use AEliteEstrangeiraWeb, :live_view

  alias AEliteEstrangeiraWeb.EliteEnterpriseForm

  def mount(_params, _session, socket), do: {:ok, socket}

  def handle_event("enterprise_form_guard", params, socket) do
    EliteEnterpriseForm.handle_submit(params, socket)
  end

  def render(assigns) do
    ~H"""
    <main class={EliteEnterpriseForm.scope_class()}>
      <form {EliteEnterpriseForm.form_attrs()}></form>
    </main>
    """
  end
end
