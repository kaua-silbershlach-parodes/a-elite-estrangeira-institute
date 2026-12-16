defmodule AEliteEstrangeiraWeb.SalesLive do
  @moduledoc """
  Sales screen rendered by LiveView.

  The submit guard and consent toggle that illuminati-site-sales-form.js
  applied in the browser are now LiveView events through
  IlluminatiSiteSalesForm, with the same class swap on the toggle.
  """

  use AEliteEstrangeiraWeb, :live_view

  alias AEliteEstrangeiraWeb.IlluminatiSiteSalesForm

  def mount(_params, _session, socket) do
    {:ok, assign(socket, sales_consent: false)}
  end

  def handle_event("sales_form_guard", params, socket) do
    IlluminatiSiteSalesForm.handle_submit(params, socket)
  end

  def handle_event("sales_consent_toggle", params, socket) do
    IlluminatiSiteSalesForm.handle_consent(params, socket)
  end

  def render(assigns) do
    ~H"""
    <main>
      <form {IlluminatiSiteSalesForm.form_attrs()}>
        <label id={IlluminatiSiteSalesForm.label_id()}>
          <span class={IlluminatiSiteSalesForm.span_classes(@sales_consent)}>
            <div class={IlluminatiSiteSalesForm.knob_classes(@sales_consent)}></div>
          </span>
          <input {IlluminatiSiteSalesForm.input_attrs(@sales_consent)} />
        </label>
      </form>
    </main>
    """
  end
end
