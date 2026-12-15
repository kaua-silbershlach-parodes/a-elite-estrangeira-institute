defmodule AEliteEstrangeiraWeb.SalesLive do
  @moduledoc """
  Sales screen rendered by LiveView.

  The submit guard and consent toggle that elite-sales-form.js
  applied in the browser are now LiveView events through
  EliteSalesForm, with the same class swap on the toggle.
  """

  use AEliteEstrangeiraWeb, :live_view

  alias AEliteEstrangeiraWeb.EliteSalesForm

  def mount(_params, _session, socket) do
    {:ok, assign(socket, sales_consent: false)}
  end

  def handle_event("sales_form_guard", params, socket) do
    EliteSalesForm.handle_submit(params, socket)
  end

  def handle_event("sales_consent_toggle", params, socket) do
    EliteSalesForm.handle_consent(params, socket)
  end

  def render(assigns) do
    ~H"""
    <main>
      <form {EliteSalesForm.form_attrs()}>
        <label id={EliteSalesForm.label_id()}>
          <span class={EliteSalesForm.span_classes(@sales_consent)}>
            <div class={EliteSalesForm.knob_classes(@sales_consent)}></div>
          </span>
          <input {EliteSalesForm.input_attrs(@sales_consent)} />
        </label>
      </form>
    </main>
    """
  end
end
