defmodule AEliteEstrangeiraWeb.SalesLive do
  @moduledoc """
  Sales screen rendered by LiveView.

  The submit guard and consent toggle that sales-form.js
  applied in the browser are now LiveView events through
  SalesForm, with the same class swap on the toggle.
  """

  use AEliteEstrangeiraWeb, :live_view

  alias AEliteEstrangeiraWeb.SalesForm

  def mount(_params, _session, socket) do
    {:ok, assign(socket, sales_consent: false)}
  end

  def handle_event("sales_form_guard", params, socket) do
    SalesForm.handle_submit(params, socket)
  end

  def handle_event("sales_consent_toggle", params, socket) do
    SalesForm.handle_consent(params, socket)
  end

  def render(assigns) do
    ~H"""
    <main>
      <form {SalesForm.form_attrs()}>
        <label id={SalesForm.label_id()}>
          <span class={SalesForm.span_classes(@sales_consent)}>
            <div class={SalesForm.knob_classes(@sales_consent)}></div>
          </span>
          <input {SalesForm.input_attrs(@sales_consent)} />
        </label>
      </form>
    </main>
    """
  end
end
