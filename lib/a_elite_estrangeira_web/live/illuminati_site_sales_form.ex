defmodule AEliteEstrangeiraWeb.IlluminatiSiteSalesForm do
  @moduledoc """
  Sales page form guard and consent toggle, owned by the server.

  Replaces the former illuminati-site-sales-form.js script. There is no lead
  backend or destination, so submission is held: the native submit
  would put the field values in the URL. The consent toggle applies
  the exact class swap the original component makes when checked and
  unchecked, measured on the reference page; the server renders the
  classes for the current state instead of swapping them in the
  browser. Select enhancement is
  `AEliteEstrangeiraWeb.Plugs.IlluminatiSiteGoogleSelect`.
  """

  @form_testid "contact/sales/form"
  @guard_attr "data-elite-sales-guard"
  @toggle_attr "data-elite-toggle"
  @label_id "privacy-policy"
  @input_id "privacy-policy-input"

  @span_off ["bg-clip-padding", "bg-[var(--unchecked-bg-color-override,var(--ds-gray-400))]"]
  @span_on ["bg-clip-border", "bg-[var(--checked-bg-color-override,var(--geist-success))]"]
  @knob_off [
    "translate-x-0",
    "bg-[var(--thumb-unchecked-bg-color-override,var(--ds-background-100))]",
    "dark-theme:bg-[var(--thumb-unchecked-bg-color-override,hsla(var(--ds-gray-1000-value),0.84))]",
    "[.dark_&]:bg-[var(--thumb-unchecked-bg-color-override,hsla(var(--ds-gray-1000-value),0.84))]",
    "[.invert-theme_&]:bg-[var(--thumb-unchecked-bg-color-override,hsla(var(--ds-gray-1000-value),0.84))]"
  ]
  @knob_on [
    "translate-x-[16px]",
    "!bg-[var(--ds-background-100)]",
    "dark-theme:!bg-[hsla(var(--ds-gray-1000-value),0.84)]",
    "[.dark_&]:!bg-[hsla(var(--ds-gray-1000-value),0.84)]",
    "[.invert-theme_&]:!bg-[hsla(var(--ds-gray-1000-value),0.84)]"
  ]

  def form_testid, do: @form_testid
  def guard_attr, do: @guard_attr
  def toggle_attr, do: @toggle_attr
  def label_id, do: @label_id
  def input_id, do: @input_id

  def span_off, do: @span_off
  def span_on, do: @span_on
  def knob_off, do: @knob_off
  def knob_on, do: @knob_on

  @doc "Toggle track classes for the consent state."
  def span_classes(true), do: @span_on
  def span_classes(false), do: @span_off

  @doc "Toggle knob classes for the consent state."
  def knob_classes(true), do: @knob_on
  def knob_classes(false), do: @knob_off

  @doc """
  Applies the consent state to existing class lists, removing the
  opposite state's classes exactly like the former swap.
  """
  def apply_consent(span_classes, knob_classes, checked) do
    {swap(span_classes, @span_off, @span_on, checked),
     swap(knob_classes, @knob_off, @knob_on, checked)}
  end

  defp swap(classes, off, on, true), do: (classes -- off) ++ (on -- classes)
  defp swap(classes, off, on, false), do: (classes -- on) ++ (off -- classes)

  @doc "Form attributes: submission is held, never sent to the URL."
  def form_attrs do
    [
      {String.to_atom(@guard_attr), "1"},
      "data-testid": @form_testid,
      "phx-submit": "sales_form_guard"
    ]
  end

  @doc "Consent input attributes."
  def input_attrs(checked \\ false) do
    [
      {String.to_atom(@toggle_attr), "1"},
      id: @input_id,
      type: "checkbox",
      checked: checked,
      "phx-change": "sales_consent_toggle"
    ]
  end

  @doc "LiveView event handler targets."
  def handle_submit(_params, socket), do: {:noreply, socket}

  def handle_consent(params, socket) do
    checked = params[@input_id] in ["true", "on", true]
    {:noreply, Phoenix.Component.assign(socket, sales_consent: checked)}
  end
end
