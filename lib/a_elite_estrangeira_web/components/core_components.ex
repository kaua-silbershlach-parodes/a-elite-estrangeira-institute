defmodule AEliteEstrangeiraWeb.CoreComponents do
  @moduledoc """
  Core UI components for the Institute web interface.
  """

  use Phoenix.Component

  attr :id, :string, required: true
  attr :flash, :map, default: %{}
  attr :kind, :atom, values: [:info, :error], doc: "the semantic flash kind"

  def flash(assigns) do
    ~H"""
    <div id={@id} role="alert">
      {Phoenix.Flash.get(@flash, @kind)}
    </div>
    """
  end
end
