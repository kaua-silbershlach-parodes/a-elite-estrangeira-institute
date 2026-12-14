defmodule AEliteEstrangeira.Mailer do
  @moduledoc """
  Mail delivery boundary. No mail is sent until an adapter is configured
  by the owner.
  """

  def configured? do
    Application.get_env(:a_elite_estrangeira, __MODULE__) != nil
  end
end
