defmodule AEliteEstrangeira.Repo do
  @moduledoc """
  Institute repository.

  Tables store hash, count, category and status only. Migrations live
  under priv/repo/migrations, organized by product and source, and run
  only on owner instruction.
  """

  use Ecto.Repo,
    otp_app: :a_elite_estrangeira,
    adapter: Ecto.Adapters.Postgres
end
