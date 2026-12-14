defmodule AEliteEstrangeira.Repo.Migrations.IlluminatiInvictiScanner.CreateTargets do
  use Ecto.Migration

  def change do
    create table(:illuminati_invicti_scanner_targets) do
      add :address_hash, :string, null: false
      add :target_ref, :string
      add :status, :string, null: false, default: "observed"

      timestamps()
    end

    create index(:illuminati_invicti_scanner_targets, [:status])
  end
end
