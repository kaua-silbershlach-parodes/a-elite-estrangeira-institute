defmodule AEliteEstrangeira.Repo.Migrations.IlluminatiCareerControl.CreateProfileItems do
  use Ecto.Migration

  def change do
    create table(:illuminati_career_control_profile_items) do
      add :platform_ref, :string, null: false
      add :item_type, :string, null: false
      add :item_hash, :string, null: false
      add :status, :string, null: false, default: "observed"

      timestamps()
    end

    create index(:illuminati_career_control_profile_items, [:status])
  end
end
