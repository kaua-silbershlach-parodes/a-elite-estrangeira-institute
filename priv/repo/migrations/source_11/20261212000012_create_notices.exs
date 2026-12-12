# Source 11 migration: notice and channel redirect records.
# Presence and marker counts only; URLs and handles never stored.
defmodule AEliteEstrangeira.Repo.Migrations.Source11.CreateNotices do
  use Ecto.Migration

  def change do
    create table(:source_11_notices) do
      add :matrix_hash, :string, null: false
      add :notice_present, :boolean, default: false
      add :marker_present, :boolean, default: false
      add :channel_image_present, :boolean, default: false
      add :channel_image_hash, :string
      add :marker_count, :integer, default: 0

      timestamps()
    end

    create index(:source_11_notices, [:matrix_hash])
  end
end
