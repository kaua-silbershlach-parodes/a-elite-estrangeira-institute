# Source 5 migration: notice and channel redirect records.
# Presence and marker counts only; URLs and handles never stored.
defmodule AEliteEstrangeira.Repo.Migrations.Source5.CreateNotices do
  use Ecto.Migration

  def change do
    create table(:source_5_notices) do
      add :matrix_hash, :string, null: false
      add :notice_present, :boolean, default: false
      add :marker_present, :boolean, default: false
      add :channel_image_present, :boolean, default: false
      add :channel_image_hash, :string
      add :marker_count, :integer, default: 0

      timestamps()
    end

    create index(:source_5_notices, [:matrix_hash])
  end
end
