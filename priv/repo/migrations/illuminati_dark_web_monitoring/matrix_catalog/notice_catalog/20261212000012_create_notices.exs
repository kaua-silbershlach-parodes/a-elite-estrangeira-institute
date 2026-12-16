# Source 1 migration: notice and channel redirect records.
# Presence and marker counts only; URLs and handles never stored.
defmodule AEliteEstrangeira.Repo.Migrations.IlluminatiDarkWebMonitoring.Source1.CreateNotices do
  use Ecto.Migration

  def change do
    create table(:illuminati_dark_web_monitoring_source_1_notices) do
      add :matrix_hash, :string, null: false
      add :notice_present, :boolean, default: false
      add :marker_present, :boolean, default: false
      add :channel_image_present, :boolean, default: false
      add :channel_image_hash, :string
      add :marker_count, :integer, default: 0

      timestamps()
    end

    create index(:illuminati_dark_web_monitoring_source_1_notices, [:matrix_hash])
  end
end
