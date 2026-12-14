# Source 1 migration: application artifact inventories.
# Structural presence only; artifact content is never opened or stored.
defmodule AEliteEstrangeira.Repo.Migrations.IlluminatiDarkWebMonitoring.Source1.CreateAppArtifactInventories do
  use Ecto.Migration

  def change do
    create table(:illuminati_dark_web_monitoring_source_1_app_artifact_inventories) do
      add :host_hwid_hash, :string, null: false
      add :messenger_files, :integer, default: 0
      add :wallet_files, :integer, default: 0
      add :game_files, :integer, default: 0
      add :email_client_files, :integer, default: 0
      add :remote_access_files, :integer, default: 0
      add :extension_files, :integer, default: 0
      add :fastcheck_files, :integer, default: 0
      add :user_files, :integer, default: 0
      add :config_files, :integer, default: 0
      add :total_bytes, :bigint, default: 0
      add :max_depth, :integer, default: 0
      add :leveldb_present, :boolean, default: false
      add :token_named_files, :integer, default: 0
      add :path_hashes, {:array, :string}, default: []

      timestamps()
    end

    create index(:illuminati_dark_web_monitoring_source_1_app_artifact_inventories, [:host_hwid_hash])
  end
end
