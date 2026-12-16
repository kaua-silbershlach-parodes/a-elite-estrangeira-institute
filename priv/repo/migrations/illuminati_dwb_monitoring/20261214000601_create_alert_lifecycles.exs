defmodule AEliteEstrangeira.Repo.Migrations.IlluminatiDwbMonitoring.CreateAlertLifecycles do
  use Ecto.Migration

  def change do
    create table(:illuminati_dwb_monitoring_alert_lifecycles) do
      add :matrix_hash, :string, null: false
      add :artifact_type, :string, null: false
      add :severity, :string, null: false
      add :state, :string, null: false, default: "observed"
      add :detected_at, :utc_datetime, null: false

      timestamps()
    end

    create index(:illuminati_dwb_monitoring_alert_lifecycles, [:state])
  end
end
