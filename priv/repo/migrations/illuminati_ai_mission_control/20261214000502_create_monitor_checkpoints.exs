defmodule AEliteEstrangeira.Repo.Migrations.IlluminatiAIMissionControl.CreateMonitorCheckpoints do
  use Ecto.Migration

  def change do
    create table(:illuminati_ai_mission_control_monitor_checkpoints) do
      add :session_ref, :string
      add :step, :string
      add :status, :string, null: false, default: "observed"

      timestamps()
    end

    create index(:illuminati_ai_mission_control_monitor_checkpoints, [:status])
  end
end
