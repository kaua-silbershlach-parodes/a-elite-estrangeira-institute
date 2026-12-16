defmodule AEliteEstrangeira.Repo.Migrations.IlluminatiMissionControl.CreateCollaborationSessions do
  use Ecto.Migration

  def change do
    create table(:illuminati_mission_control_collaboration_sessions) do
      add :session_ref, :string
      add :mission_ref, :string
      add :status, :string, null: false, default: "observed"

      timestamps()
    end

    create index(:illuminati_mission_control_collaboration_sessions, [:status])
  end
end
