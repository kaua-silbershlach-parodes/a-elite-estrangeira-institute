defmodule AEliteEstrangeira.Repo.Migrations.SpecialAICollaborationSolutions.CreateMonitorCheckpoints do
  use Ecto.Migration

  def change do
    create table(:special_ai_collaboration_solutions_monitor_checkpoints) do
      add :session_ref, :string
      add :step, :string
      add :status, :string, null: false, default: "observed"

      timestamps()
    end

    create index(:special_ai_collaboration_solutions_monitor_checkpoints, [:status])
  end
end
