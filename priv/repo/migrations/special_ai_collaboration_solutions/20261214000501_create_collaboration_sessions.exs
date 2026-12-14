defmodule AEliteEstrangeira.Repo.Migrations.SpecialAiCollaborationSolutions.CreateCollaborationSessions do
  use Ecto.Migration

  def change do
    create table(:special_ai_collaboration_solutions_collaboration_sessions) do
      add :session_ref, :string
      add :mission_ref, :string
      add :status, :string, null: false

      timestamps()
    end

    create index(:special_ai_collaboration_solutions_collaboration_sessions, [:status])
  end
end
