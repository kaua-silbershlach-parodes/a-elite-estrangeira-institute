defmodule AEliteEstrangeira.Illuminati.AccessControl do
  @moduledoc """
  Deterministic access decision with least privilege and separation
  of duties.

  Identification alone grants nothing: authentication factor
  categories prove the claim, authorization scopes bound what may
  be done, requested scopes beyond the minimum necessary are
  denied, and a critical action needs a second person to approve.
  The audit record carries hashes only, never raw identifiers.
  """

  @factor_categories [:know, :have, :are, :somewhere]
  @objectives %{
    confidentiality: :disclosure,
    integrity: :alteration,
    availability: :destruction
  }
  @max_scopes 64

  @spec evaluate(map()) :: {:ok, map()} | {:error, :invalid_request}
  def evaluate(%{} = request) do
    subject = Map.get(request, :subject_id)
    approver = Map.get(request, :approver_id)
    factors = Map.get(request, :factor_categories, [])
    granted = Map.get(request, :granted_scopes, [])
    requested = Map.get(request, :requested_scopes, [])
    required = Map.get(request, :required_scopes, requested)
    critical = Map.get(request, :critical, false)
    objective = Map.get(request, :objective, :confidentiality)

    if valid_shape?(factors, granted, requested, required, critical, objective) do
      categories = factors |> Enum.uniq() |> Enum.sort()
      excess = Enum.sort(requested -- required)
      ungranted = Enum.sort(requested -- granted)

      reasons =
        []
        |> add_reason(not present?(subject), :missing_identification)
        |> add_reason(categories == [], :missing_authentication)
        |> add_reason(critical and length(categories) < 2, :multi_factor_required)
        |> add_reason(ungranted != [], :scope_not_granted)
        |> add_reason(excess != [], :excess_privilege)
        |> add_reason(critical and not present?(approver), :second_approver_required)
        |> add_reason(
          critical and present?(subject) and approver == subject,
          :separation_of_duties
        )

      {:ok,
       %{
         decision: if(reasons == [], do: :allow, else: :deny),
         reasons: reasons,
         objective: objective,
         opposing_threat: Map.fetch!(@objectives, objective),
         factor_categories: categories,
         multi_factor: length(categories) >= 2,
         requested_scopes: Enum.sort(Enum.uniq(requested)),
         excess_scopes: excess,
         ungranted_scopes: ungranted,
         critical: critical,
         audit: %{
           subject_hash: hash_id(subject),
           approver_hash: hash_id(approver),
           accountability: :hash_only
         }
       }}
    else
      {:error, :invalid_request}
    end
  end

  def evaluate(_request), do: {:error, :invalid_request}

  defp valid_shape?(factors, granted, requested, required, critical, objective) do
    is_list(factors) and Enum.all?(factors, &(&1 in @factor_categories)) and
      scope_list?(granted) and scope_list?(requested) and scope_list?(required) and
      is_boolean(critical) and Map.has_key?(@objectives, objective)
  end

  defp scope_list?(scopes) do
    is_list(scopes) and length(scopes) <= @max_scopes and
      Enum.all?(scopes, &is_atom/1)
  end

  defp present?(value), do: is_binary(value) and String.trim(value) != ""

  defp add_reason(reasons, true, reason), do: reasons ++ [reason]
  defp add_reason(reasons, false, _reason), do: reasons

  defp hash_id(value) when is_binary(value) do
    :crypto.hash(:sha256, value)
    |> Base.encode16(case: :lower)
    |> binary_part(0, 32)
  end

  defp hash_id(_value), do: nil
end
