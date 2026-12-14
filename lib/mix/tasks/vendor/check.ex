defmodule Mix.Tasks.Vendor.Check do
  @moduledoc """
  Verifies vendor file hashes against assets/vendor/sha256sums.txt.

  Fails the build when a vendor file is missing or its hash diverges.
  """

  @shortdoc "Verifies vendor file hashes"

  use Mix.Task

  @impl Mix.Task
  def run(_args) do
    root = project_root()
    vendor_dir = Path.join([root, "assets", "vendor"])
    entries = parse_sums(File.read!(Path.join(vendor_dir, "sha256sums.txt")))

    for {file, expected} <- entries do
      path = Path.join(vendor_dir, file)

      actual =
        case File.read(path) do
          {:ok, content} -> content |> normalize() |> sha256()
          {:error, _} -> raise "vendor file missing: #{file}"
        end

      if actual != expected do
        raise "vendor file hash mismatch: #{file}"
      end
    end

    Mix.shell().info("vendor hashes ok (#{length(entries)} files)")
  end

  defp project_root do
    Mix.Project.project_file() |> Path.dirname()
  end

  defp parse_sums(content) do
    content
    |> String.split("\n", trim: true)
    |> Enum.map(fn line ->
      [hash, file] = String.split(line, ~r/\s+/, parts: 2)
      {String.trim(file), String.trim(hash)}
    end)
  end

  defp normalize(<<0xEF, 0xBB, 0xBF, rest::binary>>), do: normalize(rest)
  defp normalize(content), do: String.replace(content, "\r\n", "\n") |> String.replace("\r", "\n")

  defp sha256(content), do: :crypto.hash(:sha256, content) |> Base.encode16(case: :lower)
end
