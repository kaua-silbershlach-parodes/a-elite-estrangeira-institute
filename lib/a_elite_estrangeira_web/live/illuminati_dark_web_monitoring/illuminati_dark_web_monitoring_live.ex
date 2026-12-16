defmodule AEliteEstrangeiraWeb.IlluminatiDarkWebMonitoringLive do
  @moduledoc false

  use AEliteEstrangeiraWeb, :live_view


  require Logger

  alias AEliteEstrangeira.Alerts
  alias AEliteEstrangeira.EtsRegistry

  @max_scan_files 10_000
  @max_scan_depth 10
  @scan_cooldown_ms 5_000
  @max_file_size 10_485_760
  @scan_deadline_ms 60_000

  def mount(_params, _session, socket) do
    {:ok,
     assign(socket,
       current_path: nil,
       entries: allowed_folders(),
       folder: nil,
       files: [],
       total_lines: 0,
       detection: [],
       analytics: nil,
       error: nil,
       download_href: nil,
       download_filename: nil,
       last_scan_at: nil
     )}
  end

  def allowed_folders do
    case Application.get_env(:a_elite_estrangeira, :dark_web_monitoring_allowed_folders) do
      folders when is_list(folders) and folders != [] ->
        Enum.map(folders, &normalize_path/1)

      _ ->
        list_drives()
    end
  end

  def handle_event("navigate", %{"path" => path}, socket) do
    path = normalize_path(path)

    if allowed_path?(path) do
      case list_subdirs(path) do
        {:ok, entries} ->
          Logger.info("dark_web_monitoring navigate path=#{Alerts.sanitize(path)} ok")
          {:noreply, assign(socket, current_path: path, entries: entries, error: nil)}

        {:error, reason} ->
          Logger.warning("dark_web_monitoring navigate path=#{Alerts.sanitize(path)} error=#{inspect(reason)}")
          {:noreply, assign(socket, error: "Cannot open the selected folder")}
      end
    else
      Logger.warning("dark_web_monitoring navigate path=#{Alerts.sanitize(path)} rejected")
      Alerts.record("path", "rejected", path, "denied")
      {:noreply, assign(socket, error: "Cannot open the selected folder")}
    end
  end

  def handle_event("parent", _params, socket) do
    case socket.assigns.current_path do
      nil ->
        {:noreply, socket}

      path ->
        parent = path |> Path.dirname() |> normalize_path()

        cond do
          parent == path ->
            {:noreply,
             assign(socket, current_path: nil, entries: allowed_folders(), error: nil)}

          allowed_path?(parent) ->
            case list_subdirs(parent) do
              {:ok, entries} ->
                Logger.info("dark_web_monitoring navigate path=#{Alerts.sanitize(parent)} ok")
                {:noreply, assign(socket, current_path: parent, entries: entries, error: nil)}

              {:error, reason} ->
                Logger.warning("dark_web_monitoring navigate path=#{Alerts.sanitize(parent)} error=#{inspect(reason)}")
                {:noreply, assign(socket, error: "Cannot open the selected folder")}
            end

          true ->
            Logger.warning("dark_web_monitoring navigate path=#{Alerts.sanitize(parent)} rejected")
            Alerts.record("path", "rejected", parent, "denied")

            {:noreply,
             assign(socket, current_path: nil, entries: allowed_folders(), error: nil)}
        end
    end
  end

  def handle_event("scan", %{"path" => path}, socket) do
    path = normalize_path(path)
    now = System.monotonic_time(:millisecond)
    last_scan_at = socket.assigns[:last_scan_at]

    cond do
      last_scan_at && now - last_scan_at < @scan_cooldown_ms ->
        Logger.warning("dark_web_monitoring scan path=#{Alerts.sanitize(path)} cooldown")

        {:noreply,
         assign(socket,
           folder: nil,
           files: [],
           total_lines: 0,
           error: "Wait a few seconds before scanning again"
         )}

      allowed_path?(path) ->
        deadline = System.monotonic_time(:millisecond) + @scan_deadline_ms
        {files, skipped_large, skipped_deadline} = scan_path(path, deadline)
        total_lines = Enum.reduce(files, 0, fn file, acc -> acc + file.lines end)

        Logger.info(
          "dark_web_monitoring scan path=#{Alerts.sanitize(path)} files=#{length(files)} lines=#{total_lines} skipped_large=#{skipped_large} skipped_deadline=#{skipped_deadline}"
        )

        Alerts.record("scan", "completed", path, "ok")

        {:noreply,
         assign(socket,
           folder: path,
           files: files,
           detection: detection_summary(files),
           analytics: AEliteEstrangeira.Illuminati.Analytics.detection_summary(detection_summary(files)),
           total_lines: total_lines,
           error: nil,
           last_scan_at: now
         )}

      true ->
        Logger.warning("dark_web_monitoring scan path=#{Alerts.sanitize(path)} rejected")
        Alerts.record("path", "rejected", path, "denied")

        {:noreply,
         assign(socket,
           folder: nil,
           files: [],
           total_lines: 0,
           error: "Cannot open the selected folder"
         )}
    end
  end

  def handle_event("export", _params, socket) do
    case socket.assigns.folder do
      nil ->
        {:noreply, assign(socket, error: "Scan a folder first")}

      folder ->
        data = %{
          folder: folder,
          files: socket.assigns.files, detection: socket.assigns.detection,
          total_lines: socket.assigns.total_lines, analytics: socket.assigns.analytics
        }

        Logger.info(
          "dark_web_monitoring export folder=#{Alerts.sanitize(folder)} files=#{length(socket.assigns.files)} lines=#{socket.assigns.total_lines}"
        )

        Alerts.record("export", "download", folder, "ok")

        filename = "dark-web-monitoring-#{folder_name(folder)}.json"
        href = AEliteEstrangeiraWeb.Downloader.data_uri(filename, Jason.encode!(data, pretty: true))

        {:noreply, assign(socket, download_href: href, download_filename: filename)}
    end
  end

    def handle_event("advance", %{"type" => type}, socket) do
    detection =
      Enum.map(socket.assigns.detection, fn row ->
        if row.type == type, do: %{row | state: next_state(row.state)}, else: row
      end)

    save_detection(socket.assigns.folder, detection); {:noreply, assign(socket, detection: detection)}
  end

  defp next_state("observed"), do: "validated"
  defp next_state("validated"), do: "correlated"
  defp next_state("correlated"), do: "notified"
  defp next_state("notified"), do: "revocation_requested"
  defp next_state("revocation_requested"), do: "revoked"
  defp next_state("revoked"), do: "swept"
  defp next_state("swept"), do: "eradicated"
  defp next_state("eradicated"), do: "monitored_for_recurrence"
  defp next_state(state), do: state

    defp save_detection(nil, _detection), do: :ok

  defp save_detection(folder, detection) do
    path = Path.join([System.user_home!(), "Downloads", "institute-detection-#{folder_name(folder)}.json"])
    File.write(path, Jason.encode!(%{detection: detection}, pretty: true))
  end

  defp normalize_path(path) do
    String.replace(path, "\\", "/")
  end

  defp allowed_path?(path) do
    case canonical_path(path) do
      nil ->
        false

      canonical ->
        Enum.any?(allowed_folders(), fn folder ->
          case canonical_path(folder) do
            nil ->
              false

            canonical_folder ->
              folder = String.trim_trailing(canonical_folder, "/")
              canonical == folder or String.starts_with?(canonical, folder <> "/")
          end
        end)
    end
  end

  defp canonical_path(path) do
    if Path.type(path) == :absolute do
      path
      |> Path.expand()
      |> normalize_path()
      |> resolve_links(0)
    end
  end

  defp resolve_links(path, hops) when hops < 40 do
    case split_symlink(Path.split(path)) do
      nil ->
        path

      {prefix, rest} ->
        resolve_links(Path.join([prefix | rest]), hops + 1)
    end
  end

  defp resolve_links(_path, _hops), do: nil

  defp split_symlink(parts), do: split_symlink(parts, "")

  defp split_symlink([], _acc), do: nil

  defp split_symlink([part | rest], "") do
    split_symlink(rest, part)
  end

  defp split_symlink([part | rest], acc) do
    candidate = Path.join(acc, part)

    case :file.read_link(String.to_charlist(candidate)) do
      {:ok, target} ->
        target = List.to_string(target)

        prefix =
          if Path.type(target) == :absolute do
            target
          else
            Path.join(acc, target)
          end

        {prefix |> Path.expand() |> normalize_path(), rest}

      {:error, _} ->
        split_symlink(rest, candidate)
    end
  end

  defp entry_type(path) do
    case File.lstat(path) do
      {:ok, %{type: type}} -> type
      _ -> :unknown
    end
  end

  defp entry_name(path) do
    case Path.basename(path) do
      "" -> path
      name -> name
    end
  end

  defp list_drives do
    case :os.type() do
      {:win32, _} ->
        for letter <- ?C..?Z,
            path = <<letter, ":/">>,
            File.dir?(path),
            do: path

      _ ->
        ["/"]
    end
  end

  defp list_subdirs(path) do
    throttle()

    case File.ls(path) do
      {:ok, names} ->
        entries =
          names
          |> Enum.map(&Path.join(path, &1))
          |> Enum.map(&normalize_path/1)
          |> Enum.filter(&(entry_type(&1) == :directory))
          |> Enum.sort()

        {:ok, entries}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp scan_path(path, deadline) do
    {files, skipped_large, skipped_deadline} =
      path
      |> collect_log_files(deadline)
      |> Task.async_stream(&read_file(&1, path, deadline),
        max_concurrency: System.schedulers_online()
      )
      |> Enum.reduce({[], 0, 0}, fn
        {:ok, {:ok, file}}, {files, large, deadline_skips} ->
          {[file | files], large, deadline_skips}

        {:ok, {:skip, :large}}, {files, large, deadline_skips} ->
          {files, large + 1, deadline_skips}

        {:ok, {:skip, :deadline}}, {files, large, deadline_skips} ->
          {files, large, deadline_skips + 1}

        {:ok, nil}, acc ->
          acc

        {:exit, _reason}, acc ->
          acc
      end)

    {Enum.sort_by(files, & &1.path), skipped_large, skipped_deadline}
  end

  defp collect_log_files(path, deadline) do
    {files, _count} = collect_log_files(path, 0, {[], 0}, deadline)
    Enum.reverse(files)
  end

  defp collect_log_files(_path, _depth, {acc, count}, _deadline) when count >= @max_scan_files do
    {acc, count}
  end

  defp collect_log_files(path, depth, {acc, count}, deadline) do
    if System.monotonic_time(:millisecond) > deadline do
      {acc, count}
    else
      throttle()

      case File.ls(path) do
        {:ok, names} ->
          Enum.reduce(names, {acc, count}, fn name, {acc, count} ->
            if count >= @max_scan_files do
              {acc, count}
            else
              full = Path.join(path, name)

              cond do
                entry_type(full) == :directory and depth < @max_scan_depth ->
                  collect_log_files(full, depth + 1, {acc, count}, deadline)

                entry_type(full) == :regular and log_file?(full) ->
                  {[full | acc], count + 1}

                true ->
                  {acc, count}
              end
            end
          end)

        {:error, _reason} ->
          {acc, count}
      end
    end
  end

  defp throttle do
    case AEliteEstrangeira.Backpressure.check(:dark_web_monitoring) do
      :ok ->
        :ok

      {:shed, retry_after_ms} ->
        Process.sleep(retry_after_ms)
        throttle()
    end
  end

  defp log_file?(path) do
    String.ends_with?(path, ".log") or String.ends_with?(path, ".txt")
  end

  defp read_file(path, root, deadline) do
    throttle()

    cond do
      System.monotonic_time(:millisecond) > deadline ->
        {:skip, :deadline}

      true ->
        case File.stat(path, time: :posix) do
          {:ok, %{size: size}} when size > @max_file_size ->
            {:skip, :large}

          {:ok, stat} ->
            case count_lines(path) do
              {:ok, lines} ->
                {:ok,
                 %{
                   name: Path.basename(path),
                   path: Path.relative_to(path, root),
                   size: stat.size,
                   lines: lines,
                   mtime: stat.mtime
                 }}

              {:error, _reason} ->
                nil
            end

          {:error, _reason} ->
            nil
        end
    end
  end

  # Matrix catalog cache: line counts by hashed path/size/mtime.
  defp count_lines(path) do
    case File.stat(path) do
      {:ok, %{size: size, mtime: mtime}} ->
        key = "matrix:lines:" <> (:crypto.hash(:sha256, "#{path}:#{size}:#{inspect(mtime)}") |> Base.encode16(case: :lower) |> binary_part(0, 32))
        case EtsRegistry.get(EtsRegistry, key) do
          {:ok, lines} -> {:ok, lines}
          :miss ->
            case count_lines_uncached(path) do
              {:ok, lines} = ok -> _ = EtsRegistry.put(EtsRegistry, key, lines, 3_600_000); ok
              error -> error
            end
        end
      _ -> count_lines_uncached(path)
    end
  end

  defp count_lines_uncached(path) do
    lines = File.stream!(path) |> Enum.reduce(0, fn _line, count -> count + 1 end)
    {:ok, lines}
  rescue
    _ -> {:error, :unreadable}
  end

  # Source 1 detection summary: file type counts only, redacted by design.
  defp detection_summary(files) do
    files
    |> Enum.group_by(&detect_type(&1.path))
    |> Enum.map(fn {type, group} ->
      %{
        type: type,
        files: length(group),
        lines: Enum.reduce(group, 0, fn file, acc -> acc + file.lines end),
        severity: severity(type), sla: sla(severity(type)), action: action(type), state: "observed", detected_at: DateTime.utc_now() |> DateTime.to_iso8601(), value: "[REDACTED_PRIVACY_BY_DESIGN]"
      }
    end)
    |> Enum.sort_by(& &1.files, :desc)
  end

    defp severity("Cookies"), do: "critical"
  defp severity("Passwords"), do: "critical"
  defp severity("Autofill"), do: "high"
  defp severity("Google accounts"), do: "high"
  defp severity("Information"), do: "medium"
  defp severity("Domain detect"), do: "medium"
  defp severity(_), do: "low"

    defp sla("critical"), do: "15 min"
  defp sla("high"), do: "1 h"
  defp sla("medium"), do: "4 h"
  defp sla(_), do: "24 h"

  defp action("Cookies"), do: "revoke session"
  defp action("Passwords"), do: "force reset"
  defp action("Autofill"), do: "notify owner"
  defp action("Google accounts"), do: "notify owner"
  defp action(_), do: "record"

  defp detect_type(path) do
    down = String.downcase(path)

    cond do
      String.contains?(down, "cookie") -> "Cookies"
      String.contains?(down, "password") -> "Passwords"
      String.contains?(down, "autofill") -> "Autofill"
      String.contains?(down, "information") -> "Information"
      String.contains?(down, "domain") -> "Domain detect"
      String.contains?(down, "google") -> "Google accounts"
      String.contains?(down, "notice") -> "Notice"
      String.contains?(down, "history") -> "History"
      String.contains?(down, "login") -> "Logins"
      true -> "Other log"
    end
  end

  defp folder_name(path) do
    name =
      path
      |> String.trim_trailing("/")
      |> String.trim_trailing("\\")
      |> Path.basename()
      |> String.replace(~r/[^A-Za-z0-9_.-]/, "-")

    if name == "" or name == "-" do
      "disk"
    else
      name
    end
  end
end
