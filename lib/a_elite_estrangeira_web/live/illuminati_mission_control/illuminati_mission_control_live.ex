defmodule AEliteEstrangeiraWeb.IlluminatiMissionControlLive do
  @moduledoc false

  use AEliteEstrangeiraWeb, :live_view

  require Logger

  alias AEliteEstrangeira.EtsRegistry
  alias AEliteEstrangeira.Illuminati.AccessControl
  alias AEliteEstrangeira.Illuminati.AssetClassification
  alias AEliteEstrangeira.Illuminati.AttackExposure
  alias AEliteEstrangeira.Illuminati.BaselineOperations
  alias AEliteEstrangeira.Illuminati.CertificateLifecycle
  alias AEliteEstrangeira.Illuminati.CipherSystems
  alias AEliteEstrangeira.Illuminati.CompliancePolicy
  alias AEliteEstrangeira.Illuminati.DataLifecycle
  alias AEliteEstrangeira.Illuminati.DistributedCryptography
  alias AEliteEstrangeira.Illuminati.EndpointDeviceSecurity
  alias AEliteEstrangeira.Illuminati.FacilitySecurity
  alias AEliteEstrangeira.Illuminati.NetworkCryptographyDefense
  alias AEliteEstrangeira.Illuminati.PersonnelSecurity
  alias AEliteEstrangeira.Illuminati.PlatformDatabase
  alias AEliteEstrangeira.Illuminati.PublicKeyCryptography
  alias AEliteEstrangeira.Illuminati.RightsPrivacy
  alias AEliteEstrangeira.Illuminati.RiskAssessment
  alias AEliteEstrangeira.Illuminati.SecurityModels
  alias AEliteEstrangeira.Illuminati.SoftwareDevelopmentSecurity
  alias AEliteEstrangeira.Illuminati.ThirdPartyGovernance
  alias AEliteEstrangeira.Illuminati.ThreatModel
  alias AEliteEstrangeira.Illuminati.TrustedEvaluation
  alias AEliteEstrangeira.Illuminati.WebApplicationSecurity

  @monitor_max_cycles_cap 50
  @monitor_timeout_ms 600_000
  @monitor_max_consecutive_retries 3
  @monitor_modes [
    "Training Mode",
    "Power Training Mode",
    "Farming Mode",
    "Boss Raid Mode",
    "Arena Mode",
    "Guild Mode",
    "Party Mode",
    "Defense Mode",
    "Recovery Mode",
    "Mission Mode"
  ]

  def mount(_params, _session, socket) do
    url = "https://muse.ai"

    socket =
      socket
      |> assign(
        url: url,
        error: nil,
        monitor_next_draft: "",
        monitor_marker: "[CONTINUE]",
        monitor_end_message: "Monitor steps completed.",
        monitor_max_cycles: 10,
        monitor_cycles: 0,
        monitor_step: 0,
        monitor_armed: false,
        monitor_status: "Idle",
        monitor_modes: @monitor_modes,
        monitor_mode: "Mission Mode",
        monitor_mission_id: nil,
        monitor_session_id: nil,
        monitor_response_id: 0,
        monitor_last_response_hash: nil,
        monitor_consecutive_retries: 0,
        monitor_checkpoints: 0,
        analytics: AEliteEstrangeira.Illuminati.Analytics.mission_summary(0, 0, 0),
        monitor_timeout_ref: nil,
        monitor_timeout_id: 0,
        monitor_last_browser_action: nil,
        monitor_ui_snapshot: nil,
        mission_text: "",
        mission_fresh_read: false,
        mission_cycles: 1,
        mission_objective: "",
        mission_confirm: false,
        mission_skipped: "",
        mission_scope: "chat",
        mission_github: false,
        mission_concept_only: true,
        mission_status: "Idle",
        mission_console: "",
        muse_internal_visible: false
      )

    {:ok, socket}
  end

  def access_decision(request), do: AccessControl.evaluate(request)

  def risk_assessment(request), do: RiskAssessment.evaluate(request)
  def risk_treatment(request), do: RiskAssessment.analyze(request)
  def third_party_governance(request), do: ThirdPartyGovernance.evaluate(request)
  def threat_model(request), do: ThreatModel.evaluate(request)
  def attack_exposure(request), do: AttackExposure.evaluate(request)
  def rights_privacy(request), do: RightsPrivacy.evaluate(request)
  def compliance_policy(request), do: CompliancePolicy.evaluate(request)
  def personnel_security(request), do: PersonnelSecurity.evaluate(request)
  def asset_classification(request), do: AssetClassification.evaluate(request)
  def data_lifecycle(request), do: DataLifecycle.evaluate(request)
  def baseline_operations(request), do: BaselineOperations.evaluate(request)
  def security_models(request), do: SecurityModels.evaluate(request)

  def software_development_security(request),
    do: SoftwareDevelopmentSecurity.evaluate(request)

  def trusted_evaluation(request), do: TrustedEvaluation.evaluate(request)
  def platform_database(request), do: PlatformDatabase.evaluate(request)
  def web_application_security(request), do: WebApplicationSecurity.evaluate(request)
  def endpoint_device_security(request), do: EndpointDeviceSecurity.evaluate(request)
  def distributed_cryptography(request), do: DistributedCryptography.evaluate(request)
  def cipher_systems(request), do: CipherSystems.evaluate(request)
  def public_key_cryptography(request), do: PublicKeyCryptography.evaluate(request)
  def certificate_lifecycle(request), do: CertificateLifecycle.evaluate(request)
  def network_cryptography_defense(request), do: NetworkCryptographyDefense.evaluate(request)
  def facility_security(request), do: FacilitySecurity.evaluate(request)

  def handle_event("load_url", %{"url" => url}, socket) do
    url = normalize_url(url)

    if valid_url?(url) do
      Logger.info("illuminati_mission_control load_url host=#{URI.parse(url).host}")

      socket =
        socket
        |> assign(url: url, error: nil)
        |> push_event("open_browser", %{url: url})

      {:noreply, socket}
    else
      Logger.warning(
        "illuminati_mission_control load_url host=#{inspect(URI.parse(url).host)} rejected"
      )

      {:noreply, assign(socket, error: "Invalid URL")}
    end
  end

  def handle_event("reopen_tab", _params, socket) do
    {:noreply, push_event(socket, "open_browser", %{url: socket.assigns.url})}
  end


  def handle_event("open_muse_internal", _params, socket) do
    visible = not socket.assigns.muse_internal_visible

    socket =
      socket
      |> assign(muse_internal_visible: visible)
      |> push_event("open_muse_internal", %{url: socket.assigns.url, visible: visible})

    {:noreply, socket}
  end

  def handle_event("mission_update", params, socket) do
    socket =
      assign(socket,
        mission_text: Map.get(params, "missionText", socket.assigns.mission_text),
        mission_fresh_read: Map.has_key?(params, "missionFreshRead"),
        mission_cycles: parse_cycles(Map.get(params, "missionCycles")),
        mission_objective: Map.get(params, "missionObjective", socket.assigns.mission_objective),
        mission_confirm: Map.has_key?(params, "missionConfirm"),
        mission_skipped: Map.get(params, "missionSkipped", socket.assigns.mission_skipped),
        mission_scope: Map.get(params, "missionScope", socket.assigns.mission_scope),
        mission_github: Map.has_key?(params, "publishGithub"),
        mission_concept_only: Map.has_key?(params, "conceptOnly")
      )

    if String.trim(socket.assigns.mission_text) != "" do
      AEliteEstrangeira.InstituteState.put(%{
      "missionText" => socket.assigns.mission_text,
      "missionCycles" => Integer.to_string(socket.assigns.mission_cycles),
      "missionObjective" => socket.assigns.mission_objective,
      "missionConfirm" => socket.assigns.mission_confirm,
      "missionSkipped" => socket.assigns.mission_skipped,
      "missionFreshRead" => socket.assigns.mission_fresh_read,
      "publishGithub" => socket.assigns.mission_github,
        "conceptOnly" => socket.assigns.mission_concept_only
      })
    end

    {:noreply, socket}
  end

  def handle_event("mission_get_structure", _params, socket) do
    {:noreply,
     assign(socket,
       mission_status: "Structure requested",
       mission_console: socket.assigns.mission_console <> "get-structure requested\n"
     )}
  end

  def handle_event("mission_new_run", _params, socket) do
    {:noreply,
     assign(socket,
       mission_text: "",
       mission_objective: "",
       mission_confirm: false,
       mission_skipped: "",
       mission_status: "Idle",
       mission_console: ""
     )}
  end

  def handle_event("mission_detonation", _params, socket) do
    mission = String.trim(socket.assigns.mission_text)

    cond do
      mission == "" ->
        {:noreply, assign(socket, mission_status: "Write the mission first")}

      not socket.assigns.mission_confirm ->
        {:noreply, assign(socket, mission_status: "Confirmo is required before Detonation")}

      true ->
        text =
          mission <>
            "\n\n[Cycles: #{socket.assigns.mission_cycles} | Objective: #{socket.assigns.mission_objective}]"

        socket =
          socket
          |> assign(
            mission_status: "Detonation sent",
            mission_console: socket.assigns.mission_console <> "detonation sent\n"
          )
          |> push_event("monitor_send", %{text: text})

        {:noreply, socket}
    end
  end


  def handle_event("monitor_update", params, socket) do
    socket =
      socket
      |> assign(
        monitor_next_draft:
          Map.get(params, "monitor_next_draft", socket.assigns.monitor_next_draft)
      )
      |> assign(monitor_marker: Map.get(params, "monitor_marker", socket.assigns.monitor_marker))
      |> assign(
        monitor_end_message:
          Map.get(params, "monitor_end_message", socket.assigns.monitor_end_message)
      )
      |> assign(
        monitor_max_cycles:
          parse_max_cycles(
            Map.get(params, "monitor_max_cycles"),
            socket.assigns.monitor_max_cycles
          )
      )
      |> assign(
        monitor_mode: parse_mode(Map.get(params, "monitor_mode"), socket.assigns.monitor_mode)
      )

    {:noreply, socket}
  end

  def handle_event("auto_arm_and_send", _params, socket) do
    draft = String.trim(socket.assigns.monitor_next_draft)
    mode = socket.assigns.monitor_mode

    if draft == "" do
      {:noreply, assign(socket, monitor_status: "Write the next draft first")}
    else
      arm_run(socket, draft, mode)
    end
  end

  def handle_event("monitor_cancel", _params, socket) do
    socket =
      socket
      |> cancel_timeout()
      |> assign(monitor_armed: false, monitor_status: "Stopped, cancelled")

    {:noreply, socket}
  end

  def handle_event("monitor_response", %{"text" => text}, socket) do
    cmd = control_commands(text)

    if not socket.assigns.monitor_armed do
      socket =
        socket
        |> maybe_set_browser_action(cmd.browser_actions)
        |> maybe_set_ui_snapshot(cmd.ui_snapshot)

      if cmd.arm do
        draft = String.trim(cmd.draft || socket.assigns.monitor_next_draft)
        mode = cmd.mode || socket.assigns.monitor_mode

        if draft == "" do
          {:noreply, assign(socket, monitor_status: "Write the next draft first")}
        else
          socket =
            socket
            |> maybe_set_draft(cmd.draft)
            |> maybe_set_mode(cmd.mode)

          arm_run(socket, draft, mode)
        end
      else
        {:noreply, assign(socket, monitor_status: "Response received, monitor not armed")}
      end
    else
      hash = :erlang.phash2(text)

      if hash == socket.assigns.monitor_last_response_hash do
        {:noreply, assign(socket, monitor_status: "Duplicate response ignored")}
      else
        flow = protocol_marker(cmd.flow_text, socket.assigns.monitor_marker)

        socket =
          socket
          |> cancel_timeout()
          |> assign(
            monitor_response_id: socket.assigns.monitor_response_id + 1,
            monitor_last_response_hash: hash
          )
          |> maybe_set_draft(cmd.draft)
          |> maybe_set_mode(cmd.mode)
          |> maybe_set_marker(cmd.marker)
          |> maybe_set_max_cycles(cmd.max_cycles)
          |> maybe_set_end_message(cmd.end_message)
          |> maybe_set_browser_action(cmd.browser_actions)
          |> maybe_set_ui_snapshot(cmd.ui_snapshot)

        Logger.info(
          "illuminati_mission_control monitor response mission=#{socket.assigns.monitor_mission_id} response=#{socket.assigns.monitor_response_id}"
        )

        if cmd.cancel do
          socket =
            socket
            |> assign(monitor_armed: false, monitor_status: "Stopped, cancelled")

          {:noreply, socket}
        else
          case flow do
            :block ->
              stop(socket, "Stopped, blocked")

            :failed ->
              stop(socket, "Stopped, failed")

            :exhausted ->
              stop(socket, "Stopped, exhausted")

            :approval_required ->
              stop(socket, "Stopped, approval required")

            :switch_agent ->
              stop(socket, "Stopped, switch agent requested")

            :switch_class ->
              stop(socket, "Stopped, switch class requested")

            :verify ->
              stop(socket, "Stopped, verification requested")

            :complete ->
              socket =
                socket
                |> assign(
                  monitor_armed: false,
                  monitor_status: "Completed, sending end message"
                )
                |> push_event("monitor_send", %{text: socket.assigns.monitor_end_message})

              {:noreply, socket}

            :retry ->
              retries = socket.assigns.monitor_consecutive_retries + 1

              if retries >= @monitor_max_consecutive_retries do
                stop(socket, "Stopped, exhausted")
              else
                socket = assign(socket, monitor_consecutive_retries: retries)
                retry_step(socket, cmd.ui_snapshot)
              end

            :checkpoint ->
              socket = record_checkpoint(socket)
              advance_step(socket, cmd.ui_snapshot)

            :continue ->
              advance_step(socket, cmd.ui_snapshot)

            :none ->
              {:noreply,
               assign(socket, monitor_status: "Response received, waiting for the marker")}
          end
        end
      end
    end
  end

  def handle_info({:monitor_timeout, id}, socket) do
    if socket.assigns.monitor_armed and id == socket.assigns.monitor_timeout_id do
      {:noreply,
       assign(socket,
         monitor_armed: false,
         monitor_timeout_ref: nil,
         monitor_status: "Stopped, timeout"
       )}
    else
      {:noreply, socket}
    end
  end

  defp arm_run(socket, draft, mode) do
    socket =
      socket
      |> assign(
        monitor_armed: true,
        monitor_cycles: 0,
        monitor_step: 1,
        monitor_mission_id: new_id("mission"),
        monitor_session_id: new_id("session"),
        monitor_response_id: 0,
        monitor_last_response_hash: nil,
        monitor_consecutive_retries: 0,
        monitor_checkpoints: 0,
        analytics: AEliteEstrangeira.Illuminati.Analytics.mission_summary(0, 0, 0),
        monitor_ui_snapshot: nil,
        monitor_status: "Armed, sending Step 1"
      )
      |> schedule_timeout()
      |> push_event("monitor_send", %{text: step_text(1, mode, draft, nil)})

    Logger.info(
      "illuminati_mission_control monitor armed mission=#{socket.assigns.monitor_mission_id} session=#{socket.assigns.monitor_session_id} mode=#{mode}"
    )

    {:noreply, socket}
  end

  defp control_commands(text) do
    draft =
      case Regex.run(~r/\[DRAFT\](.*?)\[\/DRAFT\]/is, text, capture: :all_but_first) do
        [d] -> String.trim(d)
        _ -> nil
      end

    mode =
      case Regex.run(~r/\[MODE:\s*([^\]]+)\]/i, text, capture: :all_but_first) do
        [m] ->
          m = String.trim(m)
          Enum.find(@monitor_modes, fn x -> String.downcase(x) == String.downcase(m) end)

        _ ->
          nil
      end

    marker =
      case Regex.run(~r/\[MARKER:\s*([^\]]+)\]/i, text, capture: :all_but_first) do
        [m] -> String.trim(m)
        _ -> nil
      end

    max_cycles =
      case Regex.run(~r/\[MAX_CYCLES:\s*([^\]]+)\]/i, text, capture: :all_but_first) do
        [n] ->
          case Integer.parse(String.trim(n)) do
            {v, _} -> v |> min(@monitor_max_cycles_cap) |> max(1)
            :error -> nil
          end

        _ ->
          nil
      end

    end_message =
      case Regex.run(~r/\[END_MESSAGE:\s*([^\]]+)\]/i, text, capture: :all_but_first) do
        [m] -> String.trim(m)
        _ -> nil
      end

    browser_actions =
      Regex.scan(~r/\[BROWSER-ACTION\s+([^\]]+)\]/i, text, capture: :all_but_first)
      |> List.flatten()
      |> Enum.map(&String.trim/1)
      |> Enum.reject(&(&1 == ""))

    ui_snapshot =
      case Regex.run(~r/\[UI-SNAPSHOT\](.*?)\[\/UI-SNAPSHOT\]/is, text, capture: :all_but_first) do
        [s] ->
          s = String.trim(s)
          if s == "", do: nil, else: s

        _ ->
          nil
      end

    arm = Regex.match?(~r/\[ARM\]/i, text)
    cancel = Regex.match?(~r/\[CANCEL\]/i, text)

    flow_text =
      text
      |> String.replace(~r/\[DRAFT\].*?\[\/DRAFT\]/is, "")
      |> String.replace(~r/\[MODE:\s*[^\]]+\]/i, "")
      |> String.replace(~r/\[MARKER:\s*[^\]]+\]/i, "")
      |> String.replace(~r/\[MAX_CYCLES:\s*[^\]]+\]/i, "")
      |> String.replace(~r/\[END_MESSAGE:\s*[^\]]+\]/i, "")
      |> String.replace(~r/\[BROWSER-ACTION\s+[^\]]+\]/i, "")
      |> String.replace(~r/\[UI-SNAPSHOT\].*?\[\/UI-SNAPSHOT\]/is, "")
      |> String.replace(~r/\[ARM\]/i, "")
      |> String.replace(~r/\[CANCEL\]/i, "")

    %{
      draft: draft,
      mode: mode,
      marker: marker,
      max_cycles: max_cycles,
      end_message: end_message,
      browser_actions: browser_actions,
      ui_snapshot: ui_snapshot,
      arm: arm,
      cancel: cancel,
      flow_text: flow_text
    }
  end

  defp maybe_set_draft(socket, nil), do: socket
  defp maybe_set_draft(socket, ""), do: socket
  defp maybe_set_draft(socket, draft), do: assign(socket, monitor_next_draft: draft)

  defp maybe_set_mode(socket, nil), do: socket
  defp maybe_set_mode(socket, mode), do: assign(socket, monitor_mode: mode)

  defp maybe_set_marker(socket, nil), do: socket
  defp maybe_set_marker(socket, ""), do: socket
  defp maybe_set_marker(socket, marker), do: assign(socket, monitor_marker: marker)

  defp maybe_set_max_cycles(socket, nil), do: socket
  defp maybe_set_max_cycles(socket, n), do: assign(socket, monitor_max_cycles: n)

  defp maybe_set_end_message(socket, nil), do: socket
  defp maybe_set_end_message(socket, ""), do: socket
  defp maybe_set_end_message(socket, msg), do: assign(socket, monitor_end_message: msg)

  defp maybe_set_browser_action(socket, []), do: socket

  defp maybe_set_browser_action(socket, actions),
    do: assign(socket, monitor_last_browser_action: Enum.join(actions, "; "))

  defp maybe_set_ui_snapshot(socket, nil), do: socket
  defp maybe_set_ui_snapshot(socket, ""), do: socket
  defp maybe_set_ui_snapshot(socket, snap), do: assign(socket, monitor_ui_snapshot: snap)

  defp protocol_marker(text, marker) do
    cond do
      has_exact_token?(text, "[BLOCK]") -> :block
      has_exact_token?(text, "[FAILED]") -> :failed
      has_exact_token?(text, "[EXHAUSTED]") -> :exhausted
      has_exact_token?(text, "[APPROVAL_REQUIRED]") -> :approval_required
      has_exact_token?(text, "[SWITCH_AGENT]") -> :switch_agent
      has_exact_token?(text, "[SWITCH_CLASS]") -> :switch_class
      has_exact_token?(text, "[VERIFY]") -> :verify
      has_exact_token?(text, "[COMPLETE]") -> :complete
      has_exact_token?(text, "[RETRY]") -> :retry
      has_exact_token?(text, "[CHECKPOINT]") -> :checkpoint
      has_exact_token?(text, marker) -> :continue
      true -> :none
    end
  end

  defp has_exact_token?(text, token) do
    token = String.trim(token)

    if token == "" do
      false
    else
      pattern = "(?<![A-Za-z0-9])" <> Regex.escape(token) <> "(?![A-Za-z0-9])"
      Regex.match?(Regex.compile!(pattern, "i"), text)
    end
  end

  defp stop(socket, status) do
    {:noreply, assign(socket, monitor_armed: false, monitor_status: status)}
  end

  defp advance_step(socket, snapshot) do
    cycles = socket.assigns.monitor_cycles + 1

    if cycles >= socket.assigns.monitor_max_cycles do
      finish_at_max(socket, cycles)
    else
      step = socket.assigns.monitor_step + 1
      mode = socket.assigns.monitor_mode
      draft = socket.assigns.monitor_next_draft

      socket =
        socket
        |> assign(
          monitor_cycles: cycles,
          monitor_step: step,
          monitor_consecutive_retries: 0,
          monitor_status: "Step #{step - 1} received, sending Step #{step}"
        )
        |> schedule_timeout()
        |> push_event("monitor_send", %{text: step_text(step, mode, draft, snapshot)})

      {:noreply, socket}
    end
  end

  defp retry_step(socket, snapshot) do
    cycles = socket.assigns.monitor_cycles + 1

    if cycles >= socket.assigns.monitor_max_cycles do
      finish_at_max(socket, cycles)
    else
      step = socket.assigns.monitor_step
      mode = socket.assigns.monitor_mode
      draft = socket.assigns.monitor_next_draft

      socket =
        socket
        |> assign(
          monitor_cycles: cycles,
          monitor_status: "Step #{step} received, retrying Step #{step}"
        )
        |> schedule_timeout()
        |> push_event("monitor_send", %{text: step_text(step, mode, draft, snapshot)})

      {:noreply, socket}
    end
  end

  defp finish_at_max(socket, cycles) do
    socket =
      socket
      |> assign(
        monitor_cycles: cycles,
        monitor_armed: false,
        monitor_status: "Max cycles reached, sending end message"
      )
      |> push_event("monitor_send", %{text: socket.assigns.monitor_end_message})

    {:noreply, socket}
  end

  defp record_checkpoint(socket) do
    _ =
      EtsRegistry.mark_seen(
        EtsRegistry,
        "mission:checkpoint:#{socket.assigns.monitor_mission_id}:#{socket.assigns.monitor_step}"
      )

    _ = EtsRegistry.incr(EtsRegistry, "mission:checkpoints")

    Logger.info(
      "illuminati_mission_control monitor checkpoint step=#{socket.assigns.monitor_step} mission=#{socket.assigns.monitor_mission_id}"
    )

    assign(socket, monitor_checkpoints: socket.assigns.monitor_checkpoints + 1)
  end

  defp step_text(step, mode, draft, nil), do: "Step #{step} [#{mode}]: " <> String.trim(draft)
  defp step_text(step, mode, draft, ""), do: "Step #{step} [#{mode}]: " <> String.trim(draft)

  defp step_text(step, mode, draft, snapshot) do
    "[UI]\n" <> snapshot <> "\n[/UI]\nStep #{step} [#{mode}]: " <> String.trim(draft)
  end

  defp new_id(prefix) do
    prefix <> "-" <> Base.encode16(:crypto.strong_rand_bytes(8), case: :lower)
  end

  defp schedule_timeout(socket) do
    socket = cancel_timeout(socket)
    id = socket.assigns.monitor_timeout_id + 1
    ref = Process.send_after(self(), {:monitor_timeout, id}, @monitor_timeout_ms)
    assign(socket, monitor_timeout_ref: ref, monitor_timeout_id: id)
  end

  defp cancel_timeout(socket) do
    case socket.assigns.monitor_timeout_ref do
      nil ->
        socket

      ref ->
        Process.cancel_timer(ref)
        assign(socket, monitor_timeout_ref: nil)
    end
  end

defp parse_cycles(value) do
    case Integer.parse(to_string(value || "1")) do
      {n, _} -> n |> min(999) |> max(1)
      :error -> 1
    end
  end

  defp parse_mode(nil, current), do: current

  defp parse_mode(value, current) do
    if value in @monitor_modes, do: value, else: current
  end

  defp parse_max_cycles(nil, current), do: current

  defp parse_max_cycles(value, current) do
    case Integer.parse(String.trim(value)) do
      {n, _} when n >= 1 -> min(n, @monitor_max_cycles_cap)
      _ -> current
    end
  end

  defp normalize_url(url) do
    url = String.trim(url)

    cond do
      url == "" ->
        "https://muse.ai"

      String.starts_with?(url, "http://") or String.starts_with?(url, "https://") ->
        url

      true ->
        "https://" <> url
    end
  end

  defp valid_url?(url) do
    case URI.parse(url) do
      %URI{scheme: "https", host: host, userinfo: nil} when host in ["muse.ai", "www.muse.ai"] ->
        true

      _ ->
        false
    end
  end
end
