defmodule AEliteEstrangeiraWeb.SpecialAICollaborationSolutionsLiveTest do
  use AEliteEstrangeiraWeb.ConnCase, async: false

  import Phoenix.LiveViewTest

  test "load_url rejects a URL with embedded credentials", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    html = render_submit(view, "load_url", %{"url" => "https://operator:s3cret-pw@muse.ai/"})
    assert html =~ "Error: Invalid URL"
    refute_push_event(view, "open_browser", %{})
  end

  test "load_url opens a plain Muse URL", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    render_submit(view, "load_url", %{"url" => "https://www.muse.ai"})
    assert_push_event(view, "open_browser", %{url: "https://www.muse.ai"})
  end

  test "monitor_response stops on a lowercase block marker", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{"monitor_next_draft" => "do the thing"})
    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    html =
      render_hook(view, "monitor_response", %{"text" => "stuck [block] [CONTINUE]"})

    assert html =~ "Stopped, blocked"
    refute_push_event(view, "monitor_send", %{})
  end

  test "monitor_response stops on an uppercase block marker", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{"monitor_next_draft" => "do the thing"})
    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    html =
      render_hook(view, "monitor_response", %{"text" => "stuck [BLOCK] [CONTINUE]"})

    assert html =~ "Stopped, blocked"
    refute_push_event(view, "monitor_send", %{})
  end

  test "monitor_response stops on the approval marker", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{"monitor_next_draft" => "do the thing"})
    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    html =
      render_hook(view, "monitor_response", %{"text" => "stuck [APPROVAL_REQUIRED]"})

    assert html =~ "Stopped, approval required"
    refute_push_event(view, "monitor_send", %{})
  end

  test "monitor_response advances on the marker", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{"monitor_next_draft" => "do the thing"})
    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    html = render_hook(view, "monitor_response", %{"text" => "done [CONTINUE]"})
    assert html =~ "Step 1 received, sending Step 2"
    assert_push_event(view, "monitor_send", %{text: "Step 2 [Mission Mode]: do the thing"})
  end

  test "monitor_response completes on the complete marker", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{"monitor_next_draft" => "do the thing"})
    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    html = render_hook(view, "monitor_response", %{"text" => "done [COMPLETE]"})
    assert html =~ "Completed, sending end message"
    assert_push_event(view, "monitor_send", %{text: "Monitor steps completed."})
  end

  test "monitor_response retries the same step on the retry marker", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{"monitor_next_draft" => "do the thing"})
    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    html = render_hook(view, "monitor_response", %{"text" => "failed [RETRY]"})
    assert html =~ "Step 1 received, retrying Step 1"
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    html = render_hook(view, "monitor_response", %{"text" => "done [CONTINUE]"})
    assert html =~ "Step 1 received, sending Step 2"
    assert_push_event(view, "monitor_send", %{text: "Step 2 [Mission Mode]: do the thing"})
  end

  test "monitor_response checkpoints and advances on the checkpoint marker", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{"monitor_next_draft" => "do the thing"})
    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    html = render_hook(view, "monitor_response", %{"text" => "progress [CHECKPOINT]"})
    assert html =~ "Step 1 received, sending Step 2"
    assert_push_event(view, "monitor_send", %{text: "Step 2 [Mission Mode]: do the thing"})
  end

  test "monitor_response stops on the failed marker", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{"monitor_next_draft" => "do the thing"})
    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    html = render_hook(view, "monitor_response", %{"text" => "boom [FAILED]"})
    assert html =~ "Stopped, failed"
    refute_push_event(view, "monitor_send", %{})
  end

  test "monitor_response stops on the verify marker", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{"monitor_next_draft" => "do the thing"})
    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    html = render_hook(view, "monitor_response", %{"text" => "check [VERIFY]"})
    assert html =~ "Stopped, verification requested"
    refute_push_event(view, "monitor_send", %{})
  end

  test "monitor_response stops on the switch agent marker", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{"monitor_next_draft" => "do the thing"})
    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    html = render_hook(view, "monitor_response", %{"text" => "hand off [SWITCH_AGENT]"})
    assert html =~ "Stopped, switch agent requested"
    refute_push_event(view, "monitor_send", %{})
  end

  test "monitor_response stops on the switch class marker", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{"monitor_next_draft" => "do the thing"})
    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    html = render_hook(view, "monitor_response", %{"text" => "new class [SWITCH_CLASS]"})
    assert html =~ "Stopped, switch class requested"
    refute_push_event(view, "monitor_send", %{})
  end

  test "monitor_response stops on the exhausted marker", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{"monitor_next_draft" => "do the thing"})
    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    html = render_hook(view, "monitor_response", %{"text" => "too much [EXHAUSTED]"})
    assert html =~ "Stopped, exhausted"
    refute_push_event(view, "monitor_send", %{})
  end

  test "monitor_response lets verify outrank complete", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{"monitor_next_draft" => "do the thing"})
    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    html = render_hook(view, "monitor_response", %{"text" => "done [COMPLETE] [VERIFY]"})
    assert html =~ "Stopped, verification requested"
    refute_push_event(view, "monitor_send", %{})
  end

  test "monitor_response lets retry outrank continue", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{"monitor_next_draft" => "do the thing"})
    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    html = render_hook(view, "monitor_response", %{"text" => "failed [RETRY] [CONTINUE]"})
    assert html =~ "Step 1 received, retrying Step 1"
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})
  end
  test "monitor sends the selected mode in the step text", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{
      "monitor_next_draft" => "do the thing",
      "monitor_mode" => "Training Mode"
    })

    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Training Mode]: do the thing"})
  end

  test "monitor_update ignores an unknown mode", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{
      "monitor_next_draft" => "do the thing",
      "monitor_mode" => "Not A Mode"
    })

    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})
  end

  test "monitor_update clamps max cycles to the cap", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    html = render_change(view, "monitor_update", %{"monitor_max_cycles" => "100"})
    assert html =~ "0/50"
  end

  test "monitor_response ignores a duplicate response", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{"monitor_next_draft" => "do the thing"})
    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    html = render_hook(view, "monitor_response", %{"text" => "done [CONTINUE]"})
    assert html =~ "Step 1 received, sending Step 2"
    assert_push_event(view, "monitor_send", %{text: "Step 2 [Mission Mode]: do the thing"})

    html = render_hook(view, "monitor_response", %{"text" => "done [CONTINUE]"})
    assert html =~ "Duplicate response ignored"
    refute_push_event(view, "monitor_send", %{})
  end

  test "monitor_response rejects a marker glued to another word", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{"monitor_next_draft" => "do the thing"})
    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    html = render_hook(view, "monitor_response", %{"text" => "done [CONTINUE]2"})
    assert html =~ "Response received, waiting for the marker"
    refute_push_event(view, "monitor_send", %{})
  end

  test "monitor_cancel stops the run", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{"monitor_next_draft" => "do the thing"})
    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    html = render_click(view, "monitor_cancel", %{})
    assert html =~ "Stopped, cancelled"
    refute_push_event(view, "monitor_send", %{})
  end

  test "monitor_timeout stops the run", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{"monitor_next_draft" => "do the thing"})
    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    send(view.pid, {:monitor_timeout, 1})
    html = render(view)
    assert html =~ "Stopped, timeout"
    refute_push_event(view, "monitor_send", %{})
  end

  test "monitor_response stops exhausted after three consecutive retries", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{"monitor_next_draft" => "do the thing"})
    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    html = render_hook(view, "monitor_response", %{"text" => "failed [RETRY]"})
    assert html =~ "Step 1 received, retrying Step 1"
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    html = render_hook(view, "monitor_response", %{"text" => "failed again [RETRY]"})
    assert html =~ "Step 1 received, retrying Step 1"
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    html = render_hook(view, "monitor_response", %{"text" => "failed a third time [RETRY]"})
    assert html =~ "Stopped, exhausted"
    refute_push_event(view, "monitor_send", %{})
  end

  test "monitor_response records a checkpoint and shows the mission id", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{"monitor_next_draft" => "do the thing"})
    html = render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})
    assert html =~ "Mission mission-"

    html = render_hook(view, "monitor_response", %{"text" => "progress [CHECKPOINT]"})
    assert html =~ "Step 1 received, sending Step 2"
    assert html =~ "checkpoints 1"
    assert_push_event(view, "monitor_send", %{text: "Step 2 [Mission Mode]: do the thing"})

    [_, _mission_id] = Regex.run(~r/Mission (mission-[0-9a-f]+)/, html)
  end

  test "monitor_response lets Muse set the next draft", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{"monitor_next_draft" => "do the thing"})
    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    html =
      render_hook(view, "monitor_response", %{
        "text" => "done [CONTINUE]\n[DRAFT]do the next thing[/DRAFT]"
      })

    assert html =~ "Step 1 received, sending Step 2"
    assert_push_event(view, "monitor_send", %{text: "Step 2 [Mission Mode]: do the next thing"})
  end

  test "monitor_response lets Muse switch the mode", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{"monitor_next_draft" => "do the thing"})
    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    html =
      render_hook(view, "monitor_response", %{
        "text" => "done [CONTINUE]\n[MODE: Training Mode]"
      })

    assert html =~ "Step 1 received, sending Step 2"
    assert_push_event(view, "monitor_send", %{text: "Step 2 [Training Mode]: do the thing"})
  end

  test "monitor_response ignores an unknown mode from Muse", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{"monitor_next_draft" => "do the thing"})
    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    html =
      render_hook(view, "monitor_response", %{
        "text" => "done [CONTINUE]\n[MODE: Not A Mode]"
      })

    assert html =~ "Step 1 received, sending Step 2"
    assert_push_event(view, "monitor_send", %{text: "Step 2 [Mission Mode]: do the thing"})
  end

  test "monitor_response does not let draft content trigger a stop marker", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{"monitor_next_draft" => "do the thing"})
    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    html =
      render_hook(view, "monitor_response", %{
        "text" => "[DRAFT]write [BLOCK] in the code[/DRAFT]"
      })

    assert html =~ "Response received, waiting for the marker"
    assert html =~ "write [BLOCK] in the code"
    refute_push_event(view, "monitor_send", %{})
  end

  test "monitor_response lets Muse change the marker for the next response", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{"monitor_next_draft" => "do the thing"})
    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    html =
      render_hook(view, "monitor_response", %{
        "text" => "done [CONTINUE]\n[MARKER: [DONE]]"
      })

    assert html =~ "Step 1 received, sending Step 2"
    assert_push_event(view, "monitor_send", %{text: "Step 2 [Mission Mode]: do the thing"})

    html =
      render_hook(view, "monitor_response", %{"text" => "done [DONE]"})

    assert html =~ "Step 2 received, sending Step 3"
    assert_push_event(view, "monitor_send", %{text: "Step 3 [Mission Mode]: do the thing"})

    html =
      render_hook(view, "monitor_response", %{"text" => "done [CONTINUE]"})

    assert html =~ "Response received, waiting for the marker"
    refute_push_event(view, "monitor_send", %{})
  end

  test "monitor_response lets Muse lower the max cycles", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{"monitor_next_draft" => "do the thing"})
    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    html =
      render_hook(view, "monitor_response", %{
        "text" => "done [CONTINUE]\n[MAX_CYCLES: 2]"
      })

    assert html =~ "Step 1 received, sending Step 2"
    assert html =~ "1/2"
    assert_push_event(view, "monitor_send", %{text: "Step 2 [Mission Mode]: do the thing"})

    html =
      render_hook(view, "monitor_response", %{"text" => "done again [CONTINUE]"})

    assert html =~ "Max cycles reached, sending end message"
    assert_push_event(view, "monitor_send", %{text: "Monitor steps completed."})
  end

  test "monitor_response clamps the max cycles Muse sets to 50", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{"monitor_next_draft" => "do the thing"})
    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    html =
      render_hook(view, "monitor_response", %{
        "text" => "done [CONTINUE]\n[MAX_CYCLES: 99]"
      })

    assert html =~ "Step 1 received, sending Step 2"
    assert html =~ "1/50"
    assert_push_event(view, "monitor_send", %{text: "Step 2 [Mission Mode]: do the thing"})
  end

  test "monitor_response lets Muse set the end message", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{"monitor_next_draft" => "do the thing"})
    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    html =
      render_hook(view, "monitor_response", %{
        "text" => "done [COMPLETE]\n[END_MESSAGE: All done here.]"
      })

    assert html =~ "Completed, sending end message"
    assert_push_event(view, "monitor_send", %{text: "All done here."})
  end

  test "monitor_response lets Muse set every field at once", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{"monitor_next_draft" => "do the thing"})
    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    html =
      render_hook(view, "monitor_response", %{
        "text" =>
          "done [CONTINUE]\n[DRAFT]next part[/DRAFT]\n[MODE: Farming Mode]\n[MARKER: [GO]]\n[MAX_CYCLES: 3]\n[END_MESSAGE: Finished.]"
      })

    assert html =~ "Step 1 received, sending Step 2"
    assert html =~ "1/3"
    assert_push_event(view, "monitor_send", %{text: "Step 2 [Farming Mode]: next part"})

    html =
      render_hook(view, "monitor_response", %{"text" => "next done [GO]"})

    assert html =~ "Step 2 received, sending Step 3"
    assert_push_event(view, "monitor_send", %{text: "Step 3 [Farming Mode]: next part"})
  end

  test "monitor_response lets Muse switch to every mode", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{
      "monitor_next_draft" => "do the thing",
      "monitor_max_cycles" => "50"
    })

    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    modes = [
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

    Enum.with_index(modes, 2)
    |> Enum.each(fn {mode, step} ->
      html =
        render_hook(view, "monitor_response", %{
          "text" => "done #{step} [CONTINUE]\n[MODE: #{mode}]"
        })

      assert html =~ "Step #{step - 1} received, sending Step #{step}"
      expected = "Step #{step} [#{mode}]: do the thing"
      assert_push_event(view, "monitor_send", %{text: ^expected})
    end)
  end

  test "monitor_response stores the browser action result and strips it from the flow", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{"monitor_next_draft" => "do the thing"})
    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    html =
      render_hook(view, "monitor_response", %{
        "text" => "done [CONTINUE]\n[BROWSER-ACTION sidebar: ok]"
      })

    assert html =~ "Step 1 received, sending Step 2"
    assert html =~ "Browser: sidebar: ok"
    assert_push_event(view, "monitor_send", %{text: "Step 2 [Mission Mode]: do the thing"})
  end

  test "monitor_response stores a failed browser action result", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{"monitor_next_draft" => "do the thing"})
    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    html =
      render_hook(view, "monitor_response", %{
        "text" => "done [CONTINUE]\n[BROWSER-ACTION new-chat: not found]"
      })

    assert html =~ "Step 1 received, sending Step 2"
    assert html =~ "Browser: new-chat: not found"
    assert_push_event(view, "monitor_send", %{text: "Step 2 [Mission Mode]: do the thing"})
  end

  test "monitor_response stores the UI snapshot and sends it with the next Step", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{"monitor_next_draft" => "do the thing"})
    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    html =
      render_hook(view, "monitor_response", %{
        "text" => "done [CONTINUE]\n[UI-SNAPSHOT]\nbutton: New chat\nbutton: Toggle sidebar\n[/UI-SNAPSHOT]"
      })

    assert html =~ "Step 1 received, sending Step 2"
    assert html =~ "UI snapshot"
    assert html =~ "button: New chat"
    assert_push_event(view, "monitor_send", %{text: text})
    assert text =~ "[UI]\nbutton: New chat\nbutton: Toggle sidebar\n[/UI]"
    assert text =~ "Step 2 [Mission Mode]: do the thing"
  end

  test "monitor_response with [ARM] arms the run when not armed", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{"monitor_next_draft" => "do the thing"})

    html = render_hook(view, "monitor_response", %{"text" => "ready [ARM]"})

    assert html =~ "Armed, sending Step 1"
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})
  end

  test "monitor_response with [CANCEL] stops the run when armed", %{conn: conn} do
    {:ok, view, _html} = live(conn, ~p"/special-ai-collaboration-solutions")
    assert_push_event(view, "open_browser", %{url: "https://muse.ai"})

    render_change(view, "monitor_update", %{"monitor_next_draft" => "do the thing"})
    render_click(view, "auto_arm_and_send", %{})
    assert_push_event(view, "monitor_send", %{text: "Step 1 [Mission Mode]: do the thing"})

    html = render_hook(view, "monitor_response", %{"text" => "stop [CANCEL]"})

    assert html =~ "Stopped, cancelled"
  end

end
