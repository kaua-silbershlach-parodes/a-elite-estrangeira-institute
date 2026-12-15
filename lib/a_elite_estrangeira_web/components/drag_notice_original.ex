defmodule AEliteEstrangeiraWeb.DragNoticeOriginal do
  @moduledoc """
  Drag notice rendered by the server.

  Replaces the markup half of the former drag-notice-original.js
  script, which built this exact element from a template string and
  appended it to the body on pages carrying the
  data-elite-original-drag-notice marker. The notice now renders
  directly, with the same id, classes, icon and text, and the motion
  constants and mathematics live here for the remaining client hook.

  The movement itself stays in the browser: the notice follows the
  pointer with the original smoothing, the direction icon rotates
  toward the pointer, it shows on first movement on desktop widths,
  and it hides eight seconds after the pointer settles, on tab hide,
  and never on narrow screens. Server rendering alone would leave a
  static notice, which is a visible change, so showing, following
  and hiding remain client behavior driven by these definitions.
  """

  use Phoenix.Component

  @notice_id "M4.98688 10.8194L7.73199 9.57246L10.4771 10.8194L10.5913 10.7052L7.73199 3.78532L4.87267 10.7052L4.98688 10.8194ZM7.73457 14.6259C6.74926 14.6259 5.82288 14.4389 4.95541 14.0649C4.08807 13.691 3.33355 13.1835 2.69186 12.5424C2.05016 11.9014 1.5422 11.1475 1.16798 10.2809C0.793623 9.41431 0.606445 8.48832 0.606445 7.50288C0.606445 6.51757 0.793425 5.59119 1.16738 4.72372C1.54134 3.85638 2.04884 3.10186 2.68988 2.46017C3.33091 1.81847 4.08477 1.31051 4.95145 0.936289C5.81799 0.561933 6.74398 0.374756 7.72942 0.374756C8.71473 0.374756 9.64112 0.561736 10.5086 0.935695C11.3759 1.30965 12.1304 1.81715 12.7721 2.45819C13.4138 3.09922 13.9218 3.85308 14.296 4.71976C14.6704 5.5863 14.8575 6.5123 14.8575 7.49773C14.8575 8.48304 14.6706 9.40942 14.2966 10.2769C13.9226 11.1442 13.4151 11.8987 12.7741 12.5404C12.1331 13.1821 11.3792 13.6901 10.5125 14.0643C9.646 14.4387 8.72001 14.6259 7.73457 14.6259ZM7.73199 13.8341C9.50019 13.8341 10.9979 13.2205 12.225 11.9934C13.4522 10.7662 14.0658 9.2685 14.0658 7.50031C14.0658 5.73211 13.4522 4.23443 12.225 3.00725C10.9979 1.78007 9.50019 1.16648 7.73199 1.16648C5.9638 1.16648 4.46612 1.78007 3.23894 3.00725C2.01176 4.23443 1.39817 5.73211 1.39817 7.50031C1.39817 9.2685 2.01176 10.7662 3.23894 11.9934C4.46612 13.2205 5.9638 13.8341 7.73199 13.8341Z"
  @marker_attribute "data-M4.98688 10.8194L7.73199 9.57246L10.4771 10.8194L10.5913 10.7052L7.73199 3.78532L4.87267 10.7052L4.98688 10.8194ZM7.73457 14.6259C6.74926 14.6259 5.82288 14.4389 4.95541 14.0649C4.08807 13.691 3.33355 13.1835 2.69186 12.5424C2.05016 11.9014 1.5422 11.1475 1.16798 10.2809C0.793623 9.41431 0.606445 8.48832 0.606445 7.50288C0.606445 6.51757 0.793425 5.59119 1.16738 4.72372C1.54134 3.85638 2.04884 3.10186 2.68988 2.46017C3.33091 1.81847 4.08477 1.31051 4.95145 0.936289C5.81799 0.561933 6.74398 0.374756 7.72942 0.374756C8.71473 0.374756 9.64112 0.561736 10.5086 0.935695C11.3759 1.30965 12.1304 1.81715 12.7721 2.45819C13.4138 3.09922 13.9218 3.85308 14.296 4.71976C14.6704 5.5863 14.8575 6.5123 14.8575 7.49773C14.8575 8.48304 14.6706 9.40942 14.2966 10.2769C13.9226 11.1442 13.4151 11.8987 12.7741 12.5404C12.1331 13.1821 11.3792 13.6901 10.5125 14.0643C9.646 14.4387 8.72001 14.6259 7.73457 14.6259ZM7.73199 13.8341C9.50019 13.8341 10.9979 13.2205 12.225 11.9934C13.4522 10.7662 14.0658 9.2685 14.0658 7.50031C14.0658 5.73211 13.4522 4.23443 12.225 3.00725C10.9979 1.78007 9.50019 1.16648 7.73199 1.16648C5.9638 1.16648 4.46612 1.78007 3.23894 3.00725C2.01176 4.23443 1.39817 5.73211 1.39817 7.50031C1.39817 9.2685 2.01176 10.7662 3.23894 11.9934C4.46612 13.2205 5.9638 13.8341 7.73199 13.8341Z"
  @show_class "_show_pnb7e_122"
  @complete_attribute "drag-notice-complete"
  @smoothing 0.04
  @pointer_y_offset 80
  @stable_delay_ms 180
  @visible_ms 8_000
  @desktop_min_width_px 1024
  @icon_angle_threshold_degrees 0.4

  @doc "Id of the rendered notice element."
  def notice_id, do: @notice_id

  @doc "Marker attribute on pages where the notice belongs."
  def marker_attribute, do: @marker_attribute

  @doc "Class added while the notice is shown."
  def show_class, do: @show_class

  @doc "Body attribute set once the notice finished showing."
  def complete_attribute, do: @complete_attribute

  @doc "Original movement smoothing factor per animation frame."
  def smoothing, do: @smoothing

  @doc "Vertical offset below the pointer the notice eases toward."
  def pointer_y_offset, do: @pointer_y_offset

  @doc "Pointer stillness required before the hide timer starts."
  def stable_delay_ms, do: @stable_delay_ms

  @doc "How long the notice stays after the pointer settles."
  def visible_ms, do: @visible_ms

  @doc "Below this width the notice never shows; the script used max-width 1023.98px."
  def desktop_min_width_px, do: @desktop_min_width_px

  @doc "Minimum icon rotation change worth applying, in degrees."
  def icon_angle_threshold_degrees, do: @icon_angle_threshold_degrees

  @doc """
  One smoothing step toward the pointer, the original mathematics:
  current plus the remaining distance times the smoothing factor,
  with the vertical target shifted by the pointer offset.
  """
  def smooth_step(current, target, axis \\ :x)

  def smooth_step(current, target, :x), do: current + (target - current) * @smoothing

  def smooth_step(current, target, :y),
    do: current + (target + @pointer_y_offset - current) * @smoothing

  @doc "Direction icon rotation in degrees for a pointer offset from the icon center."
  def icon_angle_degrees(dx, dy), do: :math.atan2(dy, dx) * 180 / :math.pi() + 90

  @doc "The drag notice element, exactly as the script built it."
  def notice(assigns) do
    ~H"""
    <div
      id="M4.98688 10.8194L7.73199 9.57246L10.4771 10.8194L10.5913 10.7052L7.73199 3.78532L4.87267 10.7052L4.98688 10.8194ZM7.73457 14.6259C6.74926 14.6259 5.82288 14.4389 4.95541 14.0649C4.08807 13.691 3.33355 13.1835 2.69186 12.5424C2.05016 11.9014 1.5422 11.1475 1.16798 10.2809C0.793623 9.41431 0.606445 8.48832 0.606445 7.50288C0.606445 6.51757 0.793425 5.59119 1.16738 4.72372C1.54134 3.85638 2.04884 3.10186 2.68988 2.46017C3.33091 1.81847 4.08477 1.31051 4.95145 0.936289C5.81799 0.561933 6.74398 0.374756 7.72942 0.374756C8.71473 0.374756 9.64112 0.561736 10.5086 0.935695C11.3759 1.30965 12.1304 1.81715 12.7721 2.45819C13.4138 3.09922 13.9218 3.85308 14.296 4.71976C14.6704 5.5863 14.8575 6.5123 14.8575 7.49773C14.8575 8.48304 14.6706 9.40942 14.2966 10.2769C13.9226 11.1442 13.4151 11.8987 12.7741 12.5404C12.1331 13.1821 11.3792 13.6901 10.5125 14.0643C9.646 14.4387 8.72001 14.6259 7.73457 14.6259ZM7.73199 13.8341C9.50019 13.8341 10.9979 13.2205 12.225 11.9934C13.4522 10.7662 14.0658 9.2685 14.0658 7.50031C14.0658 5.73211 13.4522 4.23443 12.225 3.00725C10.9979 1.78007 9.50019 1.16648 7.73199 1.16648C5.9638 1.16648 4.46612 1.78007 3.23894 3.00725C2.01176 4.23443 1.39817 5.73211 1.39817 7.50031C1.39817 9.2685 2.01176 10.7662 3.23894 11.9934C4.46612 13.2205 5.9638 13.8341 7.73199 13.8341Z"
      aria-hidden="true"
      class="_dragNotice_pnb7e_108 _desktopOnly_pnb7e_118"
    >
      <div class="_dragNoticeInner_pnb7e_147">
        <div class="_dragNoticeContents_pnb7e_158">
          <div class="_dragNoticeBackground_pnb7e_195"></div>
          <div class="_dragNoticeIcon_pnb7e_176">
            <svg
              width="15"
              height="15"
              viewBox="0 0 15 15"
              fill="none"
              xmlns="http://www.w3.org/2000/svg"
            >
              <path
                d="M4.98688 10.8194L7.73199 9.57246L10.4771 10.8194L10.5913 10.7052L7.73199 3.78532L4.87267 10.7052L4.98688 10.8194ZM7.73457 14.6259C6.74926 14.6259 5.82288 14.4389 4.95541 14.0649C4.08807 13.691 3.33355 13.1835 2.69186 12.5424C2.05016 11.9014 1.5422 11.1475 1.16798 10.2809C0.793623 9.41431 0.606445 8.48832 0.606445 7.50288C0.606445 6.51757 0.793425 5.59119 1.16738 4.72372C1.54134 3.85638 2.04884 3.10186 2.68988 2.46017C3.33091 1.81847 4.08477 1.31051 4.95145 0.936289C5.81799 0.561933 6.74398 0.374756 7.72942 0.374756C8.71473 0.374756 9.64112 0.561736 10.5086 0.935695C11.3759 1.30965 12.1304 1.81715 12.7721 2.45819C13.4138 3.09922 13.9218 3.85308 14.296 4.71976C14.6704 5.5863 14.8575 6.5123 14.8575 7.49773C14.8575 8.48304 14.6706 9.40942 14.2966 10.2769C13.9226 11.1442 13.4151 11.8987 12.7741 12.5404C12.1331 13.1821 11.3792 13.6901 10.5125 14.0643C9.646 14.4387 8.72001 14.6259 7.73457 14.6259ZM7.73199 13.8341C9.50019 13.8341 10.9979 13.2205 12.225 11.9934C13.4522 10.7662 14.0658 9.2685 14.0658 7.50031C14.0658 5.73211 13.4522 4.23443 12.225 3.00725C10.9979 1.78007 9.50019 1.16648 7.73199 7.73199 1.16648C5.9638 1.16648 4.46612 1.78007 3.23894 3.00725C2.01176 4.23443 1.39817 5.73211 1.39817 7.50031C1.39817 9.2685 2.01176 10.7662 3.23894 11.9934C4.46612 13.2205 5.9638 13.8341 7.73199 13.8341Z"
                fill="white"
              >
              </path>
            </svg>
          </div>
          <div>
            <div text class="_size:headline-12_vpdc6_246 _color:default_vpdc6_328">
              Drag to explore, or use the navigation buttons on the left of the screen
            </div>
          </div>
        </div>
      </div>
    </div>
    """
  end
end
