# GUI Product Integration — bounded acceptance contract

Date: 2026-12-15. Product Integration follow-up.

## Purpose

Keep the main SRF workspace usable at the supported Standard (1280x800)
and Compact (960x640) window presets when a page exceeds the available
client area. Preserve the existing page-body API and all analysis,
authorization and scope semantics.

## Scrollable viewport contract

- `ScrollableViewport` owns the content canvas and native vertical and
  horizontal scrollbars.
- Scrollbars are visible only while the requested body dimensions exceed
  the available canvas dimensions.
- Recompute overflow after body or canvas geometry changes, including
  display-profile changes and manual resizing.
- A page transition returns the viewport to the top-left before rendering
  the new page.
- Existing view builders continue receiving the inner `ttk.Frame`; no
  view-specific changes are required solely to enable scrolling.
- Both axes may be visible simultaneously. No content is silently clipped
  when it exceeds the viewport.

## Tk worker lifecycle contract

- Tk widgets and Tk variables are created, updated, destroyed and collected
  only on the UI thread.
- Destroy the old import page before starting a new import worker.
- Disable the import controls while the controller is busy.
- Reject navigation while an import or guided-verification worker is busy;
  do not rebuild or destroy pages underneath an active callback.
- Do not destroy the root while controller or verification work is busy.
  Defer close on the UI event loop until the worker reaches a terminal
  event and the normal polling callback has consumed it.
- Background workers continue communicating through the existing queue
  events; no worker receives Tk objects or invokes Tk APIs.

## Safety and compatibility boundaries

- No changes to HAR parsing, analyzer algorithms, Session evidence,
  authorization context, scope acceptance or active-testing defaults.
- Display and research import settings remain separate.
- No new dependencies and no new persistent data beyond existing
  display/research profile stores.
- No external target requests are part of acceptance.

## Acceptance criteria

1. Synthetic HAR fixture imports completely and yields four exchanges.
2. A synthetic manifest can be accepted locally and produces Review Queue,
   policy review and Scoped Inventory artifacts.
3. All 13 main sections render under both DisplayProfile values.
4. Body dimensions are either within the canvas or exposed through the
   corresponding scrollbar; Review Queue vertical and Scoped Inventory
   horizontal scrolling are usable.
5. Scrollbars appear and disappear as the viewport changes between a small
   and supported compact size.
6. Import controls disable during worker activity, navigation is rejected,
   and close waits for the worker's terminal event.
7. Normal launcher smoke test starts and exits without writing either
   settings file at startup.
8. The GUI/HAR suite passes under both pytest SYS capture and default
   FD capture. The whole-suite regression uses SYS capture; this is
   recorded separately and is not represented as full FD-capture coverage.

## Remaining non-acceptance gates

Automated geometry assertions are not manual visual inspection. A real
interactive launch/restart and human visual review remain open, as do
clean full-distribution installation and independent SRF precision/recall
evaluation. This scoped GUI acceptance does not authorize Alpha release.
