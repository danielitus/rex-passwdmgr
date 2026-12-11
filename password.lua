-- Password manager for Rex: fills passwords from rex-vault's encrypted vault.
-- Source: https://github.com/danielitus/rex-passwdmgr
--
--   Opt+Cmd+F        Fill: Touch ID, pick an entry, type its password, but
--                    only when the pane is at a hidden-input prompt (sudo,
--                    ssh, read -s). Presses Return afterwards (PRESS_ENTER).
--                    Inside herdr, the focused herdr pane's prompt is checked.
--   Opt+Shift+Cmd+F  Send anyway: no prompt check and never presses Return.
--                    For panes nobody can inspect: tmux, or sudo inside ssh.
--
-- The picker runs in a floating pane (rex-vault pick). Passwords never
-- pass through this Lua code: the helper types the chosen one itself.
-- Works with a Rex server on this Mac only (Touch ID and the vault are local).
--
-- One-time setup, in a terminal:  rex-vault init, then rex-vault add

local M = {}

local VAULT = os.getenv("HOME") .. "/.local/bin/rex-vault"
local VAULT_ENV = nil     -- test hook (only honored by the -D REX_VAULT_TESTING build)
local PRESS_ENTER = true  -- Fill presses Return after typing (Send Anyway never does)
local BOUNDS = { 0.2, 0.15, 0.6, 0.5 }
local FILL_KEY, SEND_ANYWAY_KEY = "alt+cmd+f", "alt+shift+cmd+f"
local TERMINAL = "com.superlogical.terminal"
-- Picker panes carry this label, so they are recognized even after a config
-- reload (when the `pickers` table below starts empty again).
local PICKER_LABEL = "rex-vault picker"

-- Picker panes opened by this config, to allow only one at a time.
local pickers = {}

local function describe(block, session)
  local info = rex.call("session.describe_block", { block_id = block, session_id = session })
  if type(info) ~= "table" then return nil end
  return type(info.block) == "table" and info.block or info
end

local function at_password_prompt(block)
  -- herdr hides the inner prompt from Rex; the helper checks herdr's
  -- focused pane itself (before Touch ID), so don't refuse here.
  local p = rex.block.call(TERMINAL, "process", { block_id = block })
  if type(p) == "table" and type(p.foreground) == "table" and p.foreground.name == "herdr" then
    return true
  end
  local m = rex.block.call(TERMINAL, "input_mode", { block_id = block })
  return type(m) == "table" and m.canonical == true and m.echo == false
end

local function open_picker(ctx, guarded)
  local block, session = ctx.block_id, ctx.session_id
  if not block or not session then error("No terminal pane to type into.", 0) end

  local target = describe(block, session)
  if not target then error("Can't find that pane.", 0) end
  if type(target.flavor) ~= "string" or target.flavor:sub(1, #TERMINAL) ~= TERMINAL then
    error("Passwords can only be typed into terminal panes.", 0)
  end
  if target.label == PICKER_LABEL then error("That pane is a password picker.", 0) end

  -- One picker at a time: forget pickers that have closed, refuse if any is open.
  for id in pairs(pickers) do
    if describe(id, session) then error("A password picker is already open.", 0) end
    pickers[id] = nil
  end

  -- Cheap early check; the helper checks again before and after Touch ID.
  if guarded and not at_password_prompt(block) then
    error("Not at a password prompt. In tmux, or for sudo inside ssh, use Password: Send Anyway ("
          .. SEND_ANYWAY_KEY .. ").", 0)
  end

  local cmd = {}
  if VAULT_ENV then
    cmd[1] = "/usr/bin/env"
    for k, v in pairs(VAULT_ENV) do cmd[#cmd + 1] = k .. "=" .. v end
  end
  for _, a in ipairs({ VAULT, "pick", "--session", session, "--block", block }) do cmd[#cmd + 1] = a end
  if not guarded then cmd[#cmd + 1] = "--send-anyway" end
  if not PRESS_ENTER then cmd[#cmd + 1] = "--no-enter" end

  -- Float the picker over the target pane's own tab, not just the active one.
  local res, err = rex.session.new_layer{
    session_id = session,
    window_id = target.window_id,
    bounds = BOUNDS,
    focus = true,
    layout = rex.layout.block{
      flavor = "com.superlogical.terminal.shell",
      label = PICKER_LABEL,
      options = { shell = "none", command = cmd },
    },
  }
  if err ~= nil then error(err, 0) end
  for _, id in ipairs((res and res.block_ids) or {}) do pickers[id] = true end
end

-- opts: vault (helper path), press_enter, bounds, fill_key, send_anyway_key,
-- env (testing only).
function M.setup(opts)
  opts = opts or {}
  if opts.vault then VAULT = opts.vault end
  if opts.env then VAULT_ENV = opts.env end
  if opts.press_enter ~= nil then PRESS_ENTER = opts.press_enter end
  if opts.bounds then BOUNDS = opts.bounds end
  FILL_KEY = opts.fill_key or FILL_KEY
  SEND_ANYWAY_KEY = opts.send_anyway_key or SEND_ANYWAY_KEY

  rex.action{ name = "password_fill", title = "Password: Fill",
              run = function(ctx) open_picker(ctx, true) end }
  rex.action{ name = "password_send_anyway", title = "Password: Send Anyway",
              run = function(ctx) open_picker(ctx, false) end }
  rex.bind(FILL_KEY, "password_fill")
  rex.bind(SEND_ANYWAY_KEY, "password_send_anyway")
end

return M
