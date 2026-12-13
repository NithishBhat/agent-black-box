"""Claude Code tool names, grouped the way the guard reasons about them."""

COMMAND_TOOLS = {"Bash", "PowerShell"}
READ_TOOLS = {"Read", "Grep", "Glob", "NotebookRead"}
WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
SEARCH_TOOLS = {"Grep", "Glob"}  # take a directory, not a single file

# Claude Code's own bookkeeping tools: they don't touch files, the shell or the
# network, so a keycard doesn't need to list them. A subagent's tool calls go
# through the same hooks, so allowing "Task"/"Agent" doesn't widen anything.
INTERNAL_TOOLS = {
    "TodoWrite", "TodoRead", "Task", "Agent", "ToolSearch", "AskUserQuestion",
    "EnterPlanMode", "ExitPlanMode", "TaskCreate", "TaskUpdate", "TaskList", "TaskGet",
}
