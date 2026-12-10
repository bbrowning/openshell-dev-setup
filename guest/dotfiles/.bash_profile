# Login shells (ssh without a command, the tmux server, interactive
# `sandbox exec`): /etc/profile and /etc/profile.d/mise.sh already ran;
# pull in the interactive config.
[ -f "$HOME/.bashrc" ] && . "$HOME/.bashrc"
