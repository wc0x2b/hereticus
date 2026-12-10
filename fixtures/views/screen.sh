# A screen with no display for the scripts of fixtures/views, which source
# this file.

# Start Xvfb at 1600 by 1000, and a window manager, which Java needs to place
# its dialogs.
start_screen() {
    Xvfb :9 -screen 0 1600x1000x24 >/dev/null 2>&1 &
    export DISPLAY=:9
    until xdpyinfo >/dev/null 2>&1 || xdotool getmouselocation >/dev/null 2>&1; do sleep 0.5; done
    openbox >/dev/null 2>&1 &
    sleep 1
}

# Wait until a window whose name matches the pattern shows, and print its id.
# A start of Ghidra or BinDiff takes some seconds.
wait_for_window() {
    local pattern="$1" tries=0
    until xdotool search --onlyvisible --name "$pattern" >/dev/null 2>&1; do
        tries=$((tries + 1))
        [ "$tries" -lt 240 ] || { echo "views: no window $pattern" >&2; return 1; }
        sleep 0.5
    done
    xdotool search --onlyvisible --name "$pattern" | head -n 1
}

# Put the window at the top left, as large as the screen.
fill_screen() {
    local window="$1"
    xdotool windowactivate --sync "$window"
    xdotool windowmove "$window" 0 0 windowsize "$window" 1600 1000
    sleep 2
}

take_screenshot() {
    mkdir -p "$(dirname "$1")"
    import -window root "$1"
}
