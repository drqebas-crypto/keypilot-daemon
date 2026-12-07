#!/data/data/com.termux/files/usr/bin/bash
# Stop-KB-Driver.sh — optional Termux:Widget one-tap stop.
# Place in ~/.shortcuts/Stop-KB-Driver.sh (Termux:Widget reads it).
# Writes the STOPPED latch first, then stops supervisor + daemon.
# The daemon stays down across knocks and reboots until Start.
~/bin/kb-ctl stop --force --reason "widget stop"
