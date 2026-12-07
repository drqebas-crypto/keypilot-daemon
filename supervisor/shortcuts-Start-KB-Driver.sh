#!/data/data/com.termux/files/usr/bin/bash
# Start-KB-Driver.sh — optional Termux:Widget one-tap start.
# Place in ~/.shortcuts/Start-KB-Driver.sh (Termux:Widget reads it).
# Clears the STOPPED latch (only kb-ctl start may do this) and starts
# the supervisor, which spawns ~/kb_driver.py.
~/bin/kb-ctl start
