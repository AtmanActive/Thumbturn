#!/bin/sh
# /usr/bin/thumbturn: start the Thumbturn app installed in /usr/share/thumbturn.
# -P keeps the current directory off sys.path, so a "thumbturn" folder where
# you happen to stand (a source checkout, say) cannot replace the installed app.
PYTHONPATH="/usr/share/thumbturn${PYTHONPATH:+:$PYTHONPATH}"
export PYTHONPATH
exec /usr/bin/python3 -P -m thumbturn "$@"
